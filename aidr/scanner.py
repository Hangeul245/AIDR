"""폴더 검사기: 폴더 순회 → 형식 식별 → SHA-256 → 악성 해시 비교 → YARA → 판정."""
from datetime import datetime, timezone
from pathlib import Path


import yara

from aidr import bigfile, hashes, isolate, macro_scan, script_scan
from aidr.filetype import extension_mismatch, identify
from aidr.grades import ORDER
from aidr.ml_score import MLError
from aidr.pe_features import MAX_BYTES, FeatureError
from aidr.review import UNCONFIRMED
from aidr.verdict import checks, decide
from aidr.yara_scan import match_file

def scan_file(path: Path, bad_hashes: set[str], rules=None, model=None, cache=None, review=None) -> dict:
    """파일 하나를 검사한다. 파일은 읽기만 하고 절대 실행하지 않는다.

    근거만 모으고 등급은 verdict.decide가 정한다.
    cache(result_cache.ResultCache)가 있으면 악성 해시 비교 뒤에 지난 결과를 찾아 쓰고, 새 결과는 저장한다.
    review(review.Reviews)가 있으면 관리자 판정을 캐시보다 먼저 본다. 악성 판정은 바로 끝내고,
    정상 판정은 끝까지 검사해서 악성(확정 근거)이 아닐 때만 쓴다 (위조된 판정이 덮을 수 있는 것을 줄이려고).
    """
    result = {
        "path": str(path),
        "size": None,
        "sha256": None,
        "file_type": None,
        "verdict": None,
        "reasons": [],      # 판정 근거 (강한 근거)
        "signals": [],      # 약한 신호 (혼자서는 판정 안 바꿈)
        "checks": [],       # 무엇을 검사했는지 (정상 판정의 근거)
    }
    try:
        result["size"] = path.stat().st_size
        result["file_type"] = identify(path)
        result["sha256"] = hashes.sha256_file(path)
    except OSError as e:
        # 읽지 못한 파일은 절대 정상이 아니다
        result["verdict"] = "검토 필요"
        result["reasons"].append(f"읽기 실패: {type(e).__name__}")
        return result

    evidence = {"weak": []}
    if extension_mismatch(path, result["file_type"]):
        evidence["weak"].append("확장자 위장 의심 (실행 파일인데 문서·이미지 확장자)")

    evidence["hash_match"] = result["sha256"] in bad_hashes
    decision = review.lookup(result["sha256"]) if review is not None else None
    if decision == "악성" and not evidence["hash_match"]:
        result["verdict"] = decision
        result["reasons"] = [f"관리자 판정: {decision}"]
        result["checks"] = checks({"hash_match": False})[:1] + result["reasons"]
        return result
    hit = cache.get(result["sha256"]) if cache is not None and not evidence["hash_match"] else None
    if hit:
        result.update(hit)
        result["cached"] = True
    else:
        _inspect(result, evidence, path, rules, model)
        if cache is not None and not evidence["hash_match"]:
            cache.put(result["sha256"], result)
    _apply_review(result, decision)   # 캐시에는 관리자 판정을 덮기 전 결과만 들어가야 해서 맨 뒤
    return result


def _apply_review(result: dict, decision) -> None:
    """정상 판정을 검사 결과에 덮는다. reasons는 캐시와 같은 목록일 수 있어 새로 만든다."""
    if decision == UNCONFIRMED:
        result["reasons"] = result["reasons"] + ["관리자 판정 확인 실패"]
    elif decision == "정상" and result["verdict"] == "악성":
        result["reasons"] = result["reasons"] + ["관리자 판정(정상)과 다름"]
    elif decision == "정상":
        result["verdict"] = "정상"
        result["reasons"] = ["관리자 판정: 정상"] + result["reasons"]
        result["reviewed"] = True


def _inspect(result: dict, evidence: dict, path: Path, rules, model) -> None:
    """YARA·ML·추출 검사를 돌리고 등급을 정한다."""
    if not evidence["hash_match"]:  # 확정 근거가 있으면 나머지 검사는 건너뛴다
        big = _inspect_big(path) if result["file_type"] == "pe" and result["size"] > MAX_BYTES else None
        if rules is not None:
            _collect_yara(evidence, path, rules, big)
        if result["file_type"] == "mz":
            # MZ로 시작하는데 PE 서명이 없다 = 실행 파일 흉내 또는 깨진 실행 파일. 구조를 못 봤으니 정상으로 넘기지 않는다 (1/2 결정)
            evidence["broken_pe"] = "MZ로 시작하지만 PE 서명 없음"
            evidence["ml_not_run"] = "안 함 (PE 구조 깨짐)"
        elif result["file_type"] != "pe":
            evidence["ml_not_run"] = "안 함 (PE 아님)"
        elif model is None:
            evidence["ml_not_run"] = "안 함 (모델 없음)"
        else:
            _collect_ml(evidence, path, model)
        if big and big["inflated"]:
            evidence["inflated"] = big["inflated"]
        _collect_extract(evidence, path, result["file_type"])

    result["verdict"], result["reasons"], result["signals"] = decide(evidence)
    result["checks"] = checks(evidence)
    if evidence.get("ml_skipped"):
        result["notes"] = ["ML 대상 아님 (32비트 아님)"]


def _collect_yara(evidence: dict, path: Path, rules, big=None) -> None:
    """YARA 결과를 근거에 넣는다. 실패(시간 초과, 오류, 읽기 실패)는 yara_error.

    큰 파일은 앞뒤만 봐서 yara_partial(검토 필요). 단, 큰 PE의 본체를 다 봤고 덧붙은 데이터가 압축 데이터면
    가운데를 못 봐도 잃는 게 거의 없어서(압축 데이터 안에서는 문자열이 안 보임) yara_overlay_skipped로만 남긴다.
    """
    info = {}
    try:
        evidence["yara"] = match_file(rules, path, info=info, body_end=big["body_end"] if big else None)
    except (yara.Error, OSError, MemoryError) as e:  # 시간 초과(TimeoutError)도 yara.Error에 포함된다
        evidence["yara_error"] = type(e).__name__
        return
    if info.get("partial"):
        if info.get("body_full") and big and big["overlay_packed"]:
            evidence["yara_overlay_skipped"] = True
        else:
            evidence["yara_partial"] = "앞뒤만 검사 (크기 초과)"

def _collect_ml(evidence: dict, path: Path, model) -> None:
    """ML 단계를 근거에 넣는다. 32비트가 아니면 메모만 남기고, 실패는 ml_error."""
    info = {}
    try:
        level = model.level_of(path, info=info)
    except MLError as e:
        evidence["ml_error"] = str(e)
        return
    if info.get("overlay_bytes"):
        evidence["ml_body_only"] = info["overlay_bytes"]   # 큰 파일: 본체만 봄 (덧붙은 데이터 크기)
    if level == "skip":
        evidence["ml_skipped"] = True  # 판정에는 안 씀. 결과에 메모만
        return
    evidence["ml_level"] = level


def _inspect_big(path: Path):
    """64MB 넘는 PE의 구조 (본체 끝, 부풀리기 흔적, 덧붙은 데이터가 압축 데이터인지). 못 읽으면 None (다른 검사의 실패가 따로 남음)."""
    try:
        return bigfile.inspect(path)
    except OSError:
        return None


EXTRACT_TASKS = {"script": ("script", "스크립트"), "ole": ("macro", "매크로"), "zip": ("macro", "매크로")}
KNOWN_SIGNALS = script_scan.SIGNALS | macro_scan.SIGNALS


def _collect_extract(evidence: dict, path: Path, file_type: str) -> None:
    """스크립트·매크로를 작업 프로세스에서 검사해 약한 신호로 넣는다. 실패는 extract_error."""
    if file_type not in EXTRACT_TASKS:
        return
    task, label = EXTRACT_TASKS[file_type]
    try:
        out = isolate.run_task(task, path)
    except (isolate.IsolationError, FeatureError) as e:
        evidence["extract_error"] = str(e)
        return
    signals = out.get("signals")
    if not isinstance(signals, list) or not all(s in KNOWN_SIGNALS for s in signals):
        evidence["extract_error"] = "검사 결과 형식 오류"   # 작업 프로세스가 보낸 문구는 정해진 것만 받는다
        return
    evidence["weak"].extend(signals)
    evidence["extract"] = label
    evidence["extract_signals"] = len(signals)


def scan_folder(root: Path, bad_hashes: set[str], rules=None, model=None, agent=None, cache=None, review=None) -> dict:
    """폴더 아래 모든 파일을 검사하고 요약과 함께 돌려준다. 바로가기(심볼릭 링크)는 따라가지 않는다.

    agent가 있으면(scan --llm) 회색 지대 파일만 AI 에이전트가 한 번 더 본다 (등급은 올리기만).
    """
    root = Path(root)
    results = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        result = scan_file(path, bad_hashes, rules, model, cache, review)
        if agent is not None and result["verdict"] is not None:
            agent.review(path, result)
        results.append(result)

    if cache is not None:
        cache.save()
    if review is not None:
        review.remember(results)
    summary = {grade: 0 for grade in ORDER}
    for r in results:
        summary[r["verdict"]] += 1

    return {
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "root": str(root),
        "total": len(results),
        "summary": summary,
        "llm": agent is not None,
        "cached": cache.hits if cache is not None else 0,
        "results": results,
    }
