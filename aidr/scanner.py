"""폴더 검사기: 폴더 순회 → 형식 식별 → SHA-256 → 악성 해시 비교 → YARA → 판정."""
import os
from datetime import datetime, timezone
from pathlib import Path


import yara

from aidr import bigfile, filelock, hashes, isolate, macro_scan, script_scan
from aidr.filetype import extension_mismatch, identify
from aidr.grades import ORDER
from aidr.ml_score import MLError
from aidr.pe_features import MAX_BYTES, FeatureError
from aidr.review import UNCONFIRMED
from aidr.verdict import checks, decide, raise_to
from aidr.yara_scan import match_file

def scan_file(path: Path, bad_hashes: set[str], rules=None, model=None, cache=None, review=None, keep=None) -> dict:
    """파일 하나를 검사한다. 파일은 읽기만 하고 절대 실행하지 않는다.

    근거만 모으고 등급은 verdict.decide가 정한다.
    cache(result_cache.ResultCache)가 있으면 악성 해시 비교 뒤에 지난 결과를 찾아 쓰고, 새 결과는 저장한다.
    review(review.Reviews)가 있으면 관리자 판정을 캐시보다 먼저 본다. 악성 판정은 바로 끝내고,
    정상 판정은 끝까지 검사해서 악성(확정 근거)이 아닐 때만 쓴다 (위조된 판정이 덮을 수 있는 것을 줄이려고).

    해시와 검사가 같은 내용을 보게 한다 (1/2 검증 3). 64MB 이하는 한 번 읽은 바이트로 해시·형식·YARA·ML·추출을 다 한다.
    더 큰 파일은 해시를 재기 전에 파일을 잡아 두고(filelock), 못 잡았으면 검사 뒤 해시를 다시 잰다.
    """
    try:
        big = path.stat().st_size > MAX_BYTES
    except OSError as e:
        return _failed(path, f"읽기 실패: {type(e).__name__}")
    if not big:
        return _scan(path, bad_hashes, rules, model, cache, review, False, keep)
    try:
        with filelock.hold(path) as locked:
            return _scan(path, bad_hashes, rules, model, cache, review, locked, keep)
    except OSError as e:
        return _failed(path, f"읽기 실패: {type(e).__name__}")


def _scan(path, bad_hashes, rules, model, cache, review, locked, keep=None):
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
        data, result["sha256"] = hashes.read_and_hash(path, MAX_BYTES)   # 큰 파일이면 data는 None
        result["file_type"] = identify(path, data)
        if keep is not None:
            keep["data"] = data   # AI 분석도 같은 바이트를 보게 (결과 dict에는 바이트를 넣지 않는다)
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
        _inspect(result, evidence, path, rules, model, data)
        if data is None and not locked and _changed(path, result["sha256"]):
            # 큰 파일은 검사마다 파일을 다시 연다. 못 잡아 둔 채로 바뀌었으면 본 내용과 해시가 다를 수 있다 (1/2 감사 1)
            # → 검토 필요. 캐시·관리자 판정·검토 대기에 쓰지 않는다 (해시가 본 내용을 가리키지 않으므로)
            result["verdict"] = raise_to(result["verdict"], "검토 필요")
            result["reasons"] = result["reasons"] + ["검사하는 동안 파일이 바뀜"]
            result["unstable"] = True
            return result
        if cache is not None and not evidence["hash_match"]:
            cache.put(result["sha256"], result)
    _apply_review(result, decision)   # 캐시에는 관리자 판정을 덮기 전 결과만 들어가야 해서 맨 뒤
    return result


def _changed(path: Path, sha256: str) -> bool:
    """검사가 끝난 뒤 다시 잰 해시가 처음과 다르면(또는 못 읽으면) True."""
    try:
        return hashes.sha256_file(path) != sha256
    except OSError:
        return True


def _failed(path, reason: str) -> dict:
    """검사하지 못한 파일·폴더의 결과. 절대 정상이 아니다."""
    return {"path": str(path), "size": None, "sha256": None, "file_type": None, "verdict": "검토 필요",
            "reasons": [reason], "signals": [], "checks": []}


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


def _inspect(result: dict, evidence: dict, path: Path, rules, model, data=None) -> None:
    """YARA·ML·추출 검사를 돌리고 등급을 정한다. data가 있으면 모든 검사가 그 바이트를 본다."""
    if not evidence["hash_match"]:  # 확정 근거가 있으면 나머지 검사는 건너뛴다
        big = _inspect_big(path) if data is None and result["file_type"] == "pe" and result["size"] > MAX_BYTES else None
        if rules is not None:
            _collect_yara(evidence, path, rules, big, data)
        if result["file_type"] == "mz":
            # MZ로 시작하는데 PE 서명이 없다 = 실행 파일 흉내 또는 깨진 실행 파일. 구조를 못 봤으니 정상으로 넘기지 않는다 (1/2 결정)
            evidence["broken_pe"] = "MZ로 시작하지만 PE 서명 없음"
            evidence["ml_not_run"] = "안 함 (PE 구조 깨짐)"
        elif result["file_type"] != "pe":
            evidence["ml_not_run"] = "안 함 (PE 아님)"
        elif model is None:
            evidence["ml_not_run"] = "안 함 (모델 없음)"
        else:
            _collect_ml(evidence, path, model, data)
        if big and big["inflated"]:
            evidence["inflated"] = big["inflated"]
        _collect_extract(evidence, path, result["file_type"], data)

    result["verdict"], result["reasons"], result["signals"] = decide(evidence)
    result["checks"] = checks(evidence)
    if evidence.get("ml_skipped"):
        result["notes"] = ["ML 대상 아님 (32비트 아님)"]


def _collect_yara(evidence: dict, path: Path, rules, big=None, data=None) -> None:
    """YARA 결과를 근거에 넣는다. 실패(시간 초과, 오류, 읽기 실패)는 yara_error.

    큰 파일은 앞뒤만 봐서 yara_partial(검토 필요). 단, 큰 PE의 본체를 다 봤고 덧붙은 데이터가 압축 데이터면
    가운데를 못 봐도 잃는 게 거의 없어서(압축 데이터 안에서는 문자열이 안 보임) yara_overlay_skipped로만 남긴다.
    """
    info = {}
    try:
        evidence["yara"] = match_file(rules, path, info=info, body_end=big["body_end"] if big else None, data=data)
    except (yara.Error, OSError, MemoryError) as e:  # 시간 초과(TimeoutError)도 yara.Error에 포함된다
        evidence["yara_error"] = type(e).__name__
        return
    if info.get("partial"):
        if info.get("body_full") and big and big["overlay_packed"]:
            evidence["yara_overlay_skipped"] = True
        else:
            evidence["yara_partial"] = "앞뒤만 검사 (크기 초과)"

def _collect_ml(evidence: dict, path: Path, model, data=None) -> None:
    """ML 단계를 근거에 넣는다. 32비트가 아니면 메모만 남기고, 실패는 ml_error."""
    info = {}
    try:
        level = model.level_of(path, info=info, data=data)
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


def _collect_extract(evidence: dict, path: Path, file_type: str, data=None) -> None:
    """스크립트·매크로를 작업 프로세스에서 검사해 약한 신호로 넣는다. 실패는 extract_error."""
    if file_type not in EXTRACT_TASKS:
        return
    task, label = EXTRACT_TASKS[file_type]
    try:
        out = isolate.run_task(task, path, data=data)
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


def _ai_review(agent, path, result, data=None) -> None:
    """AI 분석 예외가 이미 나온 검사 결과(등급·해시)를 지우지 않게 따로 감싼다 (1/2 검증 4).
    AI가 맡은 회색 지대 파일이었으면 agent의 읽기 실패와 같이 처리한다 (정상이던 것만 검토 필요로)."""
    try:
        agent.review(path, result, data=data)
    except Exception as e:
        if "fast_verdict" in result:
            result["verdict"] = raise_to(result["fast_verdict"], "검토 필요")
            result["ai"] = {"used": False, "failed": "AI 분석 실패", "grade": None, "reasons": [], "cached": False, "llm_calls": 0}
        result["reasons"] = result["reasons"] + [f"AI 분석 실패: {type(e).__name__}"]


def scan_folder(root: Path, bad_hashes: set[str], rules=None, model=None, agent=None, cache=None, review=None) -> dict:
    """폴더 아래 모든 파일을 검사하고 요약과 함께 돌려준다. 바로가기(심볼릭 링크)는 따라가지 않는다.

    agent가 있으면(scan --llm) 회색 지대 파일만 AI 에이전트가 한 번 더 본다 (등급은 올리기만).
    """
    root = Path(root)
    results, unreadable, paths = [], [], []

    def cannot_list(err):   # rglob은 못 읽은 하위 폴더를 조용히 건너뛰었다 (1/2 감사 7)
        unreadable.append(getattr(err, "filename", None) or str(root))

    for dirpath, dirnames, filenames in os.walk(root, onerror=cannot_list):
        paths.extend(Path(dirpath) / name for name in filenames)
    for path in sorted(paths):
        if path.is_symlink() or not path.is_file():
            continue
        keep = {}
        try:
            result = scan_file(path, bad_hashes, rules, model, cache, review, keep=keep)
        except Exception as e:   # 파일 하나의 예외가 폴더 검사 전체를 멈추지 않게 (1/2 감사 6)
            result = _failed(path, f"검사 실패: {type(e).__name__}")
        if agent is not None and result["verdict"] is not None:
            _ai_review(agent, path, result, keep.get("data"))
        results.append(result)
    results.extend(_failed(d, "폴더를 읽지 못함 (안의 파일을 검사하지 못함)") for d in sorted(set(unreadable)))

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
