"""폴더 검사기: 폴더 순회 → 형식 식별 → SHA-256 → 악성 해시 비교 → YARA → 판정."""
from datetime import datetime, timezone
from pathlib import Path


import yara

from aidr import hashes
from aidr.filetype import extension_mismatch, identify
from aidr.grades import ORDER
from aidr.ml_score import MLError         
from aidr.verdict import decide
from aidr.yara_scan import match_file

def scan_file(path: Path, bad_hashes: set[str], rules=None, model=None) -> dict:
    """파일 하나를 검사한다. 파일은 읽기만 하고 절대 실행하지 않는다.

    근거만 모으고 등급은 verdict.decide가 정한다.
    """
    result = {
        "path": str(path),
        "size": None,
        "sha256": None,
        "file_type": None,
        "verdict": None,
        "reasons": [],      # 판정 근거 (강한 근거)
        "signals": [],      # 약한 신호 (혼자서는 판정 안 바꿈)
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

    if result["sha256"] in bad_hashes:
        evidence["hash_match"] = True  # 확정 근거가 있으면 YARA·ML은 건너뛴다
    else:
        if rules is not None:
            _collect_yara(evidence, path, rules)
        if model is not None and result["file_type"] == "pe":
            _collect_ml(evidence, path, model)

    result["verdict"], result["reasons"], result["signals"] = decide(evidence)
    if evidence.get("ml_skipped"):
        result["notes"] = ["ML 대상 아님 (32비트 아님)"]
    return result


def _collect_yara(evidence: dict, path: Path, rules) -> None:
    """YARA 결과를 근거에 넣는다. 실패(시간 초과, 오류, 읽기 실패)는 yara_error."""
    try:
        evidence["yara"] = match_file(rules, path)
    except (yara.Error, OSError) as e:  # 시간 초과(TimeoutError)도 yara.Error에 포함된다
        evidence["yara_error"] = type(e).__name__

def _collect_ml(evidence: dict, path: Path, model) -> None:
    """ML 단계를 근거에 넣는다. 32비트가 아니면 메모만 남기고, 실패는 ml_error."""
    try:
        level = model.level_of(path)
    except MLError as e:
        evidence["ml_error"] = str(e)
        return
    if level == "skip":
        evidence["ml_skipped"] = True  # 판정에는 안 씀. 결과에 메모만
        return
    evidence["ml_level"] = level

def scan_folder(root: Path, bad_hashes: set[str], rules=None, model=None) -> dict:
    """폴더 아래 모든 파일을 검사하고 요약과 함께 돌려준다. 바로가기(심볼릭 링크)는 따라가지 않는다."""
    root = Path(root)
    results = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        results.append(scan_file(path, bad_hashes, rules, model))

    summary = {grade: 0 for grade in ORDER}
    for r in results:
        summary[r["verdict"]] += 1

    return {
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "root": str(root),
        "total": len(results),
        "summary": summary,
        "results": results,
    }