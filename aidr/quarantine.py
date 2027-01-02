"""격리와 복구. 파일을 지우지 않고 격리 폴더로 옮겨 실행 못 하게 만든다. 언제든 되돌릴 수 있다.

- 격리 폴더는 저장소 바깥 (C:\\airm\\quarantine)
- 격리본은 바이트마다 XOR → 그대로는 실행도, 다른 백신의 재탐지도 안 됨. 암호화가 아니라 "무력화"
- 순서가 핵심: 격리본을 쓰고 → 되살려서 해시 확인 → 기록 저장 → 그다음에만 원본 삭제
- 복구는 해시가 맞을 때만, 원래 자리에 이미 파일이 있으면 덮어쓰지 않음
"""
import hashlib
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path

from aidr import hashes

DEFAULT_DIR = Path(r"C:\airm\quarantine")
KEY = 0x5A


class QuarantineError(Exception):
    pass


_XOR = bytes(b ^ KEY for b in range(256))


def _xor(data: bytes) -> bytes:
    """바이트마다 KEY와 XOR. 표로 바꿔 C 속도로 (64MB에서 파이썬 반복 6,400만 번이던 것, 0.1.5 리뷰 1). 결과는 같다"""
    return data.translate(_XOR)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def quarantine(path, qdir=DEFAULT_DIR, reason=""):
    """파일을 격리한다. 격리 ID를 돌려준다. 실패하면 원본은 그대로 남는다."""
    path, qdir = Path(path), Path(qdir)
    qdir.mkdir(parents=True, exist_ok=True)
    data = path.read_bytes()
    sha = _sha256_bytes(data)
    # 같은 내용의 파일을 같은 초에 격리해도 ID가 겹치지 않게 (겹치면 앞 파일의 기록이 덮여 복구할 수 없었다, 1/1 통합 테스트)
    qid = f"{datetime.now(timezone.utc):%Y%m%d%H%M%S}_{sha[:16]}_{secrets.token_hex(4)}"
    body, meta_path = qdir / f"{qid}.quar", qdir / f"{qid}.json"
    if body.exists() or meta_path.exists():
        raise QuarantineError("격리 ID가 겹침, 원본은 그대로 둠")

    tmp = body.with_name(body.name + ".tmp")
    tmp.write_bytes(_xor(data))
    if _sha256_bytes(_xor(tmp.read_bytes())) != sha:  # 다시 읽어서 되살려 본다
        tmp.unlink()
        raise QuarantineError("격리본 확인 실패, 원본은 그대로 둠")
    os.replace(tmp, body)

    meta = {
        "id": qid,
        "original_path": str(path.resolve()),
        "sha256": sha,
        "size": len(data),
        "quarantined_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "reason": reason,
    }
    tmp = meta_path.with_name(meta_path.name + ".tmp")
    tmp.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, meta_path)

    try:
        path.unlink()
    except OSError as e:
        # 원본을 못 지웠으면 격리 실패. 격리본과 기록을 치워서 "둘 다 있는" 상태를 만들지 않는다
        body.unlink()
        meta_path.unlink()
        raise QuarantineError(f"원본 삭제 실패: {type(e).__name__}") from None
    return qid

def restore(qid, qdir=DEFAULT_DIR):
    """격리 ID로 원래 자리에 되돌린다. 되돌린 경로를 돌려준다."""
    qdir = Path(qdir)
    body, meta_path = qdir / f"{qid}.quar", qdir / f"{qid}.json"
    if not body.exists() or not meta_path.exists():
        raise QuarantineError(f"격리 기록 없음: {qid}")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    data = _xor(body.read_bytes())
    if _sha256_bytes(data) != meta["sha256"]:
        raise QuarantineError("격리본 해시가 기록과 다름, 복구 안 함")

    target = Path(meta["original_path"])
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(target, "xb") as f:  # "x": 이미 있으면 실패 → 덮어쓰지 않음
            f.write(data)
    except FileExistsError:
        raise QuarantineError(f"원래 자리에 이미 파일이 있음: {target.name}") from None
    if hashes.sha256_file(target) != meta["sha256"]:
        target.unlink()
        raise QuarantineError("복구한 파일 해시가 다름, 복구 취소")

    body.unlink()
    meta_path.unlink()
    return target

def list_items(qdir=DEFAULT_DIR):
    """격리 목록 (기록 파일 기준)."""
    qdir = Path(qdir)
    if not qdir.exists():
        return []
    items = []
    for p in sorted(qdir.glob("*.json")):
        try:
            items.append(json.loads(p.read_text(encoding="utf-8")))
        except ValueError:
            items.append({"id": p.stem, "error": "기록 파일 손상"})
    return items