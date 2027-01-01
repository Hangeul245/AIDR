"""해시 계산과 악성 해시 목록."""
import hashlib
import re
from pathlib import Path

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def read_and_hash(path: Path, limit: int):
    """(내용, SHA-256). limit 이하 파일은 한 번만 읽어 내용과 해시를 같이 돌려준다 → 검사와 해시가 같은 바이트.
    limit보다 크면 내용은 None (큰 파일은 부르는 쪽이 따로 다룬다)."""
    with open(path, "rb") as f:
        data = f.read(limit + 1)
        if len(data) <= limit:
            return data, hashlib.sha256(data).hexdigest()
        h = hashlib.sha256(data)
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return None, h.hexdigest()


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    """큰 파일도 메모리를 아끼도록 1MB씩 나눠 읽어서 SHA-256을 구한다."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


def load_hash_list(path: Path) -> set[str]:
    """한 줄에 해시 하나. '#'으로 시작하는 줄과 빈 줄은 무시. 형식이 틀린 줄도 무시."""
    hashes = set()
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if _SHA256_RE.match(line):
            hashes.add(line)
    return hashes