"""YARA Forge core 규칙 받기 (12/19, 기획 검토 안건 2).

- 공개 규칙 모음 YARA Forge의 core 묶음. 품질 점수가 낮거나 검사를 느리게 하는 규칙은 이미 걸러져 있다
- 규칙마다 라이선스가 달라서 저장소에 넣지 않고, 저장소 밖(C:\\airm\\rules)에 받아 둔다
- 받은 zip에서 정해진 파일 하나만 꺼낸다 (zip 안의 경로를 믿지 않는다). 크기 상한, 머리말 확인, 컴파일 확인을 통과해야 바꾼다
- 실패하면 기존 파일을 그대로 둔다. 오류 메시지에 받은 내용을 옮기지 않는다
"""
import io
import json
import os
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import yara

URL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
MEMBER = "packages/core/yara-rules-core.yar"
DEFAULT_OUT = Path(r"C:\airm\rules\yara-forge-core.yar")
MAX_ZIP = 50 * 1024 * 1024
MAX_RULES_FILE = 100 * 1024 * 1024
HEADER = b"YARA-Forge YARA Rule Package"


class UpdateError(Exception):
    pass


def download(url=URL, timeout=60):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            data = r.read(MAX_ZIP + 1)
    except (urllib.error.URLError, OSError, ValueError):
        raise UpdateError("내려받기 실패") from None
    if len(data) > MAX_ZIP:
        raise UpdateError("zip이 너무 큼")
    return data


def extract(zip_bytes):
    """zip 바이트 → 규칙 파일 바이트. 정해진 이름의 파일만, 크기 상한 안에서."""
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as z:
            info = z.getinfo(MEMBER)
            if info.file_size > MAX_RULES_FILE:
                raise UpdateError("규칙 파일이 너무 큼")
            data = z.read(info)
    except KeyError:
        raise UpdateError("zip에 규칙 파일이 없음") from None
    except zipfile.BadZipFile:
        raise UpdateError("zip이 아님") from None
    if HEADER not in data[:2048]:
        raise UpdateError("YARA Forge 규칙 파일이 아님")
    return data


def install(rules_bytes, out=DEFAULT_OUT):
    """컴파일되는지 확인한 뒤에만 바꿔 넣는다. 반환: 규칙 수."""
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".tmp")
    tmp.write_bytes(rules_bytes)
    try:
        n = sum(1 for _ in yara.compile(filepath=str(tmp)))
    except yara.Error:
        tmp.unlink(missing_ok=True)
        raise UpdateError("규칙 컴파일 실패") from None
    os.replace(tmp, out)
    meta = {"updated": datetime.now(timezone.utc).isoformat(timespec="seconds"), "rules": n, "source": "YARA Forge core"}
    out.with_suffix(".json").write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
    return n


def update(out=DEFAULT_OUT, fetch=download):
    return install(extract(fetch()), out)
