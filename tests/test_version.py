import json
import re
from pathlib import Path

import aidr

ROOT = Path(__file__).resolve().parent.parent


def test_versions_match_everywhere():
    """파이썬, 앱(Tauri·Cargo), 앱 정보 화면의 버전이 같아야 한다 (수정하면 같이 올린다)."""
    v = aidr.__version__
    assert json.loads((ROOT / "ui" / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8"))["version"] == v
    cargo = (ROOT / "ui" / "src-tauri" / "Cargo.toml").read_text(encoding="utf-8")
    assert re.search(r'^version = "([^"]+)"', cargo, re.M).group(1) == v
    assert f"AIDR {v} ·" in (ROOT / "ui" / "dist" / "index.html").read_text(encoding="utf-8")
    lock = (ROOT / "ui" / "src-tauri" / "Cargo.lock").read_text(encoding="utf-8")
    assert re.search(r'name = "aidr-ui"\r?\nversion = "([^"]+)"', lock).group(1) == v   # 빌드 뒤 따로 커밋하지 않게 (0.1.4 검증 2)
