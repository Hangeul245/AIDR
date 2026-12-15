import pytest


@pytest.fixture(autouse=True)
def _history_in_tmp(tmp_path, monkeypatch):
    """scan 명령이 남기는 검사 기록이 실제 C:\\airm\\cache\\scans를 더럽히지 않게."""
    monkeypatch.setenv("AIDR_HISTORY_DIR", str(tmp_path / "scans"))
