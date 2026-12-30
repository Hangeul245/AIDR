import json

import pytest

from aidr.baseline import Baseline, BaselineError


def test_build_then_reload(tmp_path):
    Baseline(tmp_path).build({"s1": "C:\\Windows\\a.exe"})
    again = Baseline(tmp_path)
    assert again.ok and again.has("s1") and again.known_path("c:\\windows\\A.EXE")


def test_add_survives_reload(tmp_path):
    base = Baseline(tmp_path)
    base.build({"s1": "a"})
    base.add("s2", "b", "서명 확인")
    assert Baseline(tmp_path).has("s2")


def test_edited_file_is_not_trusted(tmp_path):
    Baseline(tmp_path).build({"s1": "a"})
    path = tmp_path / "baseline.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["items"]["evil"] = "C:\\Windows\\evil.exe"
    path.write_text(json.dumps(data), encoding="utf-8")
    again = Baseline(tmp_path)
    assert not again.ok and not again.has("evil") and not again.has("s1")


def test_edited_log_is_not_trusted(tmp_path):
    Baseline(tmp_path).build({"s1": "a"})
    log = tmp_path / "baseline_audit.jsonl"
    log.write_text(log.read_text(encoding="utf-8").replace('"count": 1', '"count": 2'), encoding="utf-8")
    assert not Baseline(tmp_path).ok


def test_missing_is_empty(tmp_path):
    base = Baseline(tmp_path)
    assert not base.ok and not base.has("s1")


def test_add_is_undone_when_log_fails(tmp_path):
    base = Baseline(tmp_path)
    base.build({"s1": "a"})
    (tmp_path / "baseline_audit.jsonl").unlink()
    (tmp_path / "baseline_audit.jsonl").mkdir()
    with pytest.raises(BaselineError):
        base.add("s2", "b", "서명 확인")
    assert not base.has("s2")
