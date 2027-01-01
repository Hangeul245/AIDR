import json

from aidr import quarantine
from aidr.__main__ import main


def test_state_lists_quarantine_reviews_and_watch_log(tmp_path, monkeypatch, capsys):
    qdir = tmp_path / "q"
    monkeypatch.setattr(quarantine, "DEFAULT_DIR", qdir)
    f = tmp_path / "bad\u202etxt.exe"
    f.write_bytes(b"x")
    assert main(["quarantine", "add", str(f), "--reason", "테스트"]) == 0
    assert not f.exists()
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "watch.log").write_text("2027-01-01 10:00:00 a.exe | 정상 | \n2027-01-01 10:01:00 b.exe | 악성 | 해시\n", encoding="utf-8")
    capsys.readouterr()
    assert main(["state"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data["quarantine"]) == 1
    q = data["quarantine"][0]
    assert q["reason"] == "테스트" and "\u202e" not in q["name"] and q["name"].endswith("txt.exe")
    assert data["review_waiting"] == [] and data["review_decided"] == []
    assert data["watch_log"][0].endswith("b.exe | 악성 | 해시")
    assert "totals" in data["dashboard"]


def test_quarantine_add_then_restore_from_cli(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(quarantine, "DEFAULT_DIR", tmp_path / "q")
    f = tmp_path / "a.exe"
    f.write_bytes(b"MZ")
    assert main(["quarantine", "add", str(f)]) == 0
    qid = capsys.readouterr().out.split(": ")[1].strip()
    assert main(["quarantine", "restore", qid]) == 0
    assert f.read_bytes() == b"MZ"


def test_quarantine_add_missing_file_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(quarantine, "DEFAULT_DIR", tmp_path / "q")
    assert main(["quarantine", "add", str(tmp_path / "none.exe")]) == 1


def test_output_survives_non_utf8_console(monkeypatch):
    import io
    import sys
    raw = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(raw, encoding="cp1252"))
    assert main(["state"]) == 0
    sys.stdout.flush()
    data = json.loads(raw.getvalue().decode("utf-8"))
    assert "dashboard" in data
