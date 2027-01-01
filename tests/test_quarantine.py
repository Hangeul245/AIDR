import json
from pathlib import Path

import pytest

from aidr import quarantine as q


def make(tmp_path, data=b"MZ fake malware body"):
    f = tmp_path / "src" / "evil.exe"
    f.parent.mkdir()
    f.write_bytes(data)
    return f, tmp_path / "quar"


def test_quarantine_then_restore_round_trip(tmp_path):
    f, qdir = make(tmp_path)
    qid = q.quarantine(f, qdir, reason="test")
    assert not f.exists()
    body = qdir / f"{qid}.quar"
    assert body.read_bytes() != b"MZ fake malware body"   # 그대로는 실행 못 함
    assert not body.read_bytes().startswith(b"MZ")
    assert q.restore(qid, qdir) == f.resolve()
    assert f.read_bytes() == b"MZ fake malware body"
    assert list(qdir.iterdir()) == []                      # 복구하면 격리본·기록 정리


def test_restore_does_not_overwrite(tmp_path):
    f, qdir = make(tmp_path)
    qid = q.quarantine(f, qdir)
    f.write_bytes(b"new file with same name")
    with pytest.raises(q.QuarantineError):
        q.restore(qid, qdir)
    assert f.read_bytes() == b"new file with same name"   # 기존 파일 그대로
    assert (qdir / f"{qid}.quar").exists()                 # 격리본도 그대로


def test_tampered_body_is_not_restored(tmp_path):
    f, qdir = make(tmp_path)
    qid = q.quarantine(f, qdir)
    body = qdir / f"{qid}.quar"
    body.write_bytes(body.read_bytes() + b"\x00")
    with pytest.raises(q.QuarantineError):
        q.restore(qid, qdir)
    assert not f.exists()


def test_write_failure_keeps_original(tmp_path, monkeypatch):
    f, qdir = make(tmp_path)

    def boom(self, data):
        raise OSError("disk full")

    monkeypatch.setattr(Path, "write_bytes", boom)
    with pytest.raises(OSError):
        q.quarantine(f, qdir)
    monkeypatch.undo()
    assert f.read_bytes() == b"MZ fake malware body"


def test_delete_failure_rolls_back(tmp_path, monkeypatch):
    f, qdir = make(tmp_path)
    real_unlink = Path.unlink

    def unlink(self, *a, **k):
        if self == f:
            raise PermissionError("locked")
        return real_unlink(self, *a, **k)

    monkeypatch.setattr(Path, "unlink", unlink)
    with pytest.raises(q.QuarantineError):
        q.quarantine(f, qdir)
    assert f.exists()
    assert list(qdir.iterdir()) == []                      # 원본과 격리본이 둘 다 남지 않음


def test_list_items(tmp_path):
    f, qdir = make(tmp_path)
    qid = q.quarantine(f, qdir, reason="악성 해시 목록과 일치")
    items = q.list_items(qdir)
    assert [i["id"] for i in items] == [qid]
    assert items[0]["reason"] == "악성 해시 목록과 일치"
    assert json.loads((qdir / f"{qid}.json").read_text(encoding="utf-8"))["sha256"] == items[0]["sha256"]


def test_unknown_id(tmp_path):
    with pytest.raises(q.QuarantineError):
        q.restore("없는ID", tmp_path)


def test_same_content_twice_gets_two_ids_and_both_restore(tmp_path):
    qdir = tmp_path / "q"
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    fa, fb = tmp_path / "a" / "x.com", tmp_path / "b" / "x.com"
    fa.write_bytes(b"same")
    fb.write_bytes(b"same")
    qa, qb = q.quarantine(fa, qdir), q.quarantine(fb, qdir)
    assert qa != qb and len(q.list_items(qdir)) == 2
    assert q.restore(qa, qdir) == fa.resolve() and q.restore(qb, qdir) == fb.resolve()
