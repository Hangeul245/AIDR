import json
import threading

import pytest

from aidr import decoy, watch
from aidr.__main__ import cache_dir, main


@pytest.fixture
def folder(tmp_path):
    f = tmp_path / "docs"
    f.mkdir()
    return f


@pytest.fixture
def decoys(folder):
    d = decoy.Decoys(cache_dir() / "decoys.json")
    assert d.plant([folder]) == (3, 0)
    return d


def _path(folder, i=0):
    return folder / decoy.NAMES[i]


def _statuses(d):
    return {p.name: s for p, s in d.check()}


def test_plant_three_per_folder_without_content_in_manifest(tmp_path, folder, decoys):
    other = tmp_path / "other"
    other.mkdir()
    assert decoys.plant([folder, other]) == (3, 3)   # 이미 목록에 있는 미끼는 다시 안 만듦
    assert sorted(p.name for p in other.iterdir()) == sorted(decoy.NAMES)
    assert all(decoy.MIN_BYTES <= p.stat().st_size <= decoy.MAX_BYTES for p in other.iterdir())
    items = json.loads(decoys.manifest.read_text(encoding="utf-8"))
    assert len(items) == 6
    assert all(set(i) == {"path", "sha256", "size", "created_at"} for i in items)


def test_plant_never_overwrites_user_file(tmp_path, folder):
    _path(folder).write_bytes(b"user data")
    d = decoy.Decoys(tmp_path / "m.json")
    assert d.plant([folder]) == (2, 1)
    assert _path(folder).read_bytes() == b"user data"
    assert not d.is_decoy(_path(folder))
    d.remove()
    assert _path(folder).read_bytes() == b"user data"


def test_failed_manifest_write_leaves_no_stray_decoy(tmp_path, folder, monkeypatch):
    d = decoy.Decoys(tmp_path / "m.json")

    def boom():
        raise PermissionError

    monkeypatch.setattr(d, "_save", boom)
    with pytest.raises(PermissionError):
        d.plant([folder])
    assert list(folder.iterdir()) == []


def test_deleted_decoy_is_not_replanted(folder, decoys):
    _path(folder).unlink()
    assert decoys.plant([folder]) == (0, 3)
    assert not _path(folder).exists()


def test_check_finds_change_delete_rename(folder, decoys):
    assert set(_statuses(decoys).values()) == {"그대로"}
    _path(folder, 0).write_bytes(b"encrypted")
    _path(folder, 1).unlink()
    _path(folder, 2).rename(folder / "x.locked")
    reloaded = decoy.Decoys(decoys.manifest)
    assert _statuses(reloaded) == {decoy.NAMES[0]: "바뀜", decoy.NAMES[1]: "없어짐", decoy.NAMES[2]: "없어짐"}


def test_remove_keeps_changed_decoy(folder, decoys):
    _path(folder).write_bytes(b"encrypted")
    assert decoys.remove() == (2, 1)
    assert [p.name for p in folder.iterdir()] == [decoy.NAMES[0]]
    assert list(decoy.Decoys(decoys.manifest).items) == [_path(folder).resolve()]


def test_remove_only_given_folder(tmp_path, folder, decoys):
    other = tmp_path / "other"
    other.mkdir()
    decoys.plant([other])
    assert decoys.remove([other]) == (3, 0)
    assert len(list(folder.iterdir())) == 3 and decoys.folders() == [folder.resolve()]


def test_broken_manifest_is_error_not_empty(tmp_path):
    p = tmp_path / "m.json"
    for text in ("{깨짐", '{"a": 1}', "[1]"):
        p.write_text(text, encoding="utf-8")
        with pytest.raises(decoy.DecoyError):
            decoy.Decoys(p)


def test_forget_drops_from_list_but_keeps_file(tmp_path, folder, decoys):
    _path(folder, 0).write_bytes(b"encrypted")
    _path(folder, 1).unlink()
    stranger = tmp_path / "user.docx"
    assert [s for _, s in decoys.forget([stranger, _path(folder, 0), _path(folder, 1), _path(folder, 2)])] == [
        None, "바뀜", "없어짐", "그대로"]
    assert _path(folder, 0).read_bytes() == b"encrypted" and _path(folder, 2).exists()
    again = decoy.Decoys(decoys.manifest)
    assert list(again.items) == [_path(folder, 2).resolve()]   # 그대로인 미끼는 안 뺌
    assert again.plant([folder]) == (1, 2)   # 파일이 남은 자리에는 다시 안 깐다
    assert _path(folder, 0).read_bytes() == b"encrypted"


def test_cli_forget(folder, decoys, capsys):
    assert main(["decoy", "forget"]) == 2
    _path(folder).write_bytes(b"encrypted")
    assert main(["decoy", "forget", str(folder / "none.docx"), str(_path(folder, 0)), str(_path(folder, 1))]) == 0
    out, err = capsys.readouterr()
    assert "목록에 없음" in out and f"목록에서 뺌 (바뀜): {_path(folder).resolve()}" in out
    assert "remove를 쓰세요" in err
    assert len(decoy.Decoys(decoys.manifest).items) == 2


# watch 연결


class Clock:
    now = 100.0

    def __call__(self):
        return self.now


@pytest.fixture
def watched(folder, decoys):
    """(감시기, 이벤트 처리기, 시계, scan이 불린 파일 이름들)"""
    clock, scanned = Clock(), []

    def scan(path):
        scanned.append(path.name)
        return {"verdict": "정상", "reasons": []}

    w = watch.Watcher(scan, cache_dir() / "watch.log", own_dirs=[], clock=clock, decoys=decoys)
    return w, watch._Handler(w, folder), clock, scanned


def _log():
    p = cache_dir() / "watch.log"
    return p.read_text(encoding="utf-8") if p.exists() else ""


def test_watch_alerts_at_once_and_never_scans_decoy(folder, watched):
    from watchdog.events import FileDeletedEvent, FileModifiedEvent, FileMovedEvent
    w, h, clock, scanned = watched
    _path(folder, 0).write_bytes(b"encrypted")
    h.dispatch(FileModifiedEvent(str(_path(folder, 0))))
    assert f"{decoy.NAMES[0]} | 미끼 파일 바뀜" in _log()
    _path(folder, 1).unlink()
    h.dispatch(FileDeletedEvent(str(_path(folder, 1))))
    assert f"{decoy.NAMES[1]} | 미끼 파일 없어짐" in _log()
    _path(folder, 2).rename(folder / "x.locked")
    h.dispatch(FileMovedEvent(str(_path(folder, 2)), str(folder / "x.locked")))
    assert f"{decoy.NAMES[2]} | 미끼 파일 이름 바뀜" in _log()
    assert str(folder) not in _log()
    clock.now += watch.SETTLE_SECONDS
    w.tick()
    assert scanned == []


def test_watch_untouched_decoy_and_normal_delete_are_silent(folder, watched):
    from watchdog.events import FileAttribEvent, FileDeletedEvent, FileMovedEvent
    w, h, clock, scanned = watched
    h.dispatch(FileAttribEvent(str(_path(folder))))   # 백업·색인이 속성만 건드림
    h.dispatch(FileDeletedEvent(str(folder / "user.txt")))
    (folder / "b.txt").write_bytes(b"x")
    h.dispatch(FileMovedEvent("", str(folder / "b.txt")))
    assert _log() == ""
    clock.now += watch.SETTLE_SECONDS
    w.tick()
    assert scanned == ["b.txt"]


def test_watch_folder_moved_away_alerts_every_decoy(folder, watched):
    from watchdog.events import FileDeletedEvent
    w, h, _, _ = watched
    h.dispatch(FileDeletedEvent(str(folder)))   # 감시 범위 밖으로 폴더째 옮기면 폴더 이벤트 하나만 온다
    assert _log().count("미끼 파일 없어짐") == 3


def test_same_decoy_alert_once_per_10_seconds(folder, watched):
    from watchdog.events import FileModifiedEvent
    w, h, clock, _ = watched
    _path(folder).write_bytes(b"encrypted")
    for _ in range(5):
        h.dispatch(FileModifiedEvent(str(_path(folder))))
        clock.now += 1.9
    assert _log().count("미끼 파일 바뀜") == 1
    clock.now += 0.5
    h.dispatch(FileModifiedEvent(str(_path(folder))))
    assert _log().count("미끼 파일 바뀜") == 2


def test_cli_watch_decoys(tmp_path, folder, decoys, monkeypatch, capsys):
    from aidr import __main__ as cli
    monkeypatch.setattr(cli, "DEFAULT_HASHES", [])
    monkeypatch.setattr(cli, "DEFAULT_MODELS", tmp_path / "no_models")
    _path(folder).write_bytes(b"encrypted")
    other = tmp_path / "other"
    other.mkdir()
    started = []

    class FakeObserver:
        emitters = [threading.Thread()]   # 안 살아 있음 → run이 바로 끝남

        def __init__(self, **kw): pass
        def schedule(self, handler, folder, recursive): started.append(folder)
        def start(self): pass
        def stop(self): pass
        def join(self): pass

    monkeypatch.setattr(watch, "Observer", FakeObserver)
    main(["watch", str(other), "--no-extra-rules"])
    assert started == [str(other)] and "미끼" not in capsys.readouterr().out
    started.clear()
    main(["watch", str(other), "--no-extra-rules", "--decoys"])
    assert started == [str(other), str(folder.resolve())]
    assert capsys.readouterr().out.count("미끼 파일 바뀜") == 1


def test_cli_decoy(folder, capsys):
    assert main(["decoy", "plant"]) == 2
    assert main(["decoy", "plant", str(folder / "missing")]) == 2
    assert main(["decoy", "plant", str(folder)]) == 0
    assert "만듦 3개" in capsys.readouterr().out
    _path(folder).write_bytes(b"encrypted")
    assert main(["decoy", "list"]) == 0
    assert capsys.readouterr().out.count("!aidr-decoy") == 3
    assert main(["decoy", "check"]) == 0
    out = capsys.readouterr().out
    assert out.count("그대로") == 2 and out.count("바뀜") == 1
    assert main(["decoy", "remove"]) == 0
    assert "지움 2개" in capsys.readouterr().out
    (cache_dir() / "decoys.json").write_text("깨짐", encoding="utf-8")
    assert main(["decoy", "check"]) == 1


def test_decoy_alert_names_recent_processes(folder, decoys):
    from aidr.proc_watch import ProcStart

    class FakeRecent:
        def since(self, seconds):
            return [ProcStart(0.0, i, 0, f"p{i}.exe") for i in range(5)]

    w = watch.Watcher(lambda p: {"verdict": "정상", "reasons": []}, cache_dir() / "watch.log",
                      own_dirs=[], decoys=decoys, procs=FakeRecent())
    _path(folder).write_bytes(b"encrypted")
    w.on_file(_path(folder))
    assert "최근 시작: p2.exe, p3.exe, p4.exe" in _log()
