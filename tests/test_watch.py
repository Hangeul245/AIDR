import importlib.util
import sys
import threading
import time

import pytest

from aidr import quarantine, result_cache, watch
from aidr.__main__ import cache_dir, main


class Clock:
    now = 100.0

    def __call__(self):
        return self.now


class Scan:
    """scan_file 대신: 부른 파일 이름을 적고 정해 둔 등급을 돌려준다."""

    def __init__(self, verdict="정상"):
        self.verdict = verdict
        self.names = []

    def __call__(self, path):
        self.names.append(path.name)
        return {"verdict": self.verdict, "reasons": [] if self.verdict == "정상" else ["근거 하나", "근거 둘"]}


@pytest.fixture
def clock():
    return Clock()


def _watcher(clock, scan, **kw):
    return watch.Watcher(scan, cache_dir() / "watch.log", clock=clock, own_dirs=kw.pop("own_dirs", []), **kw)


def _file(folder, name, data=b"x"):
    folder.mkdir(parents=True, exist_ok=True)
    f = folder / name
    f.write_bytes(data)
    return f


def _settle(w, clock):
    clock.now += watch.SETTLE_SECONDS
    w.tick()


def _log():
    p = cache_dir() / "watch.log"
    return p.read_text(encoding="utf-8") if p.exists() else ""


def test_burst_is_scanned_once_after_settle(tmp_path, clock):
    scan = Scan()
    w = _watcher(clock, scan)
    f = _file(tmp_path, "a.bin")
    for _ in range(5):
        w.on_file(f)
        clock.now += watch.SETTLE_SECONDS - 0.5
        w.tick()
    assert scan.names == []
    clock.now += 0.5
    w.tick()
    _settle(w, clock)
    assert scan.names == ["a.bin"]


def test_single_event_waits_for_settle(tmp_path, clock):
    scan = Scan()
    w = _watcher(clock, scan)
    w.on_file(_file(tmp_path, "a.bin"))
    w.tick()
    assert scan.names == []
    _settle(w, clock)
    assert scan.names == ["a.bin"]


def test_waits_while_size_is_changing(tmp_path, clock):
    scan = Scan()
    w = _watcher(clock, scan)
    f = _file(tmp_path, "a.bin")
    w.on_file(f)
    f.write_bytes(b"longer")   # 이벤트 없이 크기만 바뀜
    _settle(w, clock)
    assert scan.names == []
    _settle(w, clock)
    assert scan.names == ["a.bin"]


def test_deleted_before_settle_is_forgotten(tmp_path, clock):
    scan = Scan()
    w = _watcher(clock, scan)
    f = _file(tmp_path, "a.bin")
    w.on_file(f)
    f.unlink()
    _settle(w, clock)
    assert scan.names == [] and w.pending == {}


def test_temp_name_ignored_until_renamed(tmp_path, clock):
    from watchdog.events import DirMovedEvent, FileCreatedEvent, FileMovedEvent
    scan = Scan()
    w = _watcher(clock, scan)
    h = watch._Handler(w, tmp_path)
    for suffix in (".crdownload", ".part", ".partial", ".TMP", ".download"):
        h.dispatch(FileCreatedEvent(str(_file(tmp_path, "setup" + suffix))))
    assert w.pending == {}
    f = _file(tmp_path, "setup.exe")
    h.dispatch(DirMovedEvent(str(tmp_path / "old"), str(tmp_path)))
    h.dispatch(FileMovedEvent(str(tmp_path / "setup.crdownload"), str(f)))
    _settle(w, clock)
    assert scan.names == ["setup.exe"]


def test_own_dirs_ignored_but_siblings_scanned(tmp_path, clock):
    scan = Scan()
    w = _watcher(clock, scan, own_dirs=[tmp_path / "quarantine", tmp_path / "cache"])
    w.on_file(_file(tmp_path / "quarantine", "a.quar"))
    w.on_file(_file(tmp_path / "cache" / "rules", "b.bin"))
    w.on_file(_file(tmp_path / "lab", "c.bin"))
    w.on_file(_file(tmp_path / "cache2", "d.bin"))
    _settle(w, clock)
    assert scan.names == ["c.bin", "d.bin"]


def test_default_own_dirs():
    assert {d.name for d in watch.OWN_DIRS} == {"quarantine", "cache", "rules", "models", "feeds"}


def test_symlink_is_not_scanned(tmp_path, clock, monkeypatch):
    scan = Scan()
    w = _watcher(clock, scan)
    f = _file(tmp_path, "link.bin")
    monkeypatch.setattr(type(f), "is_symlink", lambda self: True)   # 진짜 링크를 만들려면 관리자 권한이 필요함
    w.on_file(f)
    _settle(w, clock)
    assert scan.names == []


def test_queue_is_bounded_and_drops_are_logged(tmp_path, clock, monkeypatch):
    monkeypatch.setattr(watch, "MAX_PENDING", 2)
    scan = Scan()
    w = _watcher(clock, scan)
    files = [_file(tmp_path, f"{i}.bin") for i in range(5)]
    for f in files:
        w.on_file(f)
    w.on_file(files[0])   # 이미 대기 중인 파일은 버리지 않는다
    assert len(w.pending) == 2 and w.dropped == 3
    w.tick()
    w.tick()
    assert _log().count("이벤트 3개 이상 버림") == 1


def test_events_lost_by_windows_are_reported(tmp_path, clock):
    from watchdog.events import EventsLostEvent
    w = _watcher(clock, Scan())
    watch._Handler(w, tmp_path).dispatch(EventsLostEvent(str(tmp_path), is_directory=True))
    w.tick()
    assert w.dropped == 1 and "버림" in _log()


def test_scan_error_is_review_and_watch_goes_on(tmp_path, clock):
    scan = Scan()

    def boom(path):
        if path.name == "bad.bin":
            raise RuntimeError(f"비밀 {path}")
        return scan(path)

    w = _watcher(clock, boom)
    w.on_file(_file(tmp_path, "bad.bin"))
    w.on_file(_file(tmp_path, "ok.bin"))
    _settle(w, clock)
    assert scan.names == ["ok.bin"]
    assert w.counts["검토 필요"] == 1 and w.counts["정상"] == 1
    assert "bad.bin | 검토 필요 | 검사 실패: RuntimeError" in _log()
    assert "비밀" not in _log()


@pytest.mark.parametrize("verdict", ["검토 필요", "의심", "악성"])
def test_log_has_name_and_first_reason_only(tmp_path, clock, capsys, verdict):
    w = _watcher(clock, Scan(verdict))
    w.on_file(_file(tmp_path / "secret_folder", "a.bin"))
    _settle(w, clock)
    for text in (_log(), capsys.readouterr().out):
        assert f"a.bin | {verdict} | 근거 하나" in text
        assert "secret_folder" not in text and "근거 둘" not in text


def test_normal_is_silent(tmp_path, clock, capsys):
    w = _watcher(clock, Scan())
    w.on_file(_file(tmp_path, "a.bin"))
    _settle(w, clock)
    assert _log() == "" and capsys.readouterr().out == ""


def test_text_direction_trick_in_name_is_neutralized(tmp_path, clock):
    w = _watcher(clock, Scan("의심"))
    w.on_file(_file(tmp_path, "a\u202egpj.exe"))
    _settle(w, clock)
    assert "a?gpj.exe" in _log()


@pytest.mark.parametrize("on, verdict, expected", [
    (False, "악성", 0), (True, "악성", 1), (True, "의심", 0), (True, "검토 필요", 0), (True, "정상", 0)])
def test_quarantine_only_malicious_and_only_when_asked(tmp_path, clock, monkeypatch, on, verdict, expected):
    moved = []
    monkeypatch.setattr(quarantine, "quarantine", lambda path, qdir, reason="": moved.append(path.name))
    w = _watcher(clock, Scan(verdict), quarantine_malicious=on)
    w.on_file(_file(tmp_path, "a.bin"))
    _settle(w, clock)
    assert len(moved) == expected


def test_quarantine_failure_stays_malicious_without_path(tmp_path, clock, monkeypatch):
    def boom(path, qdir, reason=""):
        raise PermissionError(13, "denied", str(path))

    monkeypatch.setattr(quarantine, "quarantine", boom)
    w = _watcher(clock, Scan("악성"), quarantine_malicious=True)
    w.on_file(_file(tmp_path / "secret_folder", "a.bin"))
    _settle(w, clock)
    assert w.counts["악성"] == 1
    assert "격리 실패" in _log() and "secret_folder" not in _log()


def test_cache_saved_every_minute(clock, tmp_path):
    cache = result_cache.ResultCache(tmp_path / "r.json", "v")
    cache.put("a" * 64, {"verdict": "정상", "reasons": []})
    w = _watcher(clock, Scan(), cache=cache)
    w.tick()
    assert not cache.path.exists()
    clock.now += watch.SAVE_SECONDS
    w.tick()
    assert cache.path.exists()


class FakeObserver:
    """만들 때 받은 인자만 적고, run이 바로 끝나게 한다."""
    emitters = [threading.Thread()]   # 안 살아 있음

    def __init__(self, **kw):
        FakeObserver.kw = kw

    def schedule(self, handler, folder, recursive): pass
    def start(self): pass
    def stop(self): pass
    def join(self): pass


def test_linux_imports_and_runs_without_winapi(tmp_path, monkeypatch):
    """CI는 ubuntu에서 돈다. 모듈을 새로 불러서 import와 run의 OS 분기를 본다."""
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setitem(sys.modules, "watchdog.observers.winapi", None)   # import하면 ImportError
    spec = importlib.util.spec_from_file_location("watch_on_linux", watch.__file__)
    fresh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fresh)
    monkeypatch.setattr(fresh, "Observer", FakeObserver)
    assert fresh.run(fresh.Watcher(Scan(), cache_dir() / "watch.log", own_dirs=[]), [tmp_path]) is False
    assert FakeObserver.kw == {}


@pytest.mark.skipif(sys.platform != "win32", reason="Windows 알림 종류")
def test_windows_does_not_listen_to_access_time(tmp_path, clock, monkeypatch):
    from watchdog.observers.winapi import FILE_NOTIFY_CHANGE_LAST_ACCESS
    monkeypatch.setattr(watch, "Observer", FakeObserver)
    watch.run(_watcher(clock, Scan()), [tmp_path])
    assert FakeObserver.kw["notify_filter"] and not FakeObserver.kw["notify_filter"] & FILE_NOTIFY_CHANGE_LAST_ACCESS


@pytest.mark.skipif(sys.platform != "win32", reason="정션은 Windows에만 있음")
def test_real_observer_scans_new_file(tmp_path):
    """진짜 관찰자: 새 파일은 검사하고, 정션(폴더 링크) 너머 파일은 안 한다. 검사되거나 15초가 지나면 Ctrl+C처럼 끝낸다."""
    import _winapi
    folder = tmp_path / "watched"
    folder.mkdir()
    _file(tmp_path / "outside", "outside.bin")
    deadline = time.monotonic() + 15
    scanned = []

    class RealWatcher(watch.Watcher):
        def tick(self):
            if not (folder / "new.bin").exists():
                _winapi.CreateJunction(str(tmp_path / "outside"), str(folder / "junction"))
                _file(folder, "new.bin")
            super().tick()
            if scanned or time.monotonic() > deadline:
                raise KeyboardInterrupt

    def scan(path):
        scanned.append(path.name)
        return {"verdict": "정상", "reasons": []}

    assert watch.run(RealWatcher(scan, cache_dir() / "watch.log", own_dirs=[]), [folder]) is True
    assert scanned == ["new.bin"]


def test_cli_watch(tmp_path, monkeypatch, capsys):
    from aidr import __main__ as cli
    monkeypatch.setattr(cli, "DEFAULT_HASHES", [])
    monkeypatch.setattr(cli, "DEFAULT_MODELS", tmp_path / "no_models")
    seen = {}

    def fake_run(watcher, folders, check_decoys):
        seen["folders"] = folders
        seen["own"] = watcher.own_dirs
        f = _file(tmp_path / "w", "a.txt", b"hello")
        seen["verdict"] = watcher.scan(f)["verdict"]
        watcher._check(f)
        return True

    monkeypatch.setattr(watch, "run", fake_run)
    (tmp_path / "w").mkdir()
    assert main(["watch", str(tmp_path / "w"), "--no-extra-rules"]) == 0
    assert seen["folders"] == [tmp_path / "w"] and seen["verdict"] == "정상"
    assert cache_dir().resolve() in seen["own"]
    out = capsys.readouterr().out
    assert "검사 1개, 버린 이벤트 0개" in out

    monkeypatch.setattr(cli.Path, "home", lambda: tmp_path)
    (tmp_path / "Downloads").mkdir()
    assert main(["watch", "--no-extra-rules"]) == 0
    assert seen["folders"] == [tmp_path / "Downloads"]
    assert main(["watch", str(tmp_path / "missing")]) == 2
