import threading

from aidr import proc_watch
from aidr.proc_watch import ProcStart, Recent, parse

IMAGE = "\\Device\\HarddiskVolume3\\Windows\\notepad.exe"


def _event(pid="30660", ppid="17068", image=IMAGE, event_id=1):
    return (event_id, {"ProcessID": pid, "ParentProcessID": ppid, "ImageName": image})


def _p(t, name="a.exe"):
    return ProcStart(time=t, pid=1, ppid=0, name=name)


def test_parse_process_start():
    assert parse(_event(), 5.0) == ProcStart(time=5.0, pid=30660, ppid=17068, name="notepad.exe")


def test_parse_keeps_only_file_name():
    assert "\\" not in parse(_event(), 0.0).name


def test_parse_rejects_bad_events():
    bad = [
        "abc",                                   # 튜플 아님
        (1,),                                    # 칸 수가 다름
        _event(event_id=2),                      # 프로세스 시작이 아님
        (1, ["not", "dict"]),                    # 내용물이 dict 아님
        (1, {}),                                 # 키 없음
        _event(pid="x"),                         # 숫자 아님
        _event(ppid=None),
        _event(image=None),                      # 이름 없음
    ]
    for e in bad:
        assert parse(e, 0.0) is None, e


def test_recent_keeps_only_window():
    now = [0.0]
    r = Recent(clock=lambda: now[0])
    r.add(_p(0.0, "old.exe"))
    r.add(_p(50.0, "new.exe"))
    now[0] = 60.0
    assert [p.name for p in r.since(30)] == ["new.exe"]


def test_recent_drops_oldest_when_full():
    r = Recent(max_items=3, clock=lambda: 0.0)
    for i in range(5):
        r.add(_p(0.0, f"{i}.exe"))
    assert [p.name for p in r.since(10)] == ["2.exe", "3.exe", "4.exe"]


def test_recent_is_safe_from_two_threads():
    r = Recent(max_items=10000, clock=lambda: 0.0)

    def push():
        for _ in range(1000):
            r.add(_p(0.0))

    threads = [threading.Thread(target=push) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(r.since(1)) == 4000


def test_is_admin_false_off_windows(monkeypatch):
    monkeypatch.setattr(proc_watch.sys, "platform", "linux")
    assert proc_watch.is_admin() is False


def test_etw_source_feeds_recent():
    r = Recent(clock=lambda: 0.0)
    src = proc_watch.EtwSource(r)
    src._on_event(_event())
    src._on_event("garbage")
    assert [p.name for p in r.since(10 ** 9)] == ["notepad.exe"]