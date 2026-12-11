import io
import json
import sys

import pytest

from aidr import isolate, isolate_worker, pe_features
from aidr.isolate import IsolationError

FAKE = '''
import json, os, sys
inp, out = sys.stdin.buffer, sys.stdout.buffer
while True:
    header = inp.readline()
    if not header:
        break
    req = json.loads(header)
    data = inp.read(req["size"])
    task = req["task"]
    if task == "echo":
        out.write(json.dumps({"ok": True, "result": {"n": len(data), "pid": os.getpid()}}).encode() + b"\\n")
    elif task == "loop":
        while True:
            pass
    elif task == "crash":
        os._exit(3)
    elif task == "garbage":
        out.write(b"not json\\n")
    elif task == "list":
        out.write(b"[1, 2]\\n")
    out.flush()
'''


@pytest.fixture
def worker(tmp_path):
    p = tmp_path / "fake_worker.py"
    p.write_text(FAKE, encoding="utf-8")
    w = isolate.Worker([sys.executable, str(p)])
    yield w
    w.close()


def test_result_comes_back(worker):
    assert worker.request("echo", b"abc")["result"]["n"] == 3


def test_worker_is_reused(worker):
    pids = {worker.request("echo", b"x")["result"]["pid"] for _ in range(3)}
    assert len(pids) == 1
    assert worker.started == 1


def test_timeout_then_new_worker(worker):
    with pytest.raises(IsolationError, match="시간 초과"):
        worker.request("loop", b"", timeout=1)
    assert worker.request("echo", b"ab")["result"]["n"] == 2
    assert worker.started == 2


def test_crash_then_new_worker(worker):
    with pytest.raises(IsolationError, match="비정상 종료"):
        worker.request("crash", b"")
    assert worker.request("echo", b"ab")["result"]["n"] == 2
    assert worker.started == 2


def test_not_json_is_isolation_error(worker):
    with pytest.raises(IsolationError, match="JSON"):
        worker.request("garbage", b"")


def test_not_dict_is_isolation_error(worker):
    with pytest.raises(IsolationError, match="형식"):
        worker.request("list", b"")


def test_real_worker_rejects_unknown_task():
    with pytest.raises(IsolationError, match="비정상 종료"):
        isolate.run_isolated("no_such_task", b"")


def test_print_in_task_does_not_break_protocol():
    code = ("import sys; from aidr import isolate_worker as w; "
            "w.TASKS['noisy'] = lambda d: print('noise', flush=True) or {'n': len(d)}; sys.exit(w.main())")
    w = isolate.Worker([sys.executable, "-c", code])
    try:
        assert w.request("noisy", b"ab") == {"ok": True, "result": {"n": 2}}
    finally:
        w.close()


def test_serve_reports_feature_error(monkeypatch):
    def boom(data):
        raise pe_features.FeatureError("추출 실패: ValueError")
    monkeypatch.setattr(isolate_worker, "TASKS", {"pe_raw": boom})
    out = io.BytesIO()
    assert isolate_worker.serve(io.BytesIO(b'{"task": "pe_raw", "size": 2}\nMZ'), out) == 0
    assert json.loads(out.getvalue()) == {"ok": False, "error": "추출 실패: ValueError"}


def test_serve_rejects_bad_header():
    assert isolate_worker.serve(io.BytesIO(b"garbage\n"), io.BytesIO()) == 2


def test_extract_pe_raw_maps_failures(tmp_path, monkeypatch):
    f = tmp_path / "a.exe"
    f.write_bytes(b"MZ")

    def hang(task, data, timeout):
        raise IsolationError("시간 초과 (30초)")
    monkeypatch.setattr(isolate, "run_isolated", hang)
    with pytest.raises(pe_features.FeatureError, match="격리 실패"):
        isolate.extract_pe_raw(f)

    monkeypatch.setattr(isolate, "run_isolated", lambda t, d, timeout: {"ok": False, "error": "<script>"})
    with pytest.raises(pe_features.FeatureError) as e:
        isolate.extract_pe_raw(f)
    assert "<script>" not in str(e.value)


def test_run_task_script(tmp_path):
    p = tmp_path / "a.ps1"
    p.write_text("Write-Output hi", encoding="utf-8")
    assert isolate.run_task("script", p) == {"signals": [], "decoded": 0}


def test_run_task_bad_result_is_isolation_error(tmp_path, monkeypatch):
    p = tmp_path / "a.ps1"
    p.write_bytes(b"x")
    monkeypatch.setattr(isolate, "run_isolated", lambda task, data, timeout: {"ok": False, "error": "<공격자>"})
    with pytest.raises(IsolationError) as e:
        isolate.run_task("script", p)
    assert "공격자" not in str(e.value)


def test_unknown_sandbox_mode_is_required(monkeypatch):
    monkeypatch.setenv("AIDR_SANDBOX", "아무거나")
    assert isolate.sandbox_mode() == "required"


def test_required_without_sandbox_never_starts_plain_process(monkeypatch):
    from aidr import sandbox
    monkeypatch.setenv("AIDR_SANDBOX", "required")
    monkeypatch.setattr(sandbox, "ready", lambda: False)
    w = isolate.Worker()
    with pytest.raises(IsolationError, match="AppContainer"):
        w.request("script", b"x")
    assert w.proc is None


def test_off_uses_plain_process(monkeypatch):
    from aidr import sandbox
    monkeypatch.setenv("AIDR_SANDBOX", "off")
    monkeypatch.setattr(sandbox, "ready", lambda: True)
    monkeypatch.setattr(sandbox, "spawn", lambda argv: pytest.fail("off인데 컨테이너를 씀"))
    w = isolate.Worker()
    try:
        assert w.request("script", b"Write-Output hi")["ok"] is True
    finally:
        w.close()


def test_auto_uses_sandbox_when_ready(monkeypatch):
    import subprocess
    from aidr import sandbox
    used = []

    def fake_spawn(argv):
        used.append(argv)
        return subprocess.Popen(isolate.WORKER_CMD, stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    monkeypatch.setenv("AIDR_SANDBOX", "auto")
    monkeypatch.setattr(sandbox, "ready", lambda: True)
    monkeypatch.setattr(sandbox, "spawn", fake_spawn)
    w = isolate.Worker()
    try:
        assert w.request("script", b"Write-Output hi")["ok"] is True
    finally:
        w.close()
    assert len(used) == 1


def test_launch_failure_is_isolation_error(monkeypatch):
    from aidr import sandbox

    def boom(argv):
        raise OSError("CreateProcess 실패")

    monkeypatch.setenv("AIDR_SANDBOX", "auto")
    monkeypatch.setattr(sandbox, "ready", lambda: True)
    monkeypatch.setattr(sandbox, "spawn", boom)
    with pytest.raises(IsolationError, match="띄우지 못함"):
        isolate.Worker().request("script", b"x")


def test_timeout_grows_with_size():
    assert isolate.timeout_for(0) == isolate.BASE_TIMEOUT
    assert isolate.timeout_for(20 * 1024 * 1024) == 35
    assert isolate.timeout_for(64 * 1024 * 1024) == 79


def test_request_uses_size_based_timeout(worker, monkeypatch):
    seen = []
    real_join = isolate.threading.Thread.join

    def spy(self, timeout=None):
        seen.append(timeout)
        return real_join(self, timeout)

    monkeypatch.setattr(isolate.threading.Thread, "join", spy)
    worker.request("echo", b"x" * (2 * 1024 * 1024))
    assert seen[0] == isolate.timeout_for(2 * 1024 * 1024)
