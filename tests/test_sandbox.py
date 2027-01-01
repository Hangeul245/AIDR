"""AppContainer + Job Object 실행기. Windows에서 python -m aidr.sandbox setup을 한 뒤에만 돈다."""
import subprocess
import sys
import time
from pathlib import Path

import pytest

from aidr import isolate, sandbox


@pytest.fixture(scope="module")
def container():
    if sys.platform != "win32" or not sandbox.EMBED_PYTHON.is_file():
        pytest.skip("Windows + 임베디드 Python 필요")
    if not sandbox.ready():
        # 임베디드 Python은 있는데 점검 표시만 없으면 조용히 건너뛰지 않는다 (0.1.3 2차 검증 5)
        pytest.fail("점검 통과 표시 없음: python -m aidr.sandbox status (권한이 없다고 나오면 setup)")
    rc, out = sandbox.run("print('ok')")
    if out.strip() != "ok":
        pytest.skip("python -m aidr.sandbox setup 필요")


def test_worker_runs_in_container(container, monkeypatch):
    monkeypatch.setenv("AIDR_SANDBOX", "required")
    w = isolate.Worker()
    try:
        assert w.request("script", b"Write-Output hi") == {"ok": True, "result": {"signals": [], "decoded": 0}}
        assert isinstance(w.proc, sandbox.ContainerProcess)
    finally:
        w.close()


def test_cannot_read_user_file(container, tmp_path):
    probe = Path.home() / "aidr_sandbox_test_probe.txt"
    probe.write_text("x", encoding="ascii")
    try:
        _, out = sandbox.run(sandbox.PROBE_READ, data=str(probe).encode() + b"\n")
    finally:
        probe.unlink(missing_ok=True)
    assert out.startswith("blocked")


def test_cannot_connect(container):
    _, out = sandbox.run(sandbox.PROBE_NET)
    assert out.startswith("blocked")


def test_cannot_start_child_process(container):
    _, out = sandbox.run(sandbox.PROBE_CHILD)
    assert out.startswith("blocked")


def test_memory_limit(container):
    _, out = sandbox.run(sandbox.PROBE_MEMORY.format(mb=256), memory_mb=128)
    assert "allocated" not in out


def test_killed_when_parent_dies(container):
    code = (f"import sys, time; sys.path.insert(0, {str(sandbox.REPO)!r}); from aidr import sandbox; "
            "p = sandbox.spawn([str(sandbox.EMBED_PYTHON), '-c', 'import time; time.sleep(60)']); "
            "print(p.pid, flush=True); time.sleep(60)")
    parent = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE)
    pid = int(parent.stdout.readline())
    assert sandbox.is_alive(pid)
    parent.kill()
    parent.wait()
    for _ in range(50):
        if not sandbox.is_alive(pid):
            break
        time.sleep(0.1)
    assert not sandbox.is_alive(pid)


def test_kill_ends_container_worker(container, monkeypatch):
    monkeypatch.setenv("AIDR_SANDBOX", "required")
    w = isolate.Worker()
    try:
        w.request("script", b"x")
        pid = w.proc.pid
        w.kill()
        assert not sandbox.is_alive(pid)
    finally:
        w.close()
