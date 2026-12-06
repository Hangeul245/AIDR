import io
import json
import sys

import pytest

from aidr import isolate, isolate_worker, pe_features
from aidr.isolate import IsolationError

FAKE = '''
import json, os, sys
task = sys.argv[1]
data = sys.stdin.buffer.read()
if task == "echo":
    print(json.dumps({"ok": True, "result": {"n": len(data)}}))
elif task == "loop":
    while True:
        pass
elif task == "crash":
    os._exit(3)
elif task == "garbage":
    print("not json")
elif task == "list":
    print("[1, 2]")
'''


@pytest.fixture
def fake(tmp_path, monkeypatch):
    p = tmp_path / "fake_worker.py"
    p.write_text(FAKE, encoding="utf-8")
    monkeypatch.setattr(isolate, "WORKER_CMD", [sys.executable, str(p)])


def test_result_comes_back(fake):
    assert isolate.run_isolated("echo", b"abc") == {"ok": True, "result": {"n": 3}}


def test_timeout_is_isolation_error(fake):
    with pytest.raises(IsolationError, match="시간 초과"):
        isolate.run_isolated("loop", b"", timeout=1)


def test_crash_is_isolation_error(fake):
    with pytest.raises(IsolationError, match="비정상 종료"):
        isolate.run_isolated("crash", b"")


def test_not_json_is_isolation_error(fake):
    with pytest.raises(IsolationError, match="JSON"):
        isolate.run_isolated("garbage", b"")


def test_not_dict_is_isolation_error(fake):
    with pytest.raises(IsolationError, match="형식"):
        isolate.run_isolated("list", b"")


def test_real_worker_rejects_unknown_task():
    with pytest.raises(IsolationError, match="비정상 종료"):
        isolate.run_isolated("no_such_task", b"")


def test_worker_reports_feature_error(monkeypatch, capsys):
    def boom(data):
        raise pe_features.FeatureError("추출 실패: ValueError")
    monkeypatch.setattr(isolate_worker, "TASKS", {"pe_raw": boom})
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"MZ")))
    assert isolate_worker.main(["pe_raw"]) == 0
    assert json.loads(capsys.readouterr().out) == {"ok": False, "error": "추출 실패: ValueError"}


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
