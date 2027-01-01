"""1/2 전체 감사에서 나온 항목들. 번호는 감사 보고서 번호."""
import json
import urllib.request

import pytest

from aidr import emulate, exec_guard as g, feeds, ml_score, result_cache, scanner, yara_scan
from aidr.ml_score import MLError, Model


# 1 (검증 3에서 바뀜): 64MB 이하 파일은 한 번 읽은 바이트로 해시와 검사를 다 한다 → 검사 도중 바꿔도 결과는 본 내용의 해시에 붙는다
class SwapModel:
    """ML 단계에서 파일 내용을 바꿔 버린다 (검사 도중 바꿔치기)."""
    def __init__(self, path):
        self.path = path
        self.seen = None

    def level_of(self, path, info=None, data=None):
        self.seen = data
        self.path.write_bytes(self.path.read_bytes() + b"changed")
        return None


def _pe(path):
    data = bytearray(0x80)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x40).to_bytes(4, "little")
    data[0x40:0x44] = b"PE\x00\x00"
    path.write_bytes(bytes(data))
    return path


def test_small_file_hash_matches_what_was_scanned(tmp_path):
    import hashlib
    f = _pe(tmp_path / "a.exe")
    original = f.read_bytes()
    model = SwapModel(f)
    cache = result_cache.ResultCache(None, "v")
    r = scanner.scan_file(f, set(), model=model, cache=cache)
    assert model.seen == original                      # ML이 본 바이트 = 해시를 잰 바이트
    assert r["sha256"] == hashlib.sha256(original).hexdigest()
    assert "검사하는 동안 파일이 바뀜" not in r["reasons"]
    assert list(cache.data) == [r["sha256"]]           # 본 내용의 해시로 캐시에 남는다


# 6: 파일 하나의 예외가 폴더 검사 전체를 멈추지 않는다
def test_one_file_exception_does_not_stop_folder(tmp_path, monkeypatch):
    (tmp_path / "a.txt").write_text("a", encoding="utf-8")
    (tmp_path / "b.txt").write_text("b", encoding="utf-8")
    real = scanner.scan_file

    def flaky(path, *a, **kw):
        if path.name == "a.txt":
            raise BufferError("cannot close exported pointers exist")
        return real(path, *a, **kw)

    monkeypatch.setattr(scanner, "scan_file", flaky)
    out = scanner.scan_folder(tmp_path, set())
    by = {r["path"].replace("\\", "/").rsplit("/", 1)[-1]: r for r in out["results"]}
    assert by["a.txt"]["verdict"] == "검토 필요" and by["a.txt"]["reasons"] == ["검사 실패: BufferError"]
    assert by["b.txt"]["verdict"] == "정상"


# 6: 큰 파일 YARA 시간 초과가 BufferError로 바뀌지 않는다 (조각을 놓는다)
class TimeoutRules:
    def match(self, data=None, timeout=None):
        memoryview(data)   # 조각을 실제로 쓴다
        raise yara.TimeoutError("timeout")


yara = pytest.importorskip("yara")


def test_partial_yara_timeout_is_yara_error_not_buffer_error(tmp_path, monkeypatch):
    monkeypatch.setattr(yara_scan, "FULL_SCAN_MAX", 1024)
    monkeypatch.setattr(yara_scan, "WINDOW", 256)
    f = tmp_path / "big.bin"
    f.write_bytes(b"x" * 4096)
    with pytest.raises(yara.TimeoutError):
        yara_scan.match_file(TimeoutRules(), f, info={})


# 7: 못 읽은 하위 폴더는 결과에 검토 필요로 남는다
def test_unreadable_subfolder_is_reported(tmp_path, monkeypatch):
    (tmp_path / "ok.txt").write_text("a", encoding="utf-8")
    real_walk = scanner.os.walk

    def walk(top, onerror=None, **kw):
        err = PermissionError(13, "Access is denied")
        err.filename = str(tmp_path / "locked")
        onerror(err)
        yield from real_walk(top, onerror=onerror, **kw)

    monkeypatch.setattr(scanner.os, "walk", walk)
    out = scanner.scan_folder(tmp_path, set())
    locked = [r for r in out["results"] if r["path"].endswith("locked")]
    assert locked and locked[0]["verdict"] == "검토 필요" and locked[0]["reasons"][0].startswith("폴더를 읽지 못함")


# 5: 기계 종류를 못 읽으면 '대상 아님'이 아니라 ML 판정 실패
class Booster:
    def predict(self, x):
        raise RuntimeError("불리면 안 됨")


@pytest.mark.parametrize("machine", [None, "", "IMAGE_FILE_MACHINE_UNKNOWN", 332])
def test_missing_machine_is_ml_error(monkeypatch, machine):
    monkeypatch.setattr(ml_score.isolate, "extract_pe_raw", lambda p, info=None, data=None: {"header": {"coff": {"machine": machine}}})
    with pytest.raises(MLError):
        Model(Booster(), {}, object()).level_of("x")


# 4: 악성 해시·관리자 악성 판정은 DLL·Windows·Store 갈래에서도 먼저 막는다
class Port:
    closed = False


class Sig:
    def check(self, p):
        return {"status": "Valid", "type": "Authenticode", "signer": "CN=Some Vendor", "root": "AA" * 20}


class Base:
    def has(self, sha):
        return True   # Windows 기준선에 있어도

    def known_path(self, p):
        return True


class Allow:
    def consume(self, sha):
        return False


def _guard(**kw):
    rec, notes = [], []
    guard = g.Guard(Port(), kw.pop("scan", lambda p: {"path": str(p), "verdict": "정상", "reasons": [], "sha256": "s"}),
                    Sig(), Base(), Allow(), kw.pop("requests", None), {}, notes.append, kw.pop("record", rec.append),
                    sha256=lambda p: "bad" if "evil" in str(p).lower() else "ok", **kw)
    return guard, rec, notes


@pytest.mark.parametrize("p", ["C:\\Users\\u\\evil.dll", "C:\\Windows\\System32\\evil.exe"])
def test_denied_hash_blocks_every_branch(p):
    denied = lambda sha, path: {"path": path, "verdict": "악성", "reasons": ["악성 해시 목록과 일치"], "sha256": sha} if sha == "bad" else None
    guard, _, _ = _guard(denied=denied)
    ok, result = guard.judge(p)
    assert ok is False and result["verdict"] == "악성"
    assert guard.judge("C:\\Users\\u\\good.dll") == (True, None)


# 3: 허용 뒤 검사가 실패하면 검토 필요로 기록된다
def test_later_scan_failure_is_recorded():
    import time

    def boom(p):
        raise RuntimeError("x")

    guard, rec, _ = _guard(scan=boom)
    guard._later("C:\\Program Files\\App\\app.exe")
    for _ in range(50):
        if rec:
            break
        time.sleep(0.02)
    assert rec and rec[0]["verdict"] == "검토 필요" and rec[0]["reasons"][0].startswith("허용 뒤 검사 실패")


# 16: 기록 저장이 실패해도 확인 요청 알림은 나간다
class Requests:
    def create(self, result):
        return "0123456789abcdef"


def test_record_failure_still_notifies():
    def bad_record(result):
        raise OSError("locked")

    guard, _, notes = _guard(requests=Requests(), record=bad_record)
    warns = []
    guard.warn = warns.append
    guard._request({"path": "a.exe", "verdict": "의심", "reasons": ["r"], "sha256": "s"})
    assert notes == ["0123456789abcdef"] and warns and warns[0].startswith("기록 저장 실패")


# 14: 받기 실패가 이어져 멈추면 failed
class FailPort:
    closed = False

    def get(self):
        raise OSError(31, "fail")


def test_run_marks_failed_after_repeated_errors():
    guard, _, _ = _guard()
    guard.port = FailPort()
    guard.warn = lambda text: None
    guard.run(retry_wait=0, max_failures=3)
    assert guard.failed is True


# 8, 30: 에뮬레이션 한쪽이라도 실패하면 정상이 아니라 검토 필요, 해시는 분석한 바이트로
def test_emulation_partial_failure_is_review(tmp_path):
    f = _pe(tmp_path / "a.exe")

    def run(task, data, timeout):
        if task == "capa":
            raise emulate.EmulateError("capa 실패: MemoryError")
        return {"processes": [], "api_calls": 3}

    import hashlib
    r = emulate.analyze(f, run=run)
    assert r["grade"] == "검토 필요" and r["reasons"][-1] == "다 보지 못함: capa 실패"
    assert r["sha256"] == hashlib.sha256(f.read_bytes()).hexdigest()


def test_emulation_stopped_midway_is_review(tmp_path):
    f = _pe(tmp_path / "a.exe")
    r = emulate.analyze(f, run=lambda task, data, timeout: {"errors": ["unsupported_api"]} if task == "emulate" else {"capabilities": []})
    assert r["grade"] == "검토 필요"


# 24: 로컬 LLM 요청은 시스템 프록시를 쓰지 않는다
def test_llm_opener_has_no_proxy():
    from aidr import dual_llm
    # 빈 ProxyHandler를 주면 기본 ProxyHandler(시스템 프록시)가 빠진다
    assert not any(isinstance(h, urllib.request.ProxyHandler) and h.proxies for h in dual_llm._NO_PROXY.handlers)


# 27: 악성 해시 목록은 코드 위치가 아니라 C:\airm\feeds (또는 AIDR_FEEDS_DIR)
def test_feed_path_is_fixed_not_code_relative(monkeypatch):
    import importlib
    from pathlib import PureWindowsPath
    monkeypatch.delenv("AIDR_FEEDS_DIR", raising=False)
    fresh = importlib.reload(feeds)
    try:
        assert str(PureWindowsPath(str(fresh.DEFAULT_OUT)).parent).lower() == r"c:\airm\feeds"
    finally:
        importlib.reload(feeds)


# 32: 판정 라이브러리 버전이 바뀌면 캐시 버전도 바뀐다
def test_cache_version_includes_packages(monkeypatch):
    from importlib import metadata
    real = metadata.version
    a = result_cache.version()
    monkeypatch.setattr(metadata, "version", lambda name: "999" if name == "yara-python" else real(name))
    assert result_cache.version() != a


# 20: confirm try는 검토 필요에도 확인 요청을 만든다
def test_confirm_try_makes_request_for_review(tmp_path, monkeypatch, capsys):
    from aidr import __main__ as m
    f = tmp_path / "a.exe"
    f.write_bytes(b"x")
    monkeypatch.setattr(m, "_load_engines", lambda args, **kw: (set(), None, None, None))
    monkeypatch.setattr(m, "scan_file", lambda *a, **kw: {"path": str(f), "verdict": "검토 필요", "reasons": ["r"],
                                                          "sha256": "ab" * 32, "signals": [], "checks": []})
    assert m.main(["confirm", "try", str(f)]) == 0
    out = capsys.readouterr().out.strip()
    assert out != "확인 필요 없음" and len(out) == 16


# 10: 앱 상태에 파서 격리 상태가 들어간다
def test_state_has_sandbox(capsys):
    from aidr.__main__ import main
    assert main(["state"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert set(data["sandbox"]) == {"ready", "mode"}
