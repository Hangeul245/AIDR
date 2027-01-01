"""1/2 0.1.3 패치 검증에서 나온 항목들. 번호는 검증 보고서 번호."""
import hashlib
import json

import pytest

from aidr import confirm, emulate, exec_guard as g, filelock, ml_score, report, result_cache, review, sandbox, scanner
from aidr.ml_score import MLError, Model


def _pe(path, extra=b""):
    data = bytearray(0x80)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x40).to_bytes(4, "little")
    data[0x40:0x44] = b"PE\x00\x00"
    path.write_bytes(bytes(data) + extra)
    return path


# 1: 실행(run)마다 남은 Speakeasy 오류도 모은다 → 정상으로 안 나옴
def test_run_level_errors_are_collected():
    out = emulate._summarize({"runs": [{"error": {"type": "unsupported_api", "pc": 1}, "events": []}]})
    assert out["errors"] == ["unsupported_api"]


def test_emulation_stopped_by_limit_is_review(tmp_path):
    f = _pe(tmp_path / "a.exe")

    def run(task, data, timeout):
        if task == "emulate":
            return {"processes": [], "errors": ["per_run_time_limit"]}
        return {"capabilities": []}

    r = emulate.analyze(f, run=run)
    assert r["grade"] == "검토 필요" and any("한도" in x for x in r["reasons"])


# 2: 준비됨은 점검을 통과한 표시가 있을 때만
def test_sandbox_ready_needs_marker(tmp_path, monkeypatch):
    py = tmp_path / "python.exe"
    py.write_bytes(b"")
    monkeypatch.setenv("AIDR_SANDBOX_STATE", str(tmp_path / "cache"))
    monkeypatch.setattr(sandbox, "EMBED_PYTHON", py)
    monkeypatch.setattr(sandbox.sys, "platform", "win32")
    assert sandbox.ready() is False                      # 파일만 있고 점검 안 함
    assert sandbox._mark(True) and sandbox.ready() is True
    monkeypatch.setattr(sandbox, "EMBED_PYTHON", tmp_path / "other" / "python.exe")
    assert sandbox.ready() is False                      # 다른 Python으로 점검한 표시
    monkeypatch.setattr(sandbox, "EMBED_PYTHON", py)
    assert sandbox._mark(False) and sandbox.ready() is False


# 12: 설치본과 개발본의 프로필 이름이 다르다
def test_profile_name_differs_for_installed_copy(tmp_path):
    assert sandbox._profile_name(tmp_path) == "aidr.parser"
    (tmp_path / "embed-python").mkdir()
    assert sandbox._profile_name(tmp_path) == "aidr.parser.app"


# 3: 모든 검사가 해시를 잰 바이트를 본다
def test_yara_and_extract_see_hashed_bytes(tmp_path, monkeypatch):
    f = tmp_path / "a.ps1"
    f.write_bytes(b"Write-Output 1")
    seen = {}

    def match(rules, path, timeout=10, info=None, body_end=None, data=None):
        seen["yara"] = data
        path.write_bytes(b"changed")      # YARA 도중 바꿔치기
        return []

    monkeypatch.setattr(scanner, "match_file", match)
    monkeypatch.setattr(scanner.isolate, "run_task", lambda task, path, data=None: seen.setdefault("extract", data) and {"signals": []})
    r = scanner.scan_file(f, set(), rules=object())
    assert seen["yara"] == seen["extract"] == b"Write-Output 1"
    assert r["sha256"] == hashlib.sha256(b"Write-Output 1").hexdigest()


class GrowModel:
    def __init__(self, path):
        self.path = path

    def level_of(self, path, info=None, data=None):
        self.path.write_bytes(self.path.read_bytes() + b"more")
        return None


def _big_changing(tmp_path, monkeypatch):
    import contextlib

    @contextlib.contextmanager
    def busy(path, quiet=False):   # 누가 쓰는 중이라 못 잡은 경우 (Windows에서는 진짜 잠금이 쓰기를 막아서 흉내 낸다)
        yield False

    f = _pe(tmp_path / "big.exe", b"x" * 64)
    monkeypatch.setattr(scanner, "MAX_BYTES", 32)
    monkeypatch.setattr(scanner.filelock, "hold", busy)
    return f


def test_big_file_changed_is_review_not_cached_not_queued(tmp_path, monkeypatch):
    f = _big_changing(tmp_path, monkeypatch)
    cache = result_cache.ResultCache(None, "v")
    r = scanner.scan_file(f, set(), model=GrowModel(f), cache=cache)
    assert r["verdict"] == "검토 필요" and "검사하는 동안 파일이 바뀜" in r["reasons"] and r["unstable"]
    assert cache.data == {}
    rv = review.Reviews(tmp_path / "r.json", tmp_path / "log.jsonl")
    assert rv.add(r) is False                        # 9: 바뀌기만 한 파일은 검토 대기에 쌓이지 않는다
    assert rv.add(dict(r, verdict="의심")) is True   # 2차 7: 근거가 있는 의심은 남긴다


def test_admin_normal_does_not_cover_changed_file(tmp_path, monkeypatch):
    f = _big_changing(tmp_path, monkeypatch)
    from aidr.hashes import sha256_file
    sha = sha256_file(f)

    class Decided:
        def lookup(self, s):
            return "정상" if s == sha else None

    r = scanner.scan_file(f, set(), model=GrowModel(f), review=Decided())
    assert r["verdict"] == "검토 필요" and not r.get("reviewed")


def test_locked_big_file_skips_second_hash(tmp_path, monkeypatch):
    f = _pe(tmp_path / "big.exe", b"x" * 64)
    monkeypatch.setattr(scanner, "MAX_BYTES", 32)
    import contextlib

    @contextlib.contextmanager
    def locked(path, quiet=False):
        yield True

    monkeypatch.setattr(scanner.filelock, "hold", locked)
    monkeypatch.setattr(scanner, "_changed", lambda *a: pytest.fail("잡아 둔 파일은 다시 재지 않음"))
    assert scanner.scan_file(f, set())["verdict"] is not None


def test_guard_holds_file_while_judging(monkeypatch):
    from test_exec_guard import make
    calls = []
    import contextlib

    @contextlib.contextmanager
    def hold(path, quiet=False):
        calls.append((path, quiet))
        yield True

    monkeypatch.setattr(g.filelock, "hold", hold)
    guard, _, _ = make()
    guard.judge("C:\\Windows\\System32\\a.dll")
    assert calls == [("C:\\Windows\\System32\\a.dll", True)]   # 잠금 실패가 곧 차단이 되지 않게 quiet


@pytest.mark.skipif(__import__("sys").platform == "win32", reason="Windows에서는 실제로 잡는다 (아래 테스트)")
def test_filelock_is_noop_off_windows(tmp_path):
    f = tmp_path / "a"
    f.write_bytes(b"1")
    with filelock.hold(f) as locked:
        assert locked is False
        f.write_bytes(b"2")


# 4: AI 분석 예외가 이미 나온 결과를 지우지 않는다
class BoomAgent:
    def __init__(self, after_gray):
        self.after_gray = after_gray

    def review(self, path, result, data=None):
        if self.after_gray:
            result["fast_verdict"] = result["verdict"]
        raise RuntimeError("llm")


@pytest.mark.parametrize("after_gray", [True, False])
def test_ai_exception_keeps_scan_result(tmp_path, monkeypatch, after_gray):
    (tmp_path / "a.txt").write_text("a", encoding="utf-8")
    monkeypatch.setattr(scanner, "match_file", lambda *a, **kw: [("r", "medium")])
    plain = scanner.scan_folder(tmp_path, set(), rules=object())["results"][0]
    out = scanner.scan_folder(tmp_path, set(), rules=object(), agent=BoomAgent(after_gray))["results"][0]
    assert out["sha256"] == plain["sha256"] and out["sha256"]
    assert scanner.ORDER[out["verdict"]] >= scanner.ORDER[plain["verdict"]]
    assert "AI 분석 실패: RuntimeError" in out["reasons"]


# 5: 낮은 등급이 와도 더 높은 등급과 근거를 지킨다
def test_review_keeps_higher_grade(tmp_path):
    rv = review.Reviews(tmp_path / "r.json", tmp_path / "log.jsonl")
    rv.add({"path": "a.exe", "sha256": "a" * 64, "verdict": "의심", "reasons": ["원래 근거"]})
    rv.add({"path": "a.exe", "sha256": "a" * 64, "verdict": "검토 필요", "reasons": ["에뮬레이션: 다 보지 못함"]})
    item = rv.items["a" * 64]
    assert item["grade"] == "의심" and item["reasons"] == ["원래 근거"] and item["count"] == 2


# 6: 받기 스레드가 예상 밖 예외로 죽어도 failed
def test_guard_run_unexpected_exception_sets_failed():
    from test_exec_guard import Allow, Baseline, DEVICES, Port, Requests, Signer, sha

    class Weird(Port):
        closed = False

        def get(self):
            raise ValueError("bad message")

    warns = []
    guard = g.Guard(Weird(), None, Signer({}), Baseline(), Allow(), Requests(), DEVICES, print, print, sha256=sha, warn=warns.append)
    guard.run(retry_wait=0)
    assert guard.failed is True and warns[-1] == "실행 검사가 예외로 멈춤: ValueError"


# 7: 확인 요청을 못 만들어도 기록과 경고는 남는다
def test_request_failure_still_records_and_warns():
    from test_exec_guard import Allow, Baseline, DEVICES, Port, Signer, sha

    class BadRequests:
        def create(self, r):
            raise PermissionError("confirm 폴더")

    rec, notes, warns = [], [], []
    guard = g.Guard(Port(), None, Signer({}), Baseline(), Allow(), BadRequests(), DEVICES, notes.append, rec.append,
                    sha256=sha, warn=warns.append)
    r = {"path": "C:\\Users\\u\\a.exe", "verdict": "의심", "reasons": ["x"], "sha256": "s"}
    guard._request(r)
    assert rec == [r] and notes == [] and warns and "a.exe 차단됨" in warns[0]


# 8: 빠진 엔진이 리포트(HTML·기록)에도 남는다
def test_missing_engines_reach_report_and_html():
    rep = report.build({"results": [], "missing_engines": ["ML 모델"], "root": "x", "scanned_at": None})
    assert rep["missing_engines"] == ["ML 모델"]
    assert "기능 축소" in report.render_html(rep)
    assert "기능 축소" not in report.render_html(report.build({"results": [], "root": "x"}))


def test_load_engines_warns_for_watch_and_guard(tmp_path, capsys, monkeypatch):
    import argparse
    from aidr import __main__ as m
    monkeypatch.setenv("AIDR_CACHE_DIR", str(tmp_path))
    empty = tmp_path / "h.txt"
    empty.write_text("", encoding="utf-8")
    args = argparse.Namespace(hashes=[empty], rules=tmp_path / "none.yar", no_extra_rules=True,
                              models=tmp_path / "none", no_cache=True)
    m._load_engines(args, trust_disk=False)
    assert "기능 축소: YARA 규칙, ML 모델" in capsys.readouterr().err


# 10: 머리 정보 중간 값이 dict가 아니어도 MLError
@pytest.mark.parametrize("raw", [{"header": []}, {"header": {"coff": "x"}}, {"header": None}, ["x"]])
def test_odd_header_shape_is_ml_error(monkeypatch, raw):
    monkeypatch.setattr(ml_score.isolate, "extract_pe_raw", lambda p, info=None, data=None: raw)
    with pytest.raises(MLError):
        Model(None, {}).level_of("x")


# 11: 해시 없는 확인 요청
def test_request_without_hash(tmp_path):
    allow = confirm.AllowOnce(tmp_path / "allow.json")
    reqs = confirm.Requests(tmp_path / "confirm", tmp_path / "log.jsonl", allow)
    rid = reqs.create({"path": "C:\\a.exe", "verdict": "검토 필요", "reasons": ["읽기 실패: PermissionError"], "sha256": None})
    assert reqs.show(rid)["sha256_prefix"] == ""
    with pytest.raises(confirm.ConfirmError):
        reqs.answer(rid, "run_once")
    reqs.answer(rid, "cancel")


# 13: _guard 연결 (감사 2·4·10·12·14)
def test_guard_wiring(tmp_path, monkeypatch, capsys):
    from aidr import __main__ as m, baseline as bl, fltport, proc_watch, signer as sg
    monkeypatch.setenv("AIDR_CACHE_DIR", str(tmp_path))
    monkeypatch.setenv("AIDR_SANDBOX", "auto")
    monkeypatch.delenv("AIDR_SANDBOX")   # 끝나면 지워지게 먼저 기록해 둔다
    monkeypatch.setattr(sandbox, "ready", lambda: False)
    monkeypatch.setattr(proc_watch, "is_admin", lambda: True)
    order, seen = [], {}

    class FakeSigner:
        def warm_packages(self):
            return 0

        def close(self):
            pass

    class FakeBaseline:
        ok, items = True, {}

        def __init__(self, folder):
            pass

    class FakePort:
        def connect(self):
            order.append("connect")

        def close(self):
            pass

    class FakeGuard:
        def __init__(self, *a, **kw):
            seen.update(kw)
            self.failed = False

        def run(self):
            self.failed = True          # 받기 실패로 스스로 멈춤

        def stop(self):
            pass

    def engines(args, trust_disk=True):
        seen["trust_disk"] = trust_disk
        return {"b" * 64}, None, None, result_cache.ResultCache(None, "v")

    def own(folders, sha256=None):
        order.append("own")
        return set()

    def exit_(code):
        raise SystemExit(code)

    monkeypatch.setattr(sg, "Signer", FakeSigner)
    monkeypatch.setattr(bl, "Baseline", FakeBaseline)
    monkeypatch.setattr(fltport, "Port", FakePort)
    monkeypatch.setattr(g, "Guard", FakeGuard)
    monkeypatch.setattr(g, "own_hashes", own)
    monkeypatch.setattr(g, "drive_map", lambda: {})
    monkeypatch.setattr(m, "_load_engines", engines)
    monkeypatch.setattr(m, "_own_exe_hashes", lambda: {"own-python"})
    monkeypatch.setattr(m.os, "_exit", exit_)
    with pytest.raises(SystemExit) as e:
        m.main(["guard"])
    assert e.value.code == 1                                   # 14
    assert m.os.environ["AIDR_SANDBOX"] == "required"           # 10
    assert "파서 격리(AppContainer)가 준비 안 됨" in capsys.readouterr().err
    assert seen["trust_disk"] is False                          # 2
    assert order == ["own", "connect"]                          # 12
    assert seen["denied"]("b" * 64, "C:\\Windows\\x.dll")["verdict"] == "악성"   # 4
    assert "own-python" in seen["own"]                          # guard를 돌리는 python.exe는 허용


def test_guard_lookups_review_malicious_and_memory_cache():
    from aidr import __main__ as m

    class Rev:
        def lookup(self, s):
            return "악성" if s == "c" * 64 else None

    cache = result_cache.ResultCache(None, "v")
    cache.put("d" * 64, {"verdict": "의심", "reasons": ["x"]})
    denied, known = m._guard_lookups(set(), Rev(), cache)
    assert denied("c" * 64, "C:\\a.dll")["reasons"] == ["관리자 판정: 악성"]
    assert denied("d" * 64, "C:\\a.dll") is None
    assert known("d" * 64, "C:\\b.exe")["path"] == "C:\\b.exe"


# 첫 검증 13: 되돌려도 통과하던 곳 (24·30·38)
def test_llm_post_uses_no_proxy_opener(monkeypatch):
    from aidr import dual_llm
    used = []

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return b"{}"

    monkeypatch.setattr(dual_llm._NO_PROXY, "open", lambda req, timeout=None: used.append(req.full_url) or Resp())
    monkeypatch.setattr(dual_llm.urllib.request, "urlopen", lambda *a, **kw: pytest.fail("프록시를 따르는 urlopen을 씀"))
    class Schema:
        @staticmethod
        def model_json_schema():
            return {}

    dual_llm.OllamaLLM(Schema, url="http://127.0.0.1:11434")._post({}, 1)
    assert used == ["http://127.0.0.1:11434/api/chat"]


def test_emulation_hash_is_of_analyzed_bytes(tmp_path):
    f = _pe(tmp_path / "a.exe")
    original = f.read_bytes()

    def run(task, data, timeout):
        f.write_bytes(b"swapped")          # 분석 도중 바꿔치기
        return {"processes": []} if task == "emulate" else {"capabilities": []}

    assert emulate.analyze(f, run=run)["sha256"] == hashlib.sha256(original).hexdigest()


def test_emulation_refuses_too_big_file(tmp_path, monkeypatch):
    from aidr import pe_features
    f = _pe(tmp_path / "a.exe", b"x" * 64)
    monkeypatch.setattr(pe_features, "MAX_BYTES", 32)
    with pytest.raises(emulate.EmulateError, match="파일을 읽지 못함"):
        emulate.analyze(f, run=lambda *a: pytest.fail("읽지 못한 파일은 분석하지 않음"))


def test_feeds_output_is_utf8(monkeypatch):
    from aidr import feeds
    calls = []

    class Stream:
        def reconfigure(self, **kw):
            calls.append(kw["encoding"])

        def write(self, s):
            pass

        def flush(self):
            pass

    class Stop(Exception):
        pass

    monkeypatch.setattr(feeds.sys, "stdout", Stream())
    monkeypatch.setattr(feeds.sys, "stderr", Stream())
    monkeypatch.setattr(feeds, "fetch_recent_hashes", lambda: (_ for _ in ()).throw(Stop()))
    with pytest.raises(Stop):
        feeds.main()
    assert calls == ["utf-8", "utf-8"]



@pytest.mark.skipif(__import__("sys").platform != "win32", reason="Windows 전용")
def test_filelock_blocks_writers_on_windows(tmp_path):
    import subprocess, sys
    f = tmp_path / "a.bin"
    f.write_bytes(b"1")
    code = "import sys; open(sys.argv[1], 'ab').write(b'2')"
    with filelock.hold(f) as locked:
        assert locked is True
        assert f.read_bytes() == b"1"                                   # 읽기는 된다
        assert subprocess.run([sys.executable, "-c", code, str(f)], capture_output=True).returncode != 0
    with open(f, "ab"):                                                 # 누가 쓰는 중이면 못 잡는다
        with filelock.hold(f) as locked:
            assert locked is False


# 2차 6: 전체 검사를 하는 동안은 파일을 잡지 않는다
def test_guard_releases_file_before_full_scan(monkeypatch):
    from test_exec_guard import make
    import contextlib
    state = {"held": False}

    @contextlib.contextmanager
    def hold(path, quiet=False):
        state["held"] = True
        try:
            yield True
        finally:
            state["held"] = False

    during = []

    def scan(p):
        during.append(state["held"])   # judge가 예외를 삼키므로 여기서 assert하지 않고 적어 둔다 (3차 검증 2)
        return {"path": str(p), "verdict": "의심", "reasons": ["x"], "sha256": "s"}

    monkeypatch.setattr(g.filelock, "hold", hold)
    guard, _, _ = make(scan=scan)
    assert guard.judge("C:\\Users\\u\\a.exe") == (False, scan("C:\\Users\\u\\a.exe"))
    assert during[0] is False


def test_guard_adds_baseline_after_release(monkeypatch):
    from test_exec_guard import Baseline, MS, make
    import contextlib
    state = {"held": False}

    @contextlib.contextmanager
    def hold(path, quiet=False):
        state["held"] = True
        try:
            yield True
        finally:
            state["held"] = False

    during = []

    class B(Baseline):
        def add(self, s, p, why):
            during.append(state["held"])
            super().add(s, p, why)

    monkeypatch.setattr(g.filelock, "hold", hold)
    base = B()
    guard, _, _ = make(sigs={"new.exe": MS}, baseline=base)
    assert guard.judge("C:\\Windows\\new.exe") == (True, None) and base.has("sha-new.exe")
    assert during == [False]


# 2차 4: Store판 Python 별칭처럼 열리지 않는 자기 파일은 건너뛴다
def test_own_exe_hashes_skips_unreadable(monkeypatch, capsys):
    from aidr import __main__ as m
    from aidr import hashes

    def boom(p, *a, **kw):
        raise OSError(1920, "cannot access")

    monkeypatch.setattr(hashes, "sha256_file", boom)
    assert m._own_exe_hashes() == set()
    assert "자기 파일 목록에서 뺌" in capsys.readouterr().err


# 2차 1: auto에서 격리 없이 돌면 한 번 경고
def test_auto_without_marker_warns_once(tmp_path, monkeypatch, capsys):
    from aidr import isolate
    py = tmp_path / "python.exe"
    py.write_bytes(b"")
    monkeypatch.setattr(isolate, "_warned", False)
    monkeypatch.setattr(isolate.sys, "platform", "win32")
    monkeypatch.setattr(sandbox, "EMBED_PYTHON", py)
    isolate._warn_unisolated("auto")
    isolate._warn_unisolated("auto")
    assert capsys.readouterr().err.count("점검 표시가 없어") == 1
    monkeypatch.setattr(isolate, "_warned", False)
    isolate._warn_unisolated("off")
    assert capsys.readouterr().err == ""


# 2차 8: AI 분석도 검사한 바이트를 본다
def test_ai_gets_scanned_bytes(tmp_path, monkeypatch):
    (tmp_path / "a.txt").write_text("a", encoding="utf-8")
    got = []

    class Agent:
        def review(self, path, result, data=None):
            got.append(data)

    scanner.scan_folder(tmp_path, set(), agent=Agent())
    assert got == [b"a"]


# 2차 9: 되돌려도 통과하던 연결
def _fake_win_sandbox(tmp_path, monkeypatch, checks_ok):
    py = tmp_path / "python.exe"
    py.write_bytes(b"")
    monkeypatch.setenv("AIDR_SANDBOX_STATE", str(tmp_path / "cache"))
    monkeypatch.setattr(sandbox, "EMBED_PYTHON", py)
    monkeypatch.setattr(sandbox.sys, "platform", "win32")
    monkeypatch.setattr(sandbox.Path, "home", staticmethod(lambda: tmp_path))
    monkeypatch.setattr(sandbox, "run", lambda code, data=b"", **kw: (0, "ok" if checks_ok else "connected"))


def test_status_failure_removes_marker(tmp_path, monkeypatch):
    _fake_win_sandbox(tmp_path, monkeypatch, checks_ok=False)
    sandbox._mark(True)
    assert sandbox.status() == 1 and not sandbox._marker().exists() and sandbox.ready() is False


def test_setup_runs_status_before_marking(tmp_path, monkeypatch):
    _fake_win_sandbox(tmp_path, monkeypatch, checks_ok=False)
    monkeypatch.setattr(sandbox, "_sid", lambda create=False: (None, "S-1-15-2-1"))
    monkeypatch.setattr(sandbox, "_load", lambda: {"adv": type("A", (), {"FreeSid": staticmethod(lambda s: None)})})
    monkeypatch.setattr(sandbox, "_icacls", lambda sid, grant: True)
    calls = []
    monkeypatch.setattr(sandbox, "status", lambda: calls.append(1) or 7)
    assert sandbox.main(["setup"]) == 7 and calls == [1]


def test_scan_output_has_missing_engines(tmp_path):
    from aidr.__main__ import main
    target = tmp_path / "t"
    target.mkdir()
    (target / "a.txt").write_text("x", encoding="utf-8")
    empty = tmp_path / "h.txt"
    empty.write_text("", encoding="utf-8")
    out = tmp_path / "r.json"
    assert main(["scan", str(target), "--hashes", str(empty), "--models", str(tmp_path / "none"),
                 "--rules", str(tmp_path / "none.yar"), "--out", str(out), "--no-history"]) == 0
    assert __import__("json").loads(out.read_text(encoding="utf-8"))["missing_engines"] == ["YARA 규칙", "ML 모델"]


def test_untrusted_load_does_not_use_yarc(tmp_path, monkeypatch):
    import argparse
    from aidr import __main__ as m
    monkeypatch.setenv("AIDR_CACHE_DIR", str(tmp_path))
    rules = tmp_path / "r.yar"
    rules.write_text("rule a { condition: false }", encoding="utf-8")
    seen = []
    monkeypatch.setattr(m, "load_rules", lambda path, extra=(), cache_dir=None: seen.append(cache_dir) or [])
    empty = tmp_path / "h.txt"
    empty.write_text("", encoding="utf-8")
    args = argparse.Namespace(hashes=[empty], rules=rules, no_extra_rules=True, models=tmp_path / "none", no_cache=True)
    m._load_engines(args, trust_disk=False)
    m._load_engines(args, trust_disk=True)
    assert seen == [None, tmp_path / "rules"]


def test_launch_default_warns_when_unisolated(tmp_path, monkeypatch, capsys):
    from aidr import isolate
    py = tmp_path / "python.exe"
    py.write_bytes(b"")
    monkeypatch.setenv("AIDR_SANDBOX", "auto")
    monkeypatch.setattr(isolate, "_warned", False)
    monkeypatch.setattr(isolate.sys, "platform", "win32")
    monkeypatch.setattr(sandbox, "EMBED_PYTHON", py)
    monkeypatch.setattr(sandbox, "ready", lambda: False)
    monkeypatch.setattr(isolate.subprocess, "Popen", lambda *a, **kw: "proc")
    assert isolate._launch_default() == "proc"
    assert "점검 표시가 없어" in capsys.readouterr().err



# 3차 3: guard는 디스크의 검사 캐시를 쓰지 않는다
def test_untrusted_load_keeps_cache_in_memory(tmp_path, monkeypatch):
    import argparse
    from aidr import __main__ as m
    monkeypatch.setenv("AIDR_CACHE_DIR", str(tmp_path))
    empty = tmp_path / "h.txt"
    empty.write_text("", encoding="utf-8")
    args = argparse.Namespace(hashes=[empty], rules=tmp_path / "none.yar", no_extra_rules=True, models=tmp_path / "none", no_cache=False)
    assert m._load_engines(args, trust_disk=False)[3].path is None
    assert m._load_engines(args, trust_disk=True)[3].path == tmp_path / "scan_results.json"


# 3·4차 1: 서명 확인은 어디서도 끝없이 기다리지 않는다
class FakePS:
    """가짜 PowerShell 작업 프로세스. hang=True면 답을 안 준다."""
    def __init__(self, hang=False, load_delay=0.0, dead=False, reply_delay=0.0):
        import queue as q
        self.hang, self.lines, self.killed, self.sent = hang, q.Queue(), dead, []
        outer = self

        class In:
            def write(self, text):
                if outer.killed:
                    raise OSError(32, "broken pipe")
                outer.sent.append(text)
                if outer.hang:
                    return
                if text.startswith("APPXLOAD"):
                    import threading
                    threading.Timer(load_delay, lambda: outer.lines.put('{"count": 3}\n')).start()
                    return
                line = json.dumps({"status": "Valid", "type": "Authenticode", "signer": "CN=x", "root": ""}) + "\n"
                if reply_delay:
                    import threading
                    threading.Timer(reply_delay, lambda: outer.lines.put(line)).start()
                else:
                    outer.lines.put(line)

            def flush(self):
                pass

            def close(self):
                outer.lines.put("")

        class Out:
            def readline(self):
                return outer.lines.get()

        self.stdin, self.stdout = In(), Out()

    def poll(self):
        return 1 if self.killed else None

    def kill(self):
        self.killed = True
        self.lines.put("")

    def wait(self, t=None):
        return 0


def _call_in_thread(fn, limit=2.0):
    """멈추는 회귀가 생겨도 테스트가 매달리지 않게 따로 부르고 limit초만 기다린다 (4차 검증 3)."""
    import threading
    box = {}

    def run():
        try:
            box["value"] = fn()
        except Exception as e:
            box["error"] = e

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(limit)
    assert not t.is_alive(), "끝나지 않음"
    return box


def test_signer_turn_times_out(monkeypatch):
    from aidr import signer as sg
    monkeypatch.setattr(sg, "TURN_WAIT", 0.05)
    s = sg.Signer(launch=FakePS)
    s._lock.acquire()
    assert isinstance(_call_in_thread(lambda: s.check("C:\\a.dll"))["error"], sg.SignerBusy)
    assert isinstance(_call_in_thread(lambda: s.package("C:\\Program Files\\WindowsApps\\x"))["error"], sg.SignerBusy)


def test_signer_releases_turn_after_check():
    from aidr import signer as sg
    s = sg.Signer(launch=FakePS)
    for _ in range(3):   # 차례를 돌려주지 않으면 두 번째부터 막힌다
        assert _call_in_thread(lambda: s.check("C:\\a.dll"))["value"]["status"] == "Valid"


def test_signer_hung_reply_restarts_worker(monkeypatch):
    from aidr import signer as sg
    monkeypatch.setattr(sg, "REPLY_WAIT", 0.1)
    made = []

    def launch():
        made.append(FakePS(hang=not made))   # 처음 것만 멈춤
        return made[-1]

    s = sg.Signer(launch=launch)
    assert isinstance(_call_in_thread(lambda: s.check("C:\\a.dll"))["error"], sg.SignerBusy)
    assert made[0].killed and len(made) == 2
    assert _call_in_thread(lambda: s.check("C:\\b.dll"))["value"]["status"] == "Valid"   # 새로 띄운 것으로 이어감


def test_signer_waits_fit_under_driver_limit():
    from aidr import signer as sg
    assert sg.TURN_WAIT + sg.REPLY_WAIT < 10   # 드라이버는 10초에 스스로 막는다 (그 전에 기록·확인 요청을 남기려고)


# 4차 2: 되돌려도 통과하던 곳
def test_cleanup_removes_marker(tmp_path, monkeypatch):
    _fake_win_sandbox(tmp_path, monkeypatch, checks_ok=True)
    monkeypatch.setattr(sandbox, "_sid", lambda create=False: (None, "S-1-15-2-1"))
    monkeypatch.setattr(sandbox, "_icacls", lambda sid, grant: True)

    class U:
        @staticmethod
        def DeleteAppContainerProfile(name):
            return 0

    monkeypatch.setattr(sandbox, "_load", lambda: {"adv": type("A", (), {"FreeSid": staticmethod(lambda s: None)}), "uenv": U})
    sandbox._mark(True)
    assert sandbox.main(["cleanup"]) == 0 and not sandbox._marker().exists()


def test_engine_files_include_isolate():
    assert "isolate.py" in result_cache.ENGINE_FILES   # 격리 실행기가 바뀌면 지난 결과를 다시 쓰지 않게


def test_guard_record_survives_review_save_failure(tmp_path, monkeypatch, capsys):
    from aidr import __main__ as m

    class Rev:
        def add(self, r):
            return True

        def save(self):
            raise PermissionError("review.json")

    record = m._guard_record(Rev())
    record({"path": "C:\\a.exe", "verdict": "의심", "reasons": ["x"], "sha256": "s"})
    out = capsys.readouterr()
    assert "검토 대기에 저장 못 함" in out.err and "기록: a.exe | 의심 | x" in out.out


def test_guard_signer_busy_is_review_request():
    from aidr.signer import SignerBusy
    from test_exec_guard import make, msg
    guard, rec, notes = make(sigs={"a.dll": SignerBusy("서명 확인 차례를 기다리다 시간 초과")})
    ok, r = guard.judge("C:\\Users\\u\\a.dll")
    assert ok is False and r["verdict"] == "검토 필요" and r["reasons"] == ["서명 확인 차례를 기다리다 시간 초과"]


# 3차: 준비 표시는 검사 캐시 폴더를 따라가지 않는다 (conftest가 AIDR_CACHE_DIR를 바꿔도 찾게)
def test_marker_is_not_in_cache_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("AIDR_SANDBOX_STATE", str(tmp_path / "state"))
    monkeypatch.setenv("AIDR_CACHE_DIR", str(tmp_path / "cache"))
    assert sandbox._marker().parent == tmp_path / "state"
    monkeypatch.delenv("AIDR_SANDBOX_STATE")
    assert str(sandbox._marker().parent) == r"C:\airm\cache"



# 5차 1·3: 스스로 죽은 작업 프로세스도 다시 띄우고 SignerBusy (오류만 내고 계속 막히던 것)
def test_signer_dead_worker_restarts():
    from aidr import signer as sg
    made = []

    def launch():
        made.append(FakePS())
        return made[-1]

    s = sg.Signer(launch=launch)
    made[0].killed = True                                           # 스스로 끝남
    assert isinstance(_call_in_thread(lambda: s.check("C:\\a.dll"))["error"], sg.SignerBusy)
    assert len(made) == 2 and s.restarts == 1
    assert _call_in_thread(lambda: s.check("C:\\a.dll"))["value"]["status"] == "Valid"


def test_signer_write_failure_is_busy_not_oserror(monkeypatch):
    from aidr import signer as sg
    s = sg.Signer(launch=FakePS)
    monkeypatch.setattr(s._proc, "poll", lambda: None)              # 살아 있다고 본 직후 죽은 경우
    s._proc.killed = True
    assert _call_in_thread(lambda: s.warm_packages())["value"] == 3   # 예외 없이, 다시 띄운 것으로 한 번 더 해서 성공 (8차 2)
    assert s.restarts == 1 and s._no_store_until == 0.0


def test_signer_launch_failure_on_restart_recovers_later():
    from aidr import signer as sg
    made, fail = [], [False]

    def launch():
        if fail[0]:
            raise OSError("powershell 못 띄움")
        made.append(FakePS())
        return made[-1]

    s = sg.Signer(launch=launch)
    made[0].killed = True
    fail[0] = True
    assert isinstance(_call_in_thread(lambda: s.check("C:\\a.dll"))["error"], sg.SignerBusy)
    fail[0] = False
    assert isinstance(_call_in_thread(lambda: s.check("C:\\a.dll"))["error"], sg.SignerBusy)   # 죽은 것을 보고 다시 띄움
    assert _call_in_thread(lambda: s.check("C:\\a.dll"))["value"]["status"] == "Valid"


def test_warm_packages_gets_long_wait(monkeypatch):
    from aidr import signer as sg
    monkeypatch.setattr(sg, "REPLY_WAIT", 0.05)
    monkeypatch.setattr(sg, "LOAD_WAIT", 1.0)
    s = sg.Signer(launch=lambda: FakePS(load_delay=0.3))          # 보통 확인보다 오래 걸리는 목록 읽기
    assert _call_in_thread(lambda: s.warm_packages())["value"] == 3


def test_warm_packages_failure_is_minus_one(monkeypatch):
    from aidr import signer as sg
    monkeypatch.setattr(sg, "LOAD_WAIT", 0.05)
    s = sg.Signer(launch=lambda: FakePS(hang=True))
    assert _call_in_thread(lambda: s.warm_packages())["value"] == -1


# 5차 2: 다시 띄운 뒤 Store 앱 목록을 길게 기다리며 다시 읽는다
def test_restart_rewarms_store_list(monkeypatch):
    import time
    from aidr import signer as sg
    monkeypatch.setattr(sg, "REPLY_WAIT", 0.05)
    monkeypatch.setattr(sg, "LOAD_WAIT", 1.0)
    made = []

    def launch():
        made.append(FakePS(load_delay=0.2))
        return made[-1]

    s = sg.Signer(launch=launch)
    assert _call_in_thread(lambda: s.warm_packages())["value"] == 3   # guard 시작 때 목록 읽기
    made[0].hang = True                                                 # 그 뒤 멈춤
    assert isinstance(_call_in_thread(lambda: s.check("C:\\a.dll"))["error"], sg.SignerBusy)
    deadline = time.time() + 2
    while time.time() < deadline and not any(x.startswith("APPXLOAD") for x in made[-1].sent):
        time.sleep(0.02)
    assert len(made) == 2 and any(x.startswith("APPXLOAD") for x in made[1].sent)   # 새 프로세스에서 목록을 다시 읽음
    time.sleep(0.4)                                                     # 목록 읽기가 끝나면 차례가 돌아온다
    assert _call_in_thread(lambda: s.check("C:\\b.dll"))["value"]["status"] == "Valid"


def test_guard_signer_error_is_review_request():
    from aidr.signer import SignerError
    from test_exec_guard import make
    guard, rec, notes = make(sigs={"a.dll": SignerError("응답을 읽지 못함")})
    ok, r = guard.judge("C:\\Users\\u\\a.dll")
    assert ok is False and r["verdict"] == "검토 필요" and r["reasons"] == ["서명 확인 실패"]


def test_signer_worker_dies_while_answering_restarts():
    from aidr import signer as sg
    made = []

    def launch():
        p = FakePS(hang=not made)
        if not made:
            p.stdin.write = lambda text: p.lines.put("")   # 받고 나서 답 없이 끝남 (EOF)
        made.append(p)
        return p

    s = sg.Signer(launch=launch)
    assert isinstance(_call_in_thread(lambda: s.check("C:\\a.dll"))["error"], sg.SignerBusy)
    assert len(made) == 2
    assert _call_in_thread(lambda: s.check("C:\\a.dll"))["value"]["status"] == "Valid"


# 6차: 다시 띄운 뒤 목록 읽기
def _warmed(made, **kw):
    from aidr import signer as sg

    def launch():
        made.append(FakePS(**kw))
        return made[-1]

    s = sg.Signer(launch=launch)
    assert _call_in_thread(lambda: s.warm_packages())["value"] == 3
    return s


def _wait_load(s, limit=2.0):
    import time
    end = time.time() + limit
    while s._loading and time.time() < end:
        time.sleep(0.01)
    assert not s._loading


def test_always_dying_worker_does_not_loop():
    made = []
    s = _warmed(made)
    for p in made:
        p.killed = True
    orig = FakePS.__init__

    def dead_init(self, **kw):
        orig(self, **kw)
        self.killed = True

    FakePS.__init__ = dead_init
    try:
        _call_in_thread(lambda: s.check("C:\\a.dll"))
        _wait_load(s)
    finally:
        FakePS.__init__ = orig
    assert len(made) == 3 and s.load_failed   # 시작 1 + 다시 띄움 1 + 목록 읽기 실패 뒤 1 (더 반복하지 않음)


def test_reload_waits_longer_than_reply_and_turn(monkeypatch):
    import time
    from aidr import signer as sg
    monkeypatch.setattr(sg, "REPLY_WAIT", 0.05)
    monkeypatch.setattr(sg, "TURN_WAIT", 0.05)
    monkeypatch.setattr(sg, "LOAD_WAIT", 2.0)
    made = []
    s = _warmed(made, load_delay=0.2)        # 목록 읽기가 보통 답(0.05초)보다 오래 걸림
    s._lock.acquire()
    s._restart()                              # 차례를 쥔 채로 다시 띄움 → 목록 읽기는 차례를 기다려야 함
    time.sleep(0.15)                          # TURN_WAIT보다 오래 쥐고 있다가 놓는다
    s._lock.release()
    _wait_load(s)
    assert any(x.startswith("APPXLOAD") for x in made[-1].sent)
    assert s.restarts == 1 and not s.load_failed   # 기다려서 읽었고, 그 때문에 또 다시 띄우지 않음


def test_requests_during_reload_are_busy_at_once(monkeypatch):
    import time
    from aidr import signer as sg
    monkeypatch.setattr(sg, "LOAD_WAIT", 2.0)
    made = []
    s = _warmed(made, load_delay=0.5)
    s._restart()
    t = time.time()
    assert isinstance(_call_in_thread(lambda: s.package("C:\\Program Files\\WindowsApps\\x"))["error"], sg.SignerBusy)
    assert time.time() - t < 0.3              # 4초 차례를 기다리지 않음
    _wait_load(s)
    assert s.restarts == 1 and sum(x.startswith("APPXLOAD") for p in made for x in p.sent) == 2   # 시작 1 + 다시 1
    assert _call_in_thread(lambda: s.check("C:\\a.dll"))["value"]["status"] == "Valid"


def test_no_reload_without_warm_or_after_warm_failure(monkeypatch):
    import time
    from aidr import signer as sg
    made = []

    def launch():
        made.append(FakePS(hang=not made))   # 시작 때 목록 읽기가 멈춤
        return made[-1]

    monkeypatch.setattr(sg, "LOAD_WAIT", 0.05)
    s = sg.Signer(launch=launch)
    assert _call_in_thread(lambda: s.warm_packages())["value"] == -1   # 시간 초과는 한 번으로 끝 (9차 2)
    time.sleep(0.2)
    assert len(made) == 2 and not any(x.startswith("APPXLOAD") for x in made[1].sent)   # 다시 시도도, 뒤에서 읽기도 안 함
    s2 = sg.Signer(launch=FakePS)
    s2._restart()
    time.sleep(0.1)
    assert not s2._loading and not any(x.startswith("APPXLOAD") for x in s2._proc.sent)   # warm 안 했으면 안 읽음


def test_load_wait_is_long():
    from aidr import signer as sg
    assert sg.LOAD_WAIT >= 60   # 모든 사용자의 Store 앱 목록 (guard 시작 때)


# 7차 1: 표시가 켜지기 전부터 기다리던 Store 앱 요청도 목록 읽기 중이면 막는다 (일반 확인은 보낸다)
def test_waiting_store_request_is_busy_after_turn():
    import threading, time
    from aidr import signer as sg
    s = sg.Signer(launch=FakePS)
    out = {}
    s._lock.acquire()
    store = threading.Thread(target=lambda: out.__setitem__("store", _call_in_thread(lambda: s.package("C:\\Program Files\\WindowsApps\\x"), 3)))
    plain = threading.Thread(target=lambda: out.__setitem__("plain", _call_in_thread(lambda: s.check("C:\\a.dll"), 3)))
    store.start(); plain.start()
    time.sleep(0.1)          # 둘 다 차례를 기다리는 중
    s._loading = True        # 그 사이 목록 읽기가 시작됨
    s._lock.release()
    store.join(); plain.join()
    assert isinstance(out["store"]["error"], sg.SignerBusy)
    assert out["plain"]["value"]["status"] == "Valid"
    assert s.restarts == 0


# 7차 2: 목록 읽기 스레드를 못 띄워도 표시가 남지 않는다
def test_reload_thread_start_failure_clears_flag(monkeypatch):
    from aidr import signer as sg
    made = []
    s = _warmed(made)
    real = sg.threading.Thread

    def thread(*a, target=None, **kw):
        if getattr(target, "__name__", "") == "_load":
            raise RuntimeError("can't start new thread")
        return real(*a, target=target, **kw)

    monkeypatch.setattr(sg.threading, "Thread", thread)
    s._restart()
    assert s._loading is False
    assert _call_in_thread(lambda: s.check("C:\\a.dll"))["value"]["status"] == "Valid"


# 7차 3: 목록 읽기가 실패하면 한동안 Store 앱만 바로 막고 목록을 다시 읽지 않는다
def test_store_backoff_after_load_failure(monkeypatch):
    import time
    from aidr import signer as sg
    monkeypatch.setattr(sg, "LOAD_WAIT", 0.05)
    made = []

    def launch():
        made.append(FakePS(hang=not made))   # 시작 때 목록 읽기에서 멈춤 (시간 초과라 다시 시도 안 함)
        return made[-1]

    s = sg.Signer(launch=launch)
    assert _call_in_thread(lambda: s.warm_packages())["value"] == -1 and s.load_failed
    t = time.time()
    assert isinstance(_call_in_thread(lambda: s.package("C:\\Program Files\\WindowsApps\\x"))["error"], sg.SignerBusy)
    assert time.time() - t < 0.3
    assert _call_in_thread(lambda: s.check("C:\\a.dll"))["value"]["status"] == "Valid"   # 일반 확인은 그대로
    s._restart()
    time.sleep(0.1)
    assert not s._loading and not any(x.startswith("APPXLOAD") for x in made[-1].sent)   # 막는 동안 다시 읽지 않음
    real = time.monotonic
    monkeypatch.setattr(sg.time, "monotonic", lambda: real() + sg.STORE_BACKOFF + 1)
    assert _call_in_thread(lambda: s.package("C:\\Program Files\\WindowsApps\\x"))["value"]["status"] == "Valid"   # 기간이 지나면 다시 물음


def test_successful_reload_clears_backoff(monkeypatch):
    from aidr import signer as sg
    made = []
    s = _warmed(made)
    s._no_store_until = float("inf")
    s._load()
    assert s._no_store_until == 0.0



# 8차 1: PowerShell이 -1(목록 못 읽음)로 답해도 실패로 친다, NoList는 결과로 남기지 않는다
class MinusOnePS(FakePS):
    def __init__(self, **kw):
        super().__init__(**kw)
        outer, write = self, self.stdin.write

        def w(text):
            if text.startswith("APPXLOAD"):
                outer.sent.append(text)
                outer.lines.put('{"count": -1}\n')
            elif text.startswith("APPX|"):
                outer.sent.append(text)
                outer.lines.put('{"status": "NoList", "kind": "", "signer": "", "root": "", "bm": "no"}\n')
            else:
                write(text)

        self.stdin.write = w


def test_minus_one_load_reply_is_failure():
    from aidr import signer as sg
    s = sg.Signer(launch=MinusOnePS)
    assert _call_in_thread(lambda: s.warm_packages())["value"] == -1
    assert s.load_failed and s._no_store_until > 0
    assert isinstance(_call_in_thread(lambda: s.package("C:\\Program Files\\WindowsApps\\x"))["error"], sg.SignerBusy)


def test_minus_one_on_reload_keeps_blocking():
    from aidr import signer as sg
    s = sg.Signer(launch=MinusOnePS)
    s._no_store_until = 0.0
    s._load()
    assert s._no_store_until > 0   # 뒤에서 다시 읽다 -1이면 막기를 풀지 않고 건다


def test_nolist_package_is_busy_not_cached(tmp_path):
    from aidr import appx, signer as sg
    s = sg.Signer(launch=MinusOnePS)
    with pytest.raises(sg.SignerBusy):
        s.package("C:\\Program Files\\WindowsApps\\x")
    assert s._no_store_until > 0


# 8차 4: 시작은 성공하고 뒤에서 다시 읽기만 멈추면 10분 막기
def test_reload_hang_after_good_start_sets_backoff(monkeypatch):
    from aidr import signer as sg
    monkeypatch.setattr(sg, "LOAD_WAIT", 0.1)
    made = []
    s = _warmed(made)                         # 시작 때는 성공
    orig = FakePS.__init__

    def hang_init(self, **kw):
        orig(self, **kw)
        self.hang = True

    FakePS.__init__ = hang_init
    try:
        s._restart()                          # 새 프로세스는 목록 읽기에서 멈춤
        _wait_load(s)
    finally:
        FakePS.__init__ = orig
    assert s.load_failed and s._no_store_until > 0


def test_store_backoff_length():
    from aidr import signer as sg
    assert 300 <= sg.STORE_BACKOFF <= 1800   # 일시적인 실패에 너무 길지도, 반복 읽기로 다른 실행을 막을 만큼 짧지도 않게


def test_busy_reason_is_the_real_reason():
    from aidr.signer import SignerBusy
    from test_exec_guard import make
    guard, _, _ = make(sigs={"a.dll": SignerBusy("Store 앱 목록을 읽지 못해 잠시 Store 앱 확인을 막음")})
    assert guard.judge("C:\\Users\\u\\a.dll")[1]["reasons"] == ["Store 앱 목록을 읽지 못해 잠시 Store 앱 확인을 막음"]



# 9차 1: 목록에 없거나 확인 실패한 패키지는 기억하지 않는다 (시작 뒤 설치·업데이트된 앱)
def test_notfound_package_is_not_cached(tmp_path, monkeypatch):
    from aidr import appx
    calls = []

    class S:
        def package(self, root):
            calls.append(root)
            return {"status": "NotFound" if len(calls) == 1 else "Ok", "kind": "Store", "bm": "yes",
                    "root": next(iter(appx.MS_ROOTS)), "signer": ""}

    monkeypatch.setattr(appx, "package_root", lambda p: "C:\\Program Files\\WindowsApps\\App_2.0_x64__k")
    monkeypatch.setattr(appx, "read_blockmap", lambda root: {})
    monkeypatch.setattr(appx, "blockmap_problem", lambda path, root, bm: None)
    cache, now = {}, [0.0]
    assert appx.problem("x.dll", S(), cache, clock=lambda: now[0]) == "패키지 상태 NotFound"
    now[0] += appx.RETRY_SECONDS
    assert appx.problem("x.dll", S(), cache, clock=lambda: now[0]) is None           # 다시 물어서 이번엔 통과
    assert appx.problem("x.dll", S(), cache, clock=lambda: now[0]) is None and len(calls) == 2   # Ok는 기억


# 9차 2: 시간 초과는 다시 시도하지 않는다 (시작이 LOAD_WAIT 두 배로 늦지 않게)
def test_warm_timeout_is_not_retried(monkeypatch):
    import time
    from aidr import signer as sg
    monkeypatch.setattr(sg, "LOAD_WAIT", 0.3)
    s = sg.Signer(launch=lambda: FakePS(hang=True))
    t = time.time()
    assert _call_in_thread(lambda: s.warm_packages())["value"] == -1
    assert time.time() - t < 0.55 and s.restarts == 1


# 9차 3
def test_broken_load_reply_is_failure():
    from aidr import signer as sg
    s = sg.Signer(launch=FakePS)
    assert s._loaded("not json") == -1 and s._no_store_until > 0


def test_guard_start_warning_says_ten_minutes(tmp_path, monkeypatch, capsys):
    from aidr import __main__ as m, baseline as bl, fltport, proc_watch, signer as sg
    monkeypatch.setenv("AIDR_CACHE_DIR", str(tmp_path))
    monkeypatch.setenv("AIDR_SANDBOX", "auto")
    monkeypatch.setattr(proc_watch, "is_admin", lambda: True)

    class FakeSigner:
        def warm_packages(self):
            return -1

        def close(self):
            pass

    class FakeBaseline:
        ok, items = True, {}

        def __init__(self, folder):
            pass

    class FakePort:
        def connect(self):
            raise OSError("no driver")

    monkeypatch.setattr(sg, "Signer", FakeSigner)
    monkeypatch.setattr(bl, "Baseline", FakeBaseline)
    monkeypatch.setattr(fltport, "Port", FakePort)
    monkeypatch.setattr(g, "own_hashes", lambda folders, sha256=None: set())
    monkeypatch.setattr(m, "_load_engines", lambda args, trust_disk=True: (set(), None, None, None))
    monkeypatch.setattr(m, "_own_exe_hashes", lambda: set())
    assert m.main(["guard"]) == 1
    assert "10분 동안 Store 앱 실행은 검토 필요로 막고" in capsys.readouterr().err


# 9차 3: 실제 PowerShell (Windows 전용). Get-AppxPackage를 흉내 내는 함수를 스크립트 앞에 붙인다
def _real_ps(prefix):
    from aidr import signer as sg
    return sg.Signer(launch=lambda: sg._launch(prefix + sg.PS_SCRIPT))


@pytest.mark.skipif(__import__("sys").platform != "win32", reason="Windows 전용")
def test_real_ps_list_failure_gives_nolist_one_line_each():
    from aidr import signer as sg
    s = _real_ps("function Get-AppxPackage { throw 'AppX 서비스 오류' }\n")
    try:
        assert s._loaded(s._ask("APPXLOAD", 30, rewarm=False)) == -1
        s._no_store_until = 0.0   # 10분 막기를 풀고 PowerShell의 답 자체를 본다
        for _ in range(2):   # $pk가 비워져 NotFound가 아니라 NoList, 답은 요청마다 한 줄 (continue)
            assert json.loads(s._ask("APPX|C:\\Program Files\\WindowsApps\\App_1.0_x64__k", 30))["status"] == "NoList"
        assert "type" in json.loads(s._ask("C:\\Windows\\System32\\notepad.exe", 30))   # 다음 답이 어긋나지 않음
    finally:
        s.close()


@pytest.mark.skipif(__import__("sys").platform != "win32", reason="Windows 전용")
def test_real_ps_looks_up_package_missing_from_list():
    root = "C:\\Program Files\\WindowsApps\\App_2.0_x64__k"
    fake = ("function Get-AppxPackage { param([switch]$AllUsers, $Name)\n"
            "  if ($Name -eq 'App') { [pscustomobject]@{InstallLocation='" + root + "'; Status='Ok'; SignatureKind='Store'} } }\n")
    s = _real_ps(fake)
    try:
        assert s._loaded(s._ask("APPXLOAD", 30, rewarm=False)) == 0          # 시작 때 목록에는 없음
        assert json.loads(s._ask("APPX|" + root, 30))["status"] == "Ok"       # 이름으로 다시 조회해 찾음
    finally:
        s.close()


# 10차 1: Ok가 아닌 상태와 못 읽은 블록 해시 목록은 기억하지 않는다
@pytest.mark.parametrize("first", ["Servicing", "Error", "", "NotFound"])
def test_only_ok_package_is_cached(monkeypatch, first):
    from aidr import appx
    calls = []

    class S:
        def package(self, root):
            calls.append(root)
            return {"status": first if len(calls) == 1 else "Ok", "kind": "Store", "bm": "yes",
                    "root": next(iter(appx.MS_ROOTS)), "signer": ""}

    monkeypatch.setattr(appx, "package_root", lambda p: "C:\\Program Files\\WindowsApps\\App_2.0_x64__k")
    monkeypatch.setattr(appx, "read_blockmap", lambda root: {})
    monkeypatch.setattr(appx, "blockmap_problem", lambda path, root, bm: None)
    cache, now = {}, [0.0]
    assert appx.problem("x.dll", S(), cache, clock=lambda: now[0]) is not None
    now[0] += appx.RETRY_SECONDS                     # 잠깐 기억한 뒤 다시 묻는다 (11차 1)
    assert appx.problem("x.dll", S(), cache, clock=lambda: now[0]) is None and len(calls) == 2


def test_unreadable_blockmap_is_not_cached(monkeypatch):
    from aidr import appx
    reads = []
    monkeypatch.setattr(appx, "package_root", lambda p: "C:\\Program Files\\WindowsApps\\App_2.0_x64__k")
    monkeypatch.setattr(appx, "read_blockmap", lambda root: reads.append(1) or ("블록 해시 목록을 못 읽음" if len(reads) == 1 else {}))
    monkeypatch.setattr(appx, "blockmap_problem", lambda path, root, bm: bm if isinstance(bm, str) else None)

    class S:
        def package(self, root):
            return {"status": "Ok", "kind": "Store", "bm": "yes", "root": next(iter(appx.MS_ROOTS)), "signer": ""}

    cache = {}
    assert appx.problem("x.dll", S(), cache) == "블록 해시 목록을 못 읽음"
    assert appx.problem("x.dll", S(), cache) is None and len(reads) == 2
    assert appx.problem("x.dll", S(), cache) is None and len(reads) == 2   # 읽은 것은 기억


# 10차 2: 시작 때 두 번 다 바로 죽으면 10분 막기
def test_warm_both_immediate_failures_set_backoff():
    from aidr import signer as sg
    s = sg.Signer(launch=lambda: FakePS(dead=True))
    assert _call_in_thread(lambda: s.warm_packages())["value"] == -1
    assert s.load_failed and s._no_store_until > 0 and s.restarts == 2


@pytest.mark.skipif(__import__("sys").platform != "win32", reason="Windows 전용")
def test_real_ps_requeries_non_ok_package():
    root = "C:\\Program Files\\WindowsApps\\App_2.0_x64__k"
    fake = ("$script:n = 0\n"
            "function Get-AppxPackage { param([switch]$AllUsers, $Name)\n"
            "  $st = if ($Name) { 'Ok' } else { 'Servicing' }\n"
            "  [pscustomobject]@{InstallLocation='" + root + "'; Status=$st; SignatureKind='Store'} }\n")
    s = _real_ps(fake)
    try:
        assert s._loaded(s._ask("APPXLOAD", 30, rewarm=False)) == 1          # 시작 때는 설치 처리 중
        assert json.loads(s._ask("APPX|" + root, 30))["status"] == "Ok"       # 다시 조회해 지금 상태
    finally:
        s.close()



# 0.1.4 (11차 1): 통과 못 한 앱의 파일이 한꺼번에 몰려도 잠깐 동안은 한 번만 묻는다
def _appx_setup(monkeypatch, results):
    from aidr import appx
    calls = []

    class S:
        def package(self, root):
            calls.append(root)
            return dict(results[min(len(calls), len(results)) - 1])

    monkeypatch.setattr(appx, "package_root", lambda p: "C:\\Program Files\\WindowsApps\\App_2.0_x64__k")
    monkeypatch.setattr(appx, "read_blockmap", lambda root: {})
    monkeypatch.setattr(appx, "blockmap_problem", lambda path, root, bm: None)
    return appx, S(), calls


def test_burst_of_failing_package_asks_once(monkeypatch):
    bad = {"status": "Modified", "kind": "Store", "bm": "yes", "root": "", "signer": ""}
    appx, s, calls = _appx_setup(monkeypatch, [bad])
    cache, now = {}, [100.0]
    for i in range(60):
        now[0] += 0.05
        assert appx.problem(f"{i}.dll", s, cache, clock=lambda: now[0]) == "패키지 상태 Modified"
    assert len(calls) == 1                     # 60개가 3초 안에 와도 한 번만 물음
    now[0] += appx.RETRY_SECONDS
    appx.problem("x.dll", s, cache, clock=lambda: now[0])
    assert len(calls) == 2                     # 시간이 지나면 다시 물음


# 0.1.4 (11차 2): 상태가 Ok여도 서명 확인(bm·루트)에 실패한 결과는 오래 기억하지 않는다
@pytest.mark.parametrize("field,value", [("bm", "no"), ("root", "AB" * 20)])
def test_ok_status_with_failed_signature_is_retried(monkeypatch, field, value):
    from aidr import appx as a
    good = {"status": "Ok", "kind": "Store", "bm": "yes", "root": next(iter(a.MS_ROOTS)), "signer": ""}
    appx, s, calls = _appx_setup(monkeypatch, [dict(good, **{field: value}), good])
    cache, now = {}, [0.0]
    assert appx.problem("x.dll", s, cache, clock=lambda: now[0]) is not None
    now[0] += appx.RETRY_SECONDS
    assert appx.problem("x.dll", s, cache, clock=lambda: now[0]) is None
    assert appx.problem("x.dll", s, cache, clock=lambda: now[0]) is None and len(calls) == 2   # 통과한 것은 기억


def test_retry_seconds_is_short():
    from aidr import appx
    assert 1 <= appx.RETRY_SECONDS <= 30   # 설치가 끝나면 곧 풀리게, 한꺼번에 몰릴 때는 한 번만 묻게



# 0.1.4 검증 1: 동시에 온 파일도 같은 패키지는 한 번만 묻는다 (guard는 요청마다 스레드)
def test_concurrent_failing_package_asks_once(monkeypatch):
    import threading, time
    from aidr import appx
    calls = []

    class S:
        def package(self, root):
            calls.append(root)
            time.sleep(0.2)   # 실제 이름 조회 0.1~0.4초
            return {"status": "Modified", "kind": "Store", "bm": "yes", "root": "", "signer": ""}

    monkeypatch.setattr(appx, "package_root", lambda p: "C:\\Program Files\\WindowsApps\\App_2.0_x64__k")
    monkeypatch.setattr(appx, "read_blockmap", lambda root: {})
    monkeypatch.setattr(appx, "blockmap_problem", lambda path, root, bm: None)
    cache, out = {}, []
    ts = [threading.Thread(target=lambda: out.append(appx.problem("x.dll", S(), cache))) for _ in range(60)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(5)
    assert len(calls) == 1 and out == ["패키지 상태 Modified"] * 60


def test_waiting_for_same_package_is_bounded(monkeypatch):
    import time
    from aidr import appx, signer as sg
    monkeypatch.setattr(appx, "ASK_WAIT", 0.05)
    monkeypatch.setattr(appx, "package_root", lambda p: "C:\\Program Files\\WindowsApps\\App_2.0_x64__k")  # noqa
    monkeypatch.setattr(appx, "read_blockmap", lambda root: {})
    monkeypatch.setattr(appx, "blockmap_problem", lambda path, root, bm: None)
    cache = {}
    appx._lock_for(cache, "C:\\Program Files\\WindowsApps\\App_2.0_x64__k").acquire()   # 먼저 묻는 중
    t = time.time()
    with pytest.raises(sg.SignerBusy):
        appx.problem("x.dll", None, cache)
    assert time.time() - t < 0.5


def test_ask_wait_fits_under_driver_limit():
    from aidr import appx, signer as sg
    # 기다리는 쪽은 직접 묻지 않으므로 ASK_WAIT만, 먼저 묻는 쪽은 차례+답만 쓴다. 둘 다 드라이버 10초 안
    assert sg.TURN_WAIT + sg.REPLY_WAIT <= appx.ASK_WAIT < 10


def _one_app(monkeypatch, appx, root="C:\\Program Files\\WindowsApps\\App_2.0_x64__k"):
    monkeypatch.setattr(appx, "package_root", lambda p: root if not p.startswith("B") else "C:\\Program Files\\WindowsApps\\B_1.0_x64__k")
    monkeypatch.setattr(appx, "read_blockmap", lambda root: {})
    monkeypatch.setattr(appx, "blockmap_problem", lambda path, root, bm: None)
    return root


def _ok(appx):
    return {"status": "Ok", "kind": "Store", "bm": "yes", "root": next(iter(appx.MS_ROOTS)), "signer": ""}


# 0.1.4 2차 1: 첫 답이 늦어도(1.5초 넘게) 기다린 쪽은 그 답을 쓴다
def test_waiters_use_slow_first_answer(monkeypatch):
    import threading, time
    from aidr import appx
    _one_app(monkeypatch, appx)
    calls = []

    class S:
        def package(self, root):
            calls.append(root)
            time.sleep(2.0)
            return _ok(appx)

    cache, out = {}, []
    ts = [threading.Thread(target=lambda: out.append(appx.problem("x.dll", S(), cache))) for _ in range(20)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(12)
    assert len(calls) == 1 and out == [None] * 20


# 0.1.4 2차 1: 기다려도 답이 없으면 직접 묻지 않고 SignerBusy
def test_waiter_does_not_ask_after_timeout(monkeypatch):
    import threading, time
    from aidr import appx, signer as sg
    _one_app(monkeypatch, appx)
    monkeypatch.setattr(appx, "ASK_WAIT", 0.1)
    calls, errors = [], []

    class S:
        def package(self, root):
            calls.append(root)
            time.sleep(0.5)
            return _ok(appx)

    cache = {}
    first = threading.Thread(target=lambda: appx.problem("x.dll", S(), cache))
    first.start()
    time.sleep(0.05)
    try:
        appx.problem("y.dll", S(), cache)
    except sg.SignerBusy as e:
        errors.append(e)
    first.join(3)
    assert len(errors) == 1 and len(calls) == 1


# 0.1.4 2차 2: 조회 중 예외가 나도 잠금이 풀린다
def test_lock_released_after_exception(monkeypatch):
    from aidr import appx
    _one_app(monkeypatch, appx)
    n = []

    class S:
        def package(self, root):
            n.append(1)
            if len(n) == 1:
                raise RuntimeError("PowerShell 오류")
            return _ok(appx)

    cache = {}
    with pytest.raises(RuntimeError):
        appx.problem("x.dll", S(), cache)
    assert appx.problem("x.dll", S(), cache) is None and len(n) == 2


# 0.1.4 2차 2: 패키지마다 잠금이 따로다
def test_other_package_does_not_wait(monkeypatch):
    import time
    from aidr import appx
    root = _one_app(monkeypatch, appx)
    cache = {}
    appx._lock_for(cache, root).acquire()   # 앱 A를 묻는 중

    class S:
        def package(self, r):
            return _ok(appx)

    t = time.time()
    assert appx.problem("B.dll", S(), cache) is None
    assert time.time() - t < 0.5


# 0.1.4 2차 2: 잠금을 잡은 뒤 먼저 끝난 통과 결과를 다시 본다
def test_leader_rechecks_after_lock(monkeypatch):
    from aidr import appx
    root = _one_app(monkeypatch, appx)
    cache = {}

    class Lock:
        def acquire(self, blocking=True, timeout=-1):
            cache[root] = _ok(appx)   # 잡는 사이에 다른 요청이 통과 결과를 남김
            return True

        def release(self):
            pass

    cache[("lock", root)] = Lock()

    class S:
        def package(self, r):
            pytest.fail("이미 남은 결과가 있으면 다시 묻지 않음")

    assert appx.problem("x.dll", S(), cache) is None



# 0.1.4 3차 2: 잠금을 잡은 뒤 먼저 끝난 실패 기록도 다시 본다
def test_leader_rechecks_failure_record_after_lock(monkeypatch):
    from aidr import appx
    root = _one_app(monkeypatch, appx)
    cache = {}
    bad = {"status": "Modified", "kind": "Store", "bm": "yes", "root": "", "signer": ""}

    class Lock:
        def acquire(self, blocking=True, timeout=-1):
            cache[("retry", root)] = (0.0, bad)   # 잡는 사이에 다른 요청이 실패 기록을 남김
            return True

        def release(self):
            pass

    cache[("lock", root)] = Lock()

    class S:
        def package(self, r):
            pytest.fail("이미 남은 결과가 있으면 다시 묻지 않음")

    assert appx.problem("x.dll", S(), cache, clock=lambda: 1.0) == "패키지 상태 Modified"


# 0.1.4 3차 1: 기다리는 곳들은 실행 검사 요청의 남은 시간 안에서만 기다린다
def test_deadline_left():
    import math
    from aidr import deadline
    assert deadline.left() == math.inf
    now = [0.0]
    with deadline.start(9.5, clock=lambda: now[0]):
        now[0] = 3.0
        assert deadline.left() == 6.5
    assert deadline.left() == math.inf


def test_signer_refuses_when_no_time_for_reply():
    import time
    from aidr import deadline, signer as sg
    s = sg.Signer(launch=FakePS)
    with deadline.start(sg.MIN_ASK - 0.5):
        t = time.time()
        with pytest.raises(sg.SignerBusy, match="시간이 모자라"):
            s.check("C:\\a.dll")
        assert time.time() - t < 0.2
    with deadline.start(sg.REPLY_WAIT - 0.5):                # 4초가 안 남아도 1초 넘게 남았으면 묻는다 (4차 낮음 1)
        assert s.check("C:\\a.dll")["status"] == "Valid"
    assert s.check("C:\\a.dll")["status"] == "Valid"       # 제한이 없으면 그대로


def test_signer_turn_wait_shrinks_to_deadline():
    import time
    from aidr import deadline, signer as sg
    s = sg.Signer(launch=FakePS)
    s._lock.acquire()                                   # 다른 확인이 차례를 쥐고 있음
    with deadline.start(sg.MIN_ASK + 0.3):
        t = time.time()
        with pytest.raises(sg.SignerBusy):
            s.check("C:\\a.dll")
        assert time.time() - t < 1.0                    # 차례를 4초가 아니라 0.3초만 기다림


def test_appx_waiter_shrinks_to_deadline(monkeypatch):
    import time
    from aidr import appx, deadline, signer as sg
    root = _one_app(monkeypatch, appx)
    cache = {}
    appx._lock_for(cache, root).acquire()
    with deadline.start(0.3):
        t = time.time()
        with pytest.raises(sg.SignerBusy):
            appx.problem("x.dll", None, cache)
        assert time.time() - t < 1.0


def test_judge_starts_deadline(monkeypatch):
    import contextlib
    from test_exec_guard import make
    started = []

    @contextlib.contextmanager
    def start(seconds=None):
        started.append(1)
        yield

    monkeypatch.setattr(g.deadline, "start", start)
    guard, _, _ = make()
    guard.judge("C:\\Users\\u\\a.dll")
    assert started == [1]


def test_budget_under_driver_limit():
    from aidr import deadline
    assert deadline.BUDGET < 10



# 0.1.4 4차 중간 1: 큰 서명 파일은 답이 4초를 넘어도 요청의 남은 시간까지 기다린다
def test_slow_reply_within_deadline_is_accepted(monkeypatch, tmp_path):
    from aidr import deadline, signer as sg
    monkeypatch.setattr(sg, "REPLY_WAIT", 0.2)              # 기본 제한은 짧게
    monkeypatch.setattr(sg, "BIG_FILE", 10)                 # 큰 파일 흉내
    big = tmp_path / "big.dll"
    big.write_bytes(b"x" * 100)
    s = sg.Signer(launch=lambda: FakePS(reply_delay=0.6))   # 답이 기본 제한보다 늦음

    def in_request():   # 제한은 스레드마다라 그 스레드 안에서 건다
        with deadline.start(2.0):
            return s.check(str(big))

    assert _call_in_thread(in_request, 3)["value"]["status"] == "Valid"
    assert s.restarts == 0


def test_reply_never_outlives_deadline():
    import time
    from aidr import deadline, signer as sg
    s = sg.Signer(launch=lambda: FakePS(hang=True))
    def in_request():
        with deadline.start(1.5):
            return s.check("C:\\a.dll")

    t = time.time()
    assert isinstance(_call_in_thread(in_request, 3)["error"], sg.SignerBusy)
    assert time.time() - t < 2.2 and s.restarts == 1


# 0.1.4 4차 낮음 2: 먼저 묻던 요청이 답 없이 끝나면, 시간이 남은 기다리던 요청이 묻는다
def test_waiter_asks_when_leader_gave_up(monkeypatch):
    import threading, time
    from aidr import appx, deadline, signer as sg
    _one_app(monkeypatch, appx)
    n = []

    class S:
        def package(self, root):
            n.append(1)
            if len(n) == 1:
                time.sleep(0.3)
                raise sg.SignerBusy("실행 검사 시간이 모자라 서명 확인을 못 함")   # 큰 파일: 시간 부족
            return _ok(appx)

    cache, out = {}, []
    leader = threading.Thread(target=lambda: out.append(("leader", _try(lambda: appx.problem("big.dll", S(), cache)))))
    leader.start()
    time.sleep(0.05)
    with deadline.start(5.0):
        out.append(("small", appx.problem("small.dll", S(), cache)))
    leader.join(3)
    assert ("small", None) in out and len(n) == 2


def _try(fn):
    try:
        return fn()
    except Exception as e:
        return e


# 0.1.4 4차 낮음 3
def test_deadline_is_per_thread():
    import threading
    from aidr import deadline
    seen = {}

    def run(name, secs):
        with deadline.start(secs):
            import time
            time.sleep(0.05)
            seen[name] = deadline.left()

    a = threading.Thread(target=run, args=("a", 2.0))
    b = threading.Thread(target=run, args=("b", 8.0))
    a.start(); b.start(); a.join(); b.join()
    assert seen["a"] < 2.0 and seen["b"] > 7.0


def test_deadline_cleared_after_exception():
    import math
    from aidr import deadline
    with pytest.raises(ValueError):
        with deadline.start(1.0):
            raise ValueError
    assert deadline.left() == math.inf


def test_appx_negative_time_is_busy_not_silent(monkeypatch):
    from aidr import appx, deadline, signer as sg
    root = _one_app(monkeypatch, appx)
    cache = {}
    appx._lock_for(cache, root).acquire()
    with deadline.start(-0.5):
        with pytest.raises(sg.SignerBusy):
            appx.problem("x.dll", None, cache)


def test_budget_is_close_to_driver_limit():
    from aidr import deadline
    assert 9.0 <= deadline.BUDGET < 10


def test_judge_starts_deadline_before_holding_file(monkeypatch):
    import contextlib, math
    from aidr import deadline
    from test_exec_guard import make
    seen = []

    @contextlib.contextmanager
    def hold(path, quiet=False):
        seen.append(deadline.left())
        yield True

    monkeypatch.setattr(g.filelock, "hold", hold)
    guard, _, _ = make()
    guard.judge("C:\\Users\\u\\a.dll")
    assert seen and seen[0] != math.inf



# 0.1.4 5차 1: 작은 파일은 요청 안이어도 답을 REPLY_WAIT까지만 기다린다 (멈춘 확인 하나가 차례를 오래 쥐지 않게)
def test_small_file_reply_is_capped_in_request(monkeypatch, tmp_path):
    import time
    from aidr import deadline, signer as sg
    monkeypatch.setattr(sg, "REPLY_WAIT", 0.3)
    small = tmp_path / "a.dll"
    small.write_bytes(b"x")
    s = sg.Signer(launch=lambda: FakePS(hang=True))

    def in_request():
        with deadline.start(9.0):
            return s.check(str(small))

    t = time.time()
    assert isinstance(_call_in_thread(in_request, 3)["error"], sg.SignerBusy)
    assert time.time() - t < 1.0


# 0.1.4 5차 3: 차례를 기다린 시간은 답 시간에서 빠진다 (합쳐서 요청의 남은 시간 안)
def test_turn_time_is_taken_from_reply_time(monkeypatch, tmp_path):
    import threading, time
    from aidr import deadline, signer as sg
    monkeypatch.setattr(sg, "BIG_FILE", 10)
    big = tmp_path / "big.dll"
    big.write_bytes(b"x" * 100)
    s = sg.Signer(launch=lambda: FakePS(hang=True))
    s._lock.acquire()
    threading.Timer(0.6, s._lock.release).start()           # 다른 확인이 0.6초 쥐고 있다 놓음

    def in_request():
        with deadline.start(1.8):
            return s.check(str(big))

    t = time.time()
    assert isinstance(_call_in_thread(in_request, 4)["error"], sg.SignerBusy)
    assert time.time() - t < 2.1                             # 0.6 + 1.8이 아니라 1.8 안에 끝남


def test_min_ask_is_positive():
    from aidr import signer as sg
    assert 0.5 <= sg.MIN_ASK < sg.REPLY_WAIT


# 0.1.4 5차 2: 앞 요청이 답 없이 끝나도 기다리던 요청들이 모두 답을 받는다
def test_all_waiters_served_when_leader_gave_up(monkeypatch):
    import threading, time
    from aidr import appx, deadline, signer as sg
    _one_app(monkeypatch, appx)
    n = []

    class S:
        def package(self, root):
            n.append(1)
            if len(n) == 1:
                time.sleep(0.3)
                raise sg.SignerBusy("실행 검사 시간이 모자라 서명 확인을 못 함")
            return _ok(appx)

    cache, out = {}, []
    leader = threading.Thread(target=lambda: out.append(_try(lambda: appx.problem("big.dll", S(), cache))))
    leader.start()
    time.sleep(0.05)

    def small():
        with deadline.start(5.0):
            out.append(appx.problem("small.dll", S(), cache))

    ts = [threading.Thread(target=small) for _ in range(20)]
    for t in ts:
        t.start()
    for t in ts + [leader]:
        t.join(5)
    assert out.count(None) == 20 and len(n) == 2            # 작은 파일 20개 모두 허용, 다시 묻기는 1번


def test_appx_keeps_time_to_ask(monkeypatch):
    import time
    from aidr import appx, deadline, signer as sg
    root = _one_app(monkeypatch, appx)
    cache = {}
    appx._lock_for(cache, root).acquire()
    with deadline.start(sg.MIN_ASK + 0.2):
        t = time.time()
        with pytest.raises(sg.SignerBusy):
            appx.problem("x.dll", None, cache)
        assert time.time() - t < 0.6                         # 물을 시간(MIN_ASK)을 남기고 0.2초만 기다림
