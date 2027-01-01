from pathlib import Path, PureWindowsPath

from aidr import exec_guard as g
from aidr.fltport import Message
from aidr.signer import MS_SIGNER

ROOT = next(iter(sorted(__import__("aidr.signer", fromlist=["MS_ROOTS"]).MS_ROOTS)))
DEVICES = {"\\Device\\HarddiskVolume3": "C:"}
MS = {"status": "Valid", "type": "Catalog", "signer": "CN=Microsoft Windows, " + MS_SIGNER, "root": ROOT}
UNSIGNED = {"status": "NotSigned", "type": "None", "signer": "", "root": ""}
OTHER = {"status": "Valid", "type": "Authenticode", "signer": "CN=Some Vendor, O=Some Vendor", "root": "AA" * 20}
FAKE_ROOT = dict(MS, root="BB" * 20)


def sha(p):
    return "sha-" + PureWindowsPath(str(p)).name.lower()


class Signer:
    def __init__(self, sigs):
        self.sigs = sigs
        self.calls = []

    def package(self, root):
        return getattr(self, "pkg", {"status": "Ok", "kind": "Store", "bm": "yes", "root": ROOT, "signer": ""})

    def check(self, p):
        self.calls.append(p)
        sig = self.sigs.get(PureWindowsPath(str(p)).name.lower(), UNSIGNED)
        if isinstance(sig, Exception):
            raise sig
        return sig


class Baseline:
    def __init__(self, items=(), paths=()):
        self.items = {s: "" for s in items}
        self.paths = {p.lower() for p in paths}

    def has(self, s):
        return s in self.items

    def known_path(self, p):
        return p.lower() in self.paths

    def add(self, s, p, why):
        self.items[s] = p


class Allow:
    def __init__(self, ok=()):
        self.ok = set(ok)

    def consume(self, s):
        if s in self.ok:
            self.ok.discard(s)
            return True
        return False


class Requests:
    def __init__(self):
        self.made = []

    def create(self, r):
        self.made.append(r)
        return f"{len(self.made):016x}"


class Port:
    def __init__(self, fail=False):
        self.fail = fail
        self.replies = []

    def reply(self, mid, ok):
        if self.fail:
            raise OSError("no waiter")
        self.replies.append((mid, ok))


def res(verdict, p="C:\\Users\\u\\a.exe"):
    return {"path": p, "verdict": verdict, "reasons": ["근거"], "sha256": sha(p)}


def make(scan=None, sigs=None, baseline=None, allow=None, port=None, own=(), known=None):
    rec, notes = [], []
    guard = g.Guard(port or Port(), scan or (lambda p: res("정상", str(p))), Signer(sigs or {}), baseline or Baseline(),
                    allow or Allow(), Requests(), DEVICES, notes.append, rec.append, sha256=sha, own=own,
                    known=known)
    return guard, rec, notes


def msg(p, mid=7):
    m = Message()
    raw = p.encode("utf-16-le")
    m.header.message_id = mid
    m.notification.path_bytes = len(raw)
    m.notification.path[:len(raw)] = raw
    return m


def test_dos_path_maps_volume():
    assert g.dos_path("\\Device\\HarddiskVolume3\\Users\\a.exe", DEVICES) == "C:\\Users\\a.exe"


def test_dos_path_unknown_is_none():
    assert g.dos_path("\\Device\\Mup\\server\\a.exe", DEVICES) is None


def test_dos_path_volume3_not_volume30():
    assert g.dos_path("\\Device\\HarddiskVolume30\\a.exe", DEVICES) is None


def test_in_windows_ignores_case():
    assert g.in_windows("C:\\WINDOWS\\System32\\cmd.exe")
    assert not g.in_windows("C:\\Windowsx\\a.exe")


def test_windows_file_in_baseline_skips_signature():
    guard, _, _ = make(baseline=Baseline(["sha-cmd.exe"]))
    assert guard.judge("C:\\Windows\\System32\\cmd.exe") == (True, None)
    assert guard.signer.calls == []


def test_windows_official_signature_is_allowed_and_added():
    base = Baseline()
    guard, _, _ = make(sigs={"new.exe": MS}, baseline=base)
    assert guard.judge("C:\\Windows\\new.exe") == (True, None)
    assert base.has("sha-new.exe")


def test_windows_unsigned_is_blocked_with_request():
    guard, rec, notes = make(sigs={"evil.exe": UNSIGNED})
    guard.handle(msg("\\Device\\HarddiskVolume3\\Windows\\evil.exe"))
    assert guard.port.replies == [(7, False)]
    made = guard.requests.made[0]
    assert made["verdict"] == "의심" and "서명 없음" in made["reasons"][0]
    assert len(rec) == 1 and len(notes) == 1


def test_windows_fake_root_is_blocked():
    guard, _, _ = make(sigs={"x.exe": FAKE_ROOT})
    ok, result = guard.judge("C:\\Windows\\x.exe")
    assert ok is False and "루트" in result["reasons"][0]


def test_windows_other_signer_is_blocked():
    guard, _, _ = make(sigs={"x.exe": OTHER})
    ok, result = guard.judge("C:\\Windows\\x.exe")
    assert ok is False and "Microsoft가 아닌" in result["reasons"][0]


def test_windows_changed_baseline_file_says_so():
    guard, _, _ = make(sigs={"cmd.exe": UNSIGNED}, baseline=Baseline(paths=["C:\\Windows\\cmd.exe"]))
    ok, result = guard.judge("C:\\Windows\\cmd.exe")
    assert ok is False and "기준선 파일이 바뀜" in result["reasons"][0]


def test_dll_with_valid_signature_is_allowed_and_remembered():
    guard, _, _ = make(sigs={"v.dll": OTHER})
    assert guard.judge("C:\\Program Files\\App\\v.dll") == (True, None)
    assert guard.judge("C:\\Program Files\\App\\v.dll") == (True, None)
    assert len(guard.signer.calls) == 1


def test_unsigned_dll_is_blocked():
    guard, _, _ = make(sigs={"side.dll": UNSIGNED})
    ok, result = guard.judge("C:\\Users\\u\\Downloads\\side.dll")
    assert ok is False and result["verdict"] == "검토 필요"


def test_exe_outside_windows_gets_full_scan():
    guard, _, _ = make(scan=lambda p: res("검토 필요", str(p)))
    assert guard.judge("C:\\Users\\u\\a.exe")[0] is False
    guard, _, _ = make()
    assert guard.judge("C:\\Users\\u\\a.exe")[0] is True


def test_allow_once_lets_blocked_file_run_once():
    guard, _, _ = make(scan=lambda p: res("악성", str(p)), allow=Allow([sha("C:\\Users\\u\\a.exe")]))
    assert guard.judge("C:\\Users\\u\\a.exe")[0] is True
    assert guard.judge("C:\\Users\\u\\a.exe")[0] is False


def test_signer_error_blocks():
    guard, _, _ = make(sigs={"x.exe": RuntimeError("ps")})
    assert guard.judge("C:\\Windows\\x.exe") == (False, None)


def test_scan_error_blocks():
    def boom(p):
        raise ValueError("x")
    guard, _, _ = make(scan=boom)
    assert guard.judge("C:\\Users\\u\\a.exe") == (False, None)


def test_reply_error_makes_timeout_request():
    original = res("정상")
    guard, _, notes = make(scan=lambda p: original, port=Port(fail=True))
    guard.handle(msg("\\Device\\HarddiskVolume3\\Users\\u\\a.exe"))
    made = guard.requests.made[0]
    assert made["verdict"] == "검토 필요" and made["reasons"][0] == g.TIMEOUT_REASON
    assert original["verdict"] == "정상" and original["reasons"] == ["근거"]
    assert len(notes) == 1


def test_build_baseline_splits_official_and_odd(tmp_path):
    (tmp_path / "sub").mkdir()
    for name in ("ok.exe", "sub/bad.EXE", "note.txt", "lib.dll"):
        (tmp_path / name).write_bytes(b"x")
    items, odd, roots = g.build_baseline(Signer({"ok.exe": MS, "bad.exe": UNSIGNED}), tmp_path, sha256=sha)
    assert list(items) == ["sha-ok.exe"]
    assert [PureWindowsPath(p).name for p, _ in odd] == ["bad.EXE"] and odd[0][1] == "서명 없음"
    assert roots == {ROOT: 1}


def test_own_python_is_allowed_without_scan():
    def boom(p):
        raise AssertionError("scanned")
    guard, _, _ = make(scan=boom, own={"sha-python.exe"})
    assert guard.judge("C:\\Users\\u\\AppData\\Local\\Programs\\Python\\python.exe") == (True, None)


def test_other_python_still_scanned():
    guard, _, _ = make(scan=lambda p: res("검토 필요", str(p)), own={"sha-other.exe"})
    assert guard.judge("C:\\Users\\u\\python.exe")[0] is False


def test_signed_new_exe_is_allowed_then_scanned_later():
    import time
    guard, rec, _ = make(scan=lambda p: res("악성", str(p)), sigs={"app.exe": OTHER})
    assert guard.judge("C:\\Program Files\\App\\app.exe") == (True, None)
    for _ in range(50):
        if rec:
            break
        time.sleep(0.02)
    assert rec and rec[0]["verdict"] == "악성"


def test_late_result_after_stop_is_not_recorded():
    import threading
    import time
    gate = threading.Event()

    def slow(p):
        gate.wait(2)
        return res("검토 필요", str(p))

    guard, rec, _ = make(scan=slow, sigs={"app.exe": OTHER})
    assert guard.judge("C:\\Program Files\\App\\app.exe") == (True, None)
    guard.stop()
    gate.set()
    time.sleep(0.2)
    assert rec == []


def test_known_bad_hash_blocks_even_if_signed():
    guard, _, _ = make(sigs={"block_me.exe": MS}, known=lambda s, p: res("악성", p))
    ok, result = guard.judge("C:\\dr\\block_me.exe")
    assert ok is False and result["verdict"] == "악성" and guard.signer.calls == []


def test_known_normal_skips_signature_and_scan():
    def boom(p):
        raise AssertionError("scanned")
    guard, _, _ = make(scan=boom, known=lambda s, p: res("정상", p))
    assert guard.judge("C:\\Users\\u\\a.exe")[0] is True and guard.signer.calls == []


def test_own_unsigned_dll_is_allowed():
    guard, _, _ = make(own={"sha-scipy_openblas.dll"})
    assert guard.judge("C:\\airm\\AIDR\\.venv\\Lib\\site-packages\\scipy.libs\\scipy_openblas.dll") == (True, None)
    assert guard.signer.calls == []


def test_own_hashes_collects_exe_and_dll(tmp_path):
    (tmp_path / "lib").mkdir()
    for name in ("python.exe", "lib/x.dll", "lib/y.pyd", "a.txt"):
        (tmp_path / name).write_bytes(b"x")
    assert g.own_hashes([tmp_path], sha256=sha) == {"sha-python.exe", "sha-x.dll"}


def test_run_ends_quietly_when_port_closes():
    class Closing(Port):
        def get(self):
            raise OSError(995, "cancelled")
    guard, _, _ = make(port=Closing())
    assert guard.run() is None


def test_cached_review_needed_does_not_override_valid_signature():
    def boom(p):
        raise AssertionError("scanned inline")
    guard, _, _ = make(scan=boom, sigs={"onedrivesetup.exe": MS}, known=lambda s, p: res("검토 필요", p))
    assert guard.judge("C:\\Users\\u\\AppData\\Local\\Microsoft\\OneDrive\\OneDriveSetup.exe") == (True, None)


def test_cached_review_needed_unsigned_is_still_scanned_and_blocked():
    guard, _, _ = make(scan=lambda p: res("검토 필요", str(p)), known=lambda s, p: res("검토 필요", p))
    assert guard.judge("C:\\Users\\u\\big.exe")[0] is False


def test_store_app_file_goes_to_package_check(monkeypatch):
    seen = []
    monkeypatch.setattr(g.appx, "problem", lambda p, signer, cache: seen.append(p) or None)
    guard, _, _ = make()
    p = "C:\\Program Files\\WindowsApps\\Microsoft.WindowsStore_1_x64__8wekyb3d8bbwe\\WinStore.App.dll"
    assert guard.judge(p) == (True, None)
    assert seen == [p] and guard.signer.calls == []


def test_store_app_file_failing_check_is_blocked(monkeypatch):
    monkeypatch.setattr(g.appx, "problem", lambda p, signer, cache: "파일이 블록 해시 목록과 다름")
    guard, _, notes = make()
    ok, result = guard.judge("C:\\Program Files\\WindowsApps\\Pkg_1\\a.dll")
    assert ok is False and result["verdict"] == "의심" and "블록 해시" in result["reasons"][0]


def test_run_warns_and_retries_while_port_open():
    class Flaky(Port):
        closed = False
        n = 0
        def get(self):
            self.n += 1
            if self.n == 3:
                self.closed = True
            raise OSError(6, "bad handle")
    warns = []
    guard = g.Guard(Flaky(), None, Signer({}), Baseline(), Allow(), Requests(), DEVICES, print, print, sha256=sha, warn=warns.append)
    guard.run(retry_wait=0)
    assert len(warns) == 2 and "받기 실패 1/5" in warns[0]


def test_run_gives_up_after_max_failures():
    class Broken(Port):
        closed = False
        def get(self):
            raise OSError("FilterGetMessage 실패 0x80070057")
    warns = []
    guard = g.Guard(Broken(), None, Signer({}), Baseline(), Allow(), Requests(), DEVICES, print, print, sha256=sha, warn=warns.append)
    assert guard.run(retry_wait=0, max_failures=3) is None
    # 실패 3번 알림 + 멈췄다는 알림 1번 (1/2 감사 14: 스스로 멈춘 것을 정상 종료처럼 보이지 않게)
    assert len(warns) == 4 and "0x80070057" in warns[2] and warns[-1].startswith("받기 실패가 이어져")
    assert guard.failed is True


def test_late_allow_is_reported_not_silent():
    warns = []
    guard = g.Guard(Port(fail=True), None, Signer({}), Baseline(["sha-cmd.exe"]), Allow(), Requests(), DEVICES, print, print,
                    sha256=sha, warn=warns.append)
    guard.handle(msg("\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe"))
    assert warns == ["시간 초과로 차단됨: cmd.exe"]
