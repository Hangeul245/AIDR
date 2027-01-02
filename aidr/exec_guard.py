"""실행 시점 차단 (7주차). Minifilter가 보낸 실행 경로(exe·scr·com·dll)를 보고 허용/차단을 답한다.

- Windows 폴더: 기준선(설치 때 공식 서명으로 확인한 해시)에 있으면 바로 허용.
  없으면 서명 확인. Microsoft 서명 + Microsoft 루트 지문이면 허용하고 기준선에 추가, 조금이라도 이상하면 차단 + 확인
- Store 앱(WindowsApps): 패키지 블록 해시 목록과 파일이 같고, 패키지가 Microsoft 서명(System·Store) + 상태 Ok면 허용. 아니면 의심 차단 + 확인 (appx.py)
- 그 밖의 DLL: 서명이 유효하면 허용 (이번 실행 동안 기억), 서명이 없거나 이상하면 차단 + 확인 (DLL 끼워 넣기)
- 그 밖의 실행 파일: 이미 아는 해시(악성 해시 목록·관리자 판정·검사 캐시)면 그 결과대로. 단 캐시가 '검토 필요'뿐이면 모르는 것으로 본다.
  처음 보는 파일은 서명이 유효하면 일단 허용하고 전체 검사는 뒤에서 (끝나서 막을 등급이면 기록, 캐시에 남아 다음 실행부터 차단).
  서명이 없으면 그 자리에서 전체 검사. '검토 필요' 이상이면 차단 + 확인
  (전체 검사는 처음엔 10초를 넘길 수 있어서, 서명 있는 프로그램까지 기다리게 하면 PC가 멈춘다)
- AIDR 자신의 실행 파일·DLL(이 guard를 돌리는 python과 그 패키지)은 시작할 때 잰 해시가 맞으면 허용 (자기 검사로 멈추지 않게)
- 1회 실행 허용권이 있으면 허용. 검사·서명 확인 중 예외는 차단 (정상으로 빠지지 않게)
- 드라이버는 Windows 폴더 아래 DLL은 묻지 않고, 10초 안에 답이 없으면 스스로 차단한다 (검토 필요)
- Microsoft가 정식 서명한 도구의 악용(LOLBins)은 서명으로 못 거른다 → 행위 탐지(미끼 파일, ETW 프로세스 기록)가 맡는다
"""
import os
import threading
import time
from collections import Counter
from pathlib import Path

from aidr import appx, deadline, filelock, hashes
from aidr.fltport import path
from aidr.grades import ORDER
from aidr.signer import MS_SIGNER, SignerBusy, SignerError, official, problem

BLOCK_FROM = "검토 필요"
WINDOWS = "c:\\windows\\"
PROGRAM_EXTS = (".exe", ".scr", ".com")
TIMEOUT_REASON = "검사 시간 초과 (드라이버가 먼저 차단)"
OFFICIAL = object()   # _windows: 공식 서명 파일 (기준선에 넣을 것)


def drive_map() -> dict:
    """{"\\Device\\HarddiskVolume3": "C:"} (Windows 전용)"""
    import ctypes
    k32 = ctypes.WinDLL("kernel32")
    k32.QueryDosDeviceW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
    k32.QueryDosDeviceW.restype = ctypes.c_uint32
    buf = ctypes.create_unicode_buffer(1024)
    devices = {}
    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        drive = letter + ":"
        if k32.QueryDosDeviceW(drive, buf, len(buf)):
            devices[buf.value] = drive
    return devices


def dos_path(nt_path: str, devices: dict) -> str | None:
    for device, drive in devices.items():
        if nt_path.lower().startswith(device.lower() + "\\"):
            return drive + nt_path[len(device):]
    return None


def in_windows(p: str) -> bool:
    return p.lower().startswith(WINDOWS)


def blocks(result: dict) -> bool:
    """모르는 등급은 '검토 필요'로 본다."""
    return ORDER.get(result.get("verdict"), ORDER["검토 필요"]) >= ORDER[BLOCK_FROM]


def suspect(p, sha256, verdict, reason) -> dict:
    return {"path": p, "verdict": verdict, "reasons": [reason], "sha256": sha256}


class Guard:
    def __init__(self, port, scan, signer, baseline, allow, requests, devices, notify, record,
                 sha256=hashes.sha256_file, own=(), known=None, warn=None, denied=None):
        self.port = port
        self.scan = scan
        self.signer = signer
        self.baseline = baseline
        self.allow = allow
        self.requests = requests
        self.devices = devices
        self.notify = notify
        self.record = record
        self.sha256 = sha256
        self._lock = threading.Lock()   # 검토·허용권·기준선 파일을 한 번에 하나만 쓴다
        # 전체 검사는 따로 한 번에 하나만. 같은 잠금을 쓰면 뒤에서 도는 긴 검사 동안 허용권 확인이 기다리다
        # 드라이버 10초를 넘겨, 실행은 막히고 허용권만 없어질 수 있었다 (0.1.5 리뷰 2)
        self._scan_lock = threading.Lock()
        self._ok_dlls = set()
        self._packages = {}   # Store 앱 패키지 상태 캐시
        self.own = set(own)
        self.warn = warn or (lambda text: print(text, flush=True))
        self.known = known      # (sha256, 경로) → 이미 아는 결과 또는 None
        self.stopping = False   # 끄는 중: 뒤쪽 검사가 끊겨서 나온 결과는 기록하지 않는다
        self.denied = denied    # (sha256, 경로) → 악성 해시 목록·관리자 악성 판정이면 결과. 모든 갈래보다 먼저 (1/2 감사 4)
        self.failed = False     # 받기 실패가 이어져 스스로 멈췄는지 (1/2 감사 14)

    def _windows(self, p, sha):
        """공식 파일이면 OFFICIAL (기준선 추가는 파일을 놓은 뒤에), 아니면 결과."""
        if self.baseline.has(sha):
            return None
        sig = self.signer.check(p)
        if official(sig):
            return OFFICIAL
        why = problem(sig)
        if self.baseline.known_path(p):
            why = "기준선 파일이 바뀜, " + why
        return suspect(p, sha, "의심", "Windows 폴더인데 " + why)

    def _add_baseline(self, sha, p):
        try:
            with self._lock:
                self.baseline.add(sha, p, "서명 확인")
        except Exception:
            pass    # 공식 파일은 맞다. 기준선에 못 넣으면 다음에 다시 서명을 본다

    def _store(self, p, sha):
        if sha in self._ok_dlls or sha in self.own:
            return None
        why = appx.problem(p, self.signer, self._packages)
        if why is None:
            self._ok_dlls.add(sha)
            return None
        return suspect(p, sha, "의심", "Store 앱 파일 확인 실패: " + why)

    def _dll(self, p, sha):
        if sha in self._ok_dlls or sha in self.own:
            return None
        sig = self.signer.check(p)
        if sig["status"] == "Valid":
            self._ok_dlls.add(sha)
            return None
        return suspect(p, sha, "검토 필요", "DLL " + problem(sig))

    def _later(self, p):
        """서명 있는 처음 보는 프로그램: 허용한 뒤 전체 검사. 막을 등급이면 기록 (결과는 캐시에 남아 다음 실행부터 known에 걸림)"""
        def work():
            try:
                with self._scan_lock:
                    r = self.scan(Path(p))
            except Exception as e:
                # 허용한 뒤 하는 검사가 실패하면 조용히 사라지던 것 → 검토 필요로 남긴다 (1/2 감사 3)
                try:
                    sha = self.sha256(Path(p))
                except OSError:
                    sha = None
                r = suspect(p, sha, "검토 필요", f"허용 뒤 검사 실패: {type(e).__name__}")
                if not self.stopping:
                    self.warn(f"허용 뒤 검사 실패: {Path(p).name}")
            if blocks(r):
                self._record(r)

        threading.Thread(target=work, daemon=True).start()

    def stop(self):
        self.stopping = True

    def _record(self, result):
        if self.stopping:
            return
        with self._lock:
            self.record(result)

    def judge(self, p: str):
        """(허용?, 결과)

        해시·서명 확인을 하는 동안만 파일을 잡아 둔다 (filelock): 그 사이 이름 바꾸기·바꿔치기를 막는다 (1/2 검증 3).
        다른 검사를 기다리거나(self._lock) 전체 검사를 하는 동안은 잡지 않는다 (2차 검증 6: 설치·업데이트 프로그램이
        방금 실행한 파일을 지우거나 바꾸지 못하던 것). 전체 검사는 scan_file이 한 번 읽은 바이트로 해시와 검사를 같이 한다.
        내용 쓰기는 실행하려고 연 Windows가 이미 막고 있다. 실행하려고 연 파일과 AIDR이 경로로 다시 연 파일이
        같은지는 드라이버가 파일 ID를 넘겨야 확인할 수 있다 (남은 문제, 위협 모델에서 다룸)."""
        try:
            with deadline.start(), filelock.hold(p, quiet=True):   # 해시 시간까지 남은 시간에서 뺀다
                kind, value = self._check(p)
            if kind == "add":
                self._add_baseline(*value)
                return True, None
            if kind == "scan":
                with self._scan_lock:
                    value = self.scan(Path(p))
                if not blocks(value):
                    return True, value
                kind = "consume"
            if kind == "consume":
                with self._lock:
                    allowed = self.allow.consume(value["sha256"])
                return allowed, value
            return value
        except Exception:
            return False, None

    def _check(self, p: str):
        """파일을 잡은 채로 하는 확인. ("done", (허용?, 결과)) | ("add", (sha, 경로)) | ("scan", None) | ("consume", 결과)"""
        sha = self.sha256(Path(p))
        result = self.denied(sha, p) if self.denied else None
        if result is not None:
            return "consume", result   # 악성 해시·관리자 악성 판정: 서명·기준선·Store 확인보다 먼저 막는다
        try:
            return self._branch(p, sha)
        except SignerBusy as e:
            # 서명 확인이 밀렸거나 작업 프로세스를 다시 띄웠거나 Store 앱 확인을 잠시 막는 중: 더 기다리지 않고 막은 뒤
            # 확인 요청을 남긴다 (3차 검증 1). 이유는 실제 이유로 (8차 검증 3. 문구는 signer가 만든 것만)
            return "consume", suspect(p, sha, "검토 필요", str(e) or "서명 확인이 밀려 시간 초과")
        except SignerError:
            # 응답을 못 읽음 등: 조용히 막히지 않게 확인 요청을 남긴다 (5차 검증 1)
            return "consume", suspect(p, sha, "검토 필요", "서명 확인 실패")

    def _branch(self, p, sha):
        result = None
        if appx.package_root(p):
            result = self._store(p, sha)
        elif in_windows(p):
            result = self._windows(p, sha)
            if result is OFFICIAL:
                return "add", (sha, p)
        elif p.lower().endswith(".dll"):
            result = self._dll(p, sha)
        else:
            if sha in self.own:
                return "done", (True, None)
            result = self.known(sha, p) if self.known else None
            if result is not None and result.get("verdict") == "검토 필요":
                result = None   # 판단 못 한 캐시 결과(예: 큰 파일 부분 검사)는 서명 근거를 덮지 않는다
            if result is None:
                if self.signer.check(p)["status"] == "Valid":
                    self._later(p)
                    return "done", (True, None)
                return "scan", None
            if not blocks(result):
                return "done", (True, result)
        if result is None:
            return "done", (True, None)
        return "consume", result

    def _request(self, result):
        """차단한 것을 확인 요청·기록·알림으로 남긴다. 어느 하나가 실패해도 나머지는 한다 (1/2 감사 16, 검증 7)."""
        try:
            req_id = self.requests.create(result)
        except Exception as e:
            req_id = None
            self.warn(f"확인 요청을 만들지 못함 ({type(e).__name__}): {Path(result.get('path') or '?').name} 차단됨")
        try:
            with self._lock:
                self.record(result)
        except Exception as e:
            self.warn(f"기록 저장 실패: {type(e).__name__}")
        if req_id is not None:
            self.notify(req_id)

    def handle(self, msg) -> None:
        nt = path(msg)
        p = dos_path(nt, self.devices) or nt
        ok, result = self.judge(p)
        try:
            self.port.reply(msg.header.message_id, ok)
        except OSError:
            if result is None:   # 허용하려던 답이 늦었다 → 조용히 막히지 않게 알린다
                self.warn(f"시간 초과로 차단됨: {p.rsplit(chr(92), 1)[-1]}")
            if result is not None:   # 드라이버가 이미 시간 초과로 막았다 → 검토 필요로 확인 요청
                verdict = result["verdict"] if blocks(result) else BLOCK_FROM
                self._request(dict(result, verdict=verdict, reasons=[TIMEOUT_REASON, *result["reasons"]]))
            return
        if not ok and result is not None:
            self._request(result)

    def run(self, retry_wait=1.0, max_failures=5) -> None:
        """포트를 닫았으면(Ctrl+C → close) 조용히 끝난다. 그 밖의 받기 실패는 알리고 잠깐 뒤 다시 받는다
        (1/1: 닫지 않았는데 시작 직후 받기가 실패하면 아무 말 없이 꺼지던 문제)
        예상 밖 예외로 멈춰도 failed로 남긴다 (종료 코드 1, 1/2 검증 6)"""
        try:
            self._loop(retry_wait, max_failures)
        except Exception as e:
            self.failed = True
            self.warn(f"실행 검사가 예외로 멈춤: {type(e).__name__}")

    def _loop(self, retry_wait, max_failures):
        failures = 0
        while True:
            try:
                msg = self.port.get()
            except OSError as e:
                if getattr(self.port, "closed", True):
                    return
                failures += 1
                code = getattr(e, "winerror", None) or (e.args[0] if e.args else "")
                self.warn(f"받기 실패 {failures}/{max_failures}: {type(e).__name__} {code}")
                if failures >= max_failures:
                    self.failed = True
                    self.warn("받기 실패가 이어져 실행 검사를 멈춤 (드라이버는 AIDR이 없으면 허용으로 동작)")
                    return
                time.sleep(retry_wait)
                continue
            failures = 0
            threading.Thread(target=self.handle, args=(msg,), daemon=True).start()


def build_baseline(signer, folder="C:\\Windows", sha256=hashes.sha256_file):
    """(공식 {sha256: 경로}, 공식 아님 [(경로, 이유)], Microsoft 서명 파일의 루트 지문 Counter)"""
    items, odd, roots = {}, [], Counter()
    for root, _dirs, files in os.walk(folder):
        for name in files:
            if not name.lower().endswith(PROGRAM_EXTS):
                continue
            p = os.path.join(root, name)
            try:
                sig = signer.check(p)
                sha = sha256(Path(p))
            except Exception:
                continue
            if MS_SIGNER in sig["signer"] and sig["root"]:
                roots[sig["root"]] += 1
            if official(sig):
                items[sha] = p
            else:
                odd.append((p, problem(sig)))
    return items, odd, roots


def own_hashes(folders, sha256=hashes.sha256_file) -> set:
    """AIDR이 쓰는 python 폴더들의 exe·dll 해시 (pip 패키지 DLL은 대개 서명이 없다)"""
    found = set()
    for folder in folders:
        for root, _dirs, files in os.walk(folder):
            for name in files:
                if name.lower().endswith((".exe", ".dll")):
                    try:
                        found.add(sha256(Path(root) / name))
                    except OSError:
                        continue
    return found
