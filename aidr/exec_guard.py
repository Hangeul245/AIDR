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

from aidr import appx, hashes
from aidr.fltport import path
from aidr.grades import ORDER
from aidr.signer import MS_SIGNER, official, problem

BLOCK_FROM = "검토 필요"
WINDOWS = "c:\\windows\\"
PROGRAM_EXTS = (".exe", ".scr", ".com")
TIMEOUT_REASON = "검사 시간 초과 (드라이버가 먼저 차단)"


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
                 sha256=hashes.sha256_file, own=(), known=None, warn=None):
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
        self._lock = threading.Lock()   # 캐시·검토·허용권·기준선 파일을 한 번에 하나만 쓴다
        self._ok_dlls = set()
        self._packages = {}   # Store 앱 패키지 상태 캐시
        self.own = set(own)
        self.warn = warn or (lambda text: print(text, flush=True))
        self.known = known      # (sha256, 경로) → 이미 아는 결과 또는 None
        self.stopping = False   # 끄는 중: 뒤쪽 검사가 끊겨서 나온 결과는 기록하지 않는다

    def _windows(self, p):
        sha = self.sha256(Path(p))
        if self.baseline.has(sha):
            return None
        sig = self.signer.check(p)
        if official(sig):
            try:
                with self._lock:
                    self.baseline.add(sha, p, "서명 확인")
            except Exception:
                pass    # 공식 파일은 맞다. 기준선에 못 넣으면 다음에 다시 서명을 본다
            return None
        why = problem(sig)
        if self.baseline.known_path(p):
            why = "기준선 파일이 바뀜, " + why
        return suspect(p, sha, "의심", "Windows 폴더인데 " + why)

    def _store(self, p):
        sha = self.sha256(Path(p))
        if sha in self._ok_dlls or sha in self.own:
            return None
        why = appx.problem(p, self.signer, self._packages)
        if why is None:
            self._ok_dlls.add(sha)
            return None
        return suspect(p, sha, "의심", "Store 앱 파일 확인 실패: " + why)

    def _dll(self, p):
        sha = self.sha256(Path(p))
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
                with self._lock:
                    r = self.scan(Path(p))
            except Exception:
                return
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
        """(허용?, 결과)"""
        try:
            if appx.package_root(p):
                result = self._store(p)
            elif in_windows(p):
                result = self._windows(p)
            elif p.lower().endswith(".dll"):
                result = self._dll(p)
            else:
                sha = self.sha256(Path(p))
                if sha in self.own:
                    return True, None
                result = self.known(sha, p) if self.known else None
                if result is not None and result.get("verdict") == "검토 필요":
                    result = None   # 판단 못 한 캐시 결과(예: 큰 파일 부분 검사)는 서명 근거를 덮지 않는다
                if result is None:
                    if self.signer.check(p)["status"] == "Valid":
                        self._later(p)
                        return True, None
                    with self._lock:
                        result = self.scan(Path(p))
                if not blocks(result):
                    return True, result
            if result is None:
                return True, None
            with self._lock:
                allowed = self.allow.consume(result["sha256"])
            return allowed, result
        except Exception:
            return False, None

    def _request(self, result):
        try:
            req_id = self.requests.create(result)
        except (OSError, KeyError, TypeError):
            return
        with self._lock:
            self.record(result)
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
        (1/1: 닫지 않았는데 시작 직후 받기가 실패하면 아무 말 없이 꺼지던 문제)"""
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
