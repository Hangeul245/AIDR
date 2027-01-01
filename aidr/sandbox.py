"""작업 프로세스를 AppContainer + Job Object 안에서 띄운다 (Windows 전용, ADR 0005 D안).

- AppContainer: 권한(capability) 0개. 사용자 파일 읽기, 네트워크가 막힌다
- Job Object: 메모리 상한, 자식 프로세스 금지, 본 프로세스가 죽으면 작업 프로세스도 같이 끝난다
- Python은 임베디드판 (Store판은 AppContainer 안에서 실행 별칭을 못 따라간다, 12/4 실험)
- 폴더 권한은 컨테이너 SID에만 읽기·실행으로 준다: python -m aidr.sandbox setup

python -m aidr.sandbox setup    프로필 만들기 + 폴더 권한 주기
python -m aidr.sandbox status   준비됐는지, 막혀야 할 것이 막히는지 확인
python -m aidr.sandbox cleanup  폴더 권한 되돌리기 + 프로필 삭제
python -m aidr.sandbox probe <정상 PE 파일>   컨테이너 안에서 특징 추출을 두 번 해 보고 오류 전체를 보여 준다 (점검용, 우리 파일만)
"""
import hashlib
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
# 설치본과 개발본이 한 PC에 같이 있어도 서로의 프로필·폴더 권한을 지우지 않게 이름을 나눈다 (1/2 검증 12)
def _profile_name(repo):
    return "aidr.parser.app" if (Path(repo) / "embed-python").is_dir() else "aidr.parser"


NAME = _profile_name(REPO)


def _embed_python():
    """임베디드 Python 위치: 환경 변수 → 설치본(app\\embed-python, 1/2부터 설치 프로그램에 들어감) → 개발 PC."""
    if os.environ.get("AIDR_EMBED_PYTHON"):
        return Path(os.environ["AIDR_EMBED_PYTHON"])
    installed = REPO / "embed-python" / "python.exe"
    if installed.is_file():
        return installed
    return Path(r"C:\airm\lab\appcontainer\py313\python.exe")


EMBED_PYTHON = _embed_python()
ICACLS = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "icacls.exe"   # 이름만으로 부르지 않는다
MEMORY_LIMIT_MB = 2048   # 12/10 실측: 20MB 이하 파일들에서 최대 851MB. 64MB 파일 여유를 두고 2배 넘게

_api = None   # Windows API 묶음. 처음 쓸 때 만든다 (다른 OS에서도 import는 되게)


def _marker():
    """setup·status 점검을 통과했다는 표시. 파일이 있는지만 보면 폴더 권한이 없어도 준비됨으로 보였다 (1/2 검증 2)."""
    # 코드 위치별로 따로 둔다 (다른 폴더의 복사본에서 status를 돌려도 이 표시를 지우지 않게)
    tag = hashlib.sha256(str(REPO / "aidr").lower().encode("utf-8")).hexdigest()[:8]
    # 검사 캐시 폴더(AIDR_CACHE_DIR)와 따로 둔다: 테스트가 캐시 폴더를 임시로 바꿔도 이 PC의 준비 표시는 그대로 보이게 (3차 검증)
    return Path(os.environ.get("AIDR_SANDBOX_STATE") or r"C:\airm\cache") / f"sandbox_ready_{NAME}_{tag}.json"


def _marker_data():
    return {"profile": NAME, "python": str(EMBED_PYTHON), "aidr": str(REPO / "aidr")}


def _mark(ok):
    """점검 결과를 표시로 남긴다. 실패하면 표시를 지운다."""
    m = _marker()
    try:
        if ok:
            m.parent.mkdir(parents=True, exist_ok=True)
            m.write_text(json.dumps(_marker_data(), ensure_ascii=False), encoding="utf-8")
        else:
            m.unlink(missing_ok=True)
    except OSError as e:
        print(f"  준비 표시를 {'남기지' if ok else '지우지'} 못함: {type(e).__name__}")
        return False
    return True


def ready():
    """AppContainer 실행기를 쓸 수 있는지: Windows + 임베디드 Python 있음 + 이 프로필·Python·코드 위치로 점검을 통과함."""
    if sys.platform != "win32" or not EMBED_PYTHON.is_file():
        return False
    try:
        return json.loads(_marker().read_text(encoding="utf-8")) == _marker_data()
    except (OSError, ValueError):
        return False


def load_aidr_code():
    """컨테이너 안에서 aidr 패키지를 파일 위치로 직접 불러오는 코드.

    저장소 루트(C:\\airm\\AIDR)는 소유자가 Administrators라 일반 권한으로 컨테이너에 목록 권한을 줄 수 없다(12/10).
    sys.path에 루트를 넣는 대신 aidr/__init__.py를 직접 지정하면 루트 목록을 읽지 않아도 된다.
    임베디드판은 _pth 때문에 PYTHONPATH도 무시한다.
    """
    pkg = REPO / "aidr"
    # 수학 라이브러리(OpenBLAS 등)는 CPU 스레드 수만큼 버퍼를 미리 잡아 메모리 상한에 걸린다(12/10).
    # 작업 프로세스는 파일을 하나씩 처리하므로 스레드 1개로 고정한다. numpy를 불러오기 전에 정해야 한다.
    return ("import os; os.environ.update(OPENBLAS_NUM_THREADS='1', OMP_NUM_THREADS='1', MKL_NUM_THREADS='1'); "
            "import sys, importlib.util as u; "
            f"s = u.spec_from_file_location('aidr', {str(pkg / '__init__.py')!r}, "
            f"submodule_search_locations=[{str(pkg)!r}]); "
            "m = u.module_from_spec(s); sys.modules['aidr'] = m; s.loader.exec_module(m)")


def worker_argv():
    """AppContainer 안에서 isolate_worker를 띄우는 명령."""
    code = load_aidr_code() + "; from aidr.isolate_worker import main; sys.exit(main())"
    return [str(EMBED_PYTHON), "-B", "-c", code]


def _load():
    global _api
    if _api is not None:
        return _api
    import ctypes as C
    import msvcrt
    from ctypes import wintypes as W

    class SECURITY_CAPABILITIES(C.Structure):
        _fields_ = [("AppContainerSid", C.c_void_p), ("Capabilities", C.c_void_p),
                    ("CapabilityCount", W.DWORD), ("Reserved", W.DWORD)]

    class STARTUPINFOW(C.Structure):
        _fields_ = [("cb", W.DWORD), ("lpReserved", W.LPWSTR), ("lpDesktop", W.LPWSTR), ("lpTitle", W.LPWSTR),
                    ("dwX", W.DWORD), ("dwY", W.DWORD), ("dwXSize", W.DWORD), ("dwYSize", W.DWORD),
                    ("dwXCountChars", W.DWORD), ("dwYCountChars", W.DWORD), ("dwFillAttribute", W.DWORD),
                    ("dwFlags", W.DWORD), ("wShowWindow", W.WORD), ("cbReserved2", W.WORD),
                    ("lpReserved2", C.c_void_p), ("hStdInput", W.HANDLE), ("hStdOutput", W.HANDLE),
                    ("hStdError", W.HANDLE)]

    class STARTUPINFOEXW(C.Structure):
        _fields_ = [("StartupInfo", STARTUPINFOW), ("lpAttributeList", C.c_void_p)]

    class PROCESS_INFORMATION(C.Structure):
        _fields_ = [("hProcess", W.HANDLE), ("hThread", W.HANDLE),
                    ("dwProcessId", W.DWORD), ("dwThreadId", W.DWORD)]

    class SECURITY_ATTRIBUTES(C.Structure):
        _fields_ = [("nLength", W.DWORD), ("lpSecurityDescriptor", C.c_void_p), ("bInheritHandle", W.BOOL)]

    class JOBOBJECT_BASIC_LIMIT_INFORMATION(C.Structure):
        _fields_ = [("PerProcessUserTimeLimit", C.c_int64), ("PerJobUserTimeLimit", C.c_int64),
                    ("LimitFlags", W.DWORD), ("MinimumWorkingSetSize", C.c_size_t),
                    ("MaximumWorkingSetSize", C.c_size_t), ("ActiveProcessLimit", W.DWORD),
                    ("Affinity", C.c_size_t), ("PriorityClass", W.DWORD), ("SchedulingClass", W.DWORD)]

    class IO_COUNTERS(C.Structure):
        _fields_ = [(n, C.c_uint64) for n in ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                                              "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(C.Structure):
        _fields_ = [("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION), ("IoInfo", IO_COUNTERS),
                    ("ProcessMemoryLimit", C.c_size_t), ("JobMemoryLimit", C.c_size_t),
                    ("PeakProcessMemoryUsed", C.c_size_t), ("PeakJobMemoryUsed", C.c_size_t)]

    k32 = C.WinDLL("kernel32", use_last_error=True)
    adv = C.WinDLL("advapi32", use_last_error=True)
    uenv = C.WinDLL("userenv")

    def sig(fn, args, res):
        fn.argtypes, fn.restype = args, res

    sig(uenv.CreateAppContainerProfile, [W.LPCWSTR, W.LPCWSTR, W.LPCWSTR, C.c_void_p, W.DWORD, C.POINTER(C.c_void_p)], C.c_long)
    sig(uenv.DeriveAppContainerSidFromAppContainerName, [W.LPCWSTR, C.POINTER(C.c_void_p)], C.c_long)
    sig(uenv.DeleteAppContainerProfile, [W.LPCWSTR], C.c_long)
    sig(adv.ConvertSidToStringSidW, [C.c_void_p, C.POINTER(W.LPWSTR)], W.BOOL)
    sig(adv.FreeSid, [C.c_void_p], C.c_void_p)
    sig(k32.LocalFree, [C.c_void_p], C.c_void_p)
    sig(k32.InitializeProcThreadAttributeList, [C.c_void_p, W.DWORD, W.DWORD, C.POINTER(C.c_size_t)], W.BOOL)
    sig(k32.UpdateProcThreadAttribute, [C.c_void_p, W.DWORD, C.c_size_t, C.c_void_p, C.c_size_t, C.c_void_p, C.c_void_p], W.BOOL)
    sig(k32.DeleteProcThreadAttributeList, [C.c_void_p], None)
    sig(k32.CreatePipe, [C.POINTER(W.HANDLE), C.POINTER(W.HANDLE), C.POINTER(SECURITY_ATTRIBUTES), W.DWORD], W.BOOL)
    sig(k32.SetHandleInformation, [W.HANDLE, W.DWORD, W.DWORD], W.BOOL)
    sig(k32.CreateProcessW, [W.LPCWSTR, W.LPWSTR, C.c_void_p, C.c_void_p, W.BOOL, W.DWORD, C.c_void_p,
                             W.LPCWSTR, C.POINTER(STARTUPINFOW), C.POINTER(PROCESS_INFORMATION)], W.BOOL)
    sig(k32.CreateJobObjectW, [C.c_void_p, W.LPCWSTR], W.HANDLE)
    sig(k32.SetInformationJobObject, [W.HANDLE, C.c_int, C.c_void_p, W.DWORD], W.BOOL)
    sig(k32.QueryInformationJobObject, [W.HANDLE, C.c_int, C.c_void_p, W.DWORD, C.c_void_p], W.BOOL)
    sig(k32.AssignProcessToJobObject, [W.HANDLE, W.HANDLE], W.BOOL)
    sig(k32.TerminateJobObject, [W.HANDLE, W.UINT], W.BOOL)
    sig(k32.ResumeThread, [W.HANDLE], W.DWORD)
    sig(k32.WaitForSingleObject, [W.HANDLE, W.DWORD], W.DWORD)
    sig(k32.GetExitCodeProcess, [W.HANDLE, C.POINTER(W.DWORD)], W.BOOL)
    sig(k32.TerminateProcess, [W.HANDLE, W.UINT], W.BOOL)
    sig(k32.OpenProcess, [W.DWORD, W.BOOL, W.DWORD], W.HANDLE)
    sig(k32.CloseHandle, [W.HANDLE], W.BOOL)

    _api = dict(C=C, W=W, msvcrt=msvcrt, k32=k32, adv=adv, uenv=uenv,
                SECURITY_CAPABILITIES=SECURITY_CAPABILITIES, STARTUPINFOEXW=STARTUPINFOEXW,
                PROCESS_INFORMATION=PROCESS_INFORMATION, SECURITY_ATTRIBUTES=SECURITY_ATTRIBUTES,
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION=JOBOBJECT_EXTENDED_LIMIT_INFORMATION)
    return _api


PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
CREATE_SUSPENDED = 0x00000004
CREATE_NO_WINDOW = 0x08000000
STARTF_USESTDHANDLES = 0x00000100
HANDLE_FLAG_INHERIT = 0x00000001
WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102
INFINITE = 0xFFFFFFFF
STILL_ACTIVE = 259
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
HR_ALREADY_EXISTS = 0x800700B7 - 2**32
JobObjectExtendedLimitInformation = 9
JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000


def _sid(create=False):
    """(SID 포인터, SID 문자열). create=True면 프로필이 없을 때 만든다."""
    a = _load()
    C, W = a["C"], a["W"]
    psid = C.c_void_p()
    hr = -1
    if create:
        hr = a["uenv"].CreateAppContainerProfile(NAME, NAME, "AIDR parser sandbox", None, 0, C.byref(psid))
    if not create or hr == HR_ALREADY_EXISTS:
        hr = a["uenv"].DeriveAppContainerSidFromAppContainerName(NAME, C.byref(psid))
    if hr != 0:
        raise OSError(f"AppContainer 프로필 실패 HRESULT=0x{hr & 0xFFFFFFFF:08X}")
    text = W.LPWSTR()
    if not a["adv"].ConvertSidToStringSidW(psid, C.byref(text)):
        a["adv"].FreeSid(psid)
        raise C.WinError(C.get_last_error())
    sid_str = text.value
    a["k32"].LocalFree(C.cast(text, C.c_void_p))
    return psid, sid_str


def _pipe(parent_end):
    """상속 가능한 파이프. 본 프로세스 쪽 끝은 상속되지 않게 막는다."""
    a = _load()
    C, W, k32 = a["C"], a["W"], a["k32"]
    sa = a["SECURITY_ATTRIBUTES"](C.sizeof(a["SECURITY_ATTRIBUTES"]), None, True)
    r, w = W.HANDLE(), W.HANDLE()
    if not k32.CreatePipe(C.byref(r), C.byref(w), C.byref(sa), 0):
        raise C.WinError(C.get_last_error())
    if not k32.SetHandleInformation(w if parent_end == "w" else r, HANDLE_FLAG_INHERIT, 0):
        raise C.WinError(C.get_last_error())
    return r, w


def _job(memory_mb):
    """메모리 상한, 프로세스 1개, 본 프로세스가 핸들을 닫으면(죽으면) 같이 종료되는 Job Object."""
    a = _load()
    C, k32 = a["C"], a["k32"]
    job = k32.CreateJobObjectW(None, None)
    if not job:
        raise C.WinError(C.get_last_error())
    info = a["JOBOBJECT_EXTENDED_LIMIT_INFORMATION"]()
    info.BasicLimitInformation.LimitFlags = (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_PROCESS_MEMORY
                                             | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                                             | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION)
    info.BasicLimitInformation.ActiveProcessLimit = 1
    info.ProcessMemoryLimit = memory_mb * 1024 * 1024
    if not k32.SetInformationJobObject(job, JobObjectExtendedLimitInformation, C.byref(info), C.sizeof(info)):
        err = C.get_last_error()
        k32.CloseHandle(job)
        raise C.WinError(err)
    return job


def _discard(f):
    try:
        while f.read(65536):
            pass
    except (OSError, ValueError):
        pass
    finally:
        f.close()


class ContainerProcess:
    """subprocess.Popen 대신 쓰는 객체. isolate.Worker가 쓰는 것만 있다 (stdin, stdout, poll, wait, kill)."""

    def __init__(self, args, hprocess, job, pid, stdin, stdout):
        self.args, self.pid = args, pid
        self.stdin, self.stdout = stdin, stdout
        self._h, self._job = hprocess, job
        self.returncode = None

    def poll(self):
        if self.returncode is None and self._h is not None:
            a = _load()
            if a["k32"].WaitForSingleObject(self._h, 0) == WAIT_OBJECT_0:
                self._finish()
        return self.returncode

    def wait(self, timeout=None):
        if self.returncode is None and self._h is not None:
            a = _load()
            ms = INFINITE if timeout is None else int(timeout * 1000)
            if a["k32"].WaitForSingleObject(self._h, ms) == WAIT_TIMEOUT:
                raise subprocess.TimeoutExpired(self.args, timeout)
            self._finish()
        return self.returncode

    def peak_memory_mb(self):
        """지금까지 작업 프로세스가 가장 많이 쓴 메모리 (메모리 상한을 정하려고 잰다). 끝났으면 None."""
        if self._job is None:
            return None
        a = _load()
        C = a["C"]
        info = a["JOBOBJECT_EXTENDED_LIMIT_INFORMATION"]()
        if not a["k32"].QueryInformationJobObject(self._job, JobObjectExtendedLimitInformation,
                                                  C.byref(info), C.sizeof(info), None):
            return None
        return info.PeakProcessMemoryUsed / (1024 * 1024)

    def kill(self):
        if self.returncode is None and self._job is not None:
            _load()["k32"].TerminateJobObject(self._job, 1)

    def _finish(self):
        a = _load()
        C, W, k32 = a["C"], a["W"], a["k32"]
        code = W.DWORD()
        k32.GetExitCodeProcess(self._h, C.byref(code))
        self.returncode = code.value
        for f in (self.stdin, self.stdout):
            try:
                f.close()
            except OSError:
                pass
        k32.CloseHandle(self._h)
        k32.CloseHandle(self._job)
        self._h = self._job = None

    def __del__(self):
        try:
            if self._job is not None:
                self.kill()
                self.wait(5)
        except Exception:
            pass


def spawn(argv, memory_mb=MEMORY_LIMIT_MB, cwd=None):
    """argv를 AppContainer + Job Object 안에서 띄운다. stderr는 버린다 (작업 프로세스 글자는 믿지 않는다)."""
    a = _load()
    C, k32 = a["C"], a["k32"]
    psid, _ = _sid()
    size = C.c_size_t(0)
    k32.InitializeProcThreadAttributeList(None, 1, 0, C.byref(size))   # 크기만 묻는 호출이라 실패가 정상
    attr = C.create_string_buffer(size.value)
    if not k32.InitializeProcThreadAttributeList(attr, 1, 0, C.byref(size)):
        a["adv"].FreeSid(psid)
        raise C.WinError(C.get_last_error())
    job = None
    pipes = []
    try:
        sc = a["SECURITY_CAPABILITIES"](psid, None, 0, 0)   # 권한 0개 = 파일·네트워크 없음
        if not k32.UpdateProcThreadAttribute(attr, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                                             C.byref(sc), C.sizeof(sc), None, None):
            raise C.WinError(C.get_last_error())
        job = _job(memory_mb)
        in_r, in_w = _pipe("w")
        out_r, out_w = _pipe("r")
        err_r, err_w = _pipe("r")
        pipes = [in_r, in_w, out_r, out_w, err_r, err_w]
        si = a["STARTUPINFOEXW"]()
        si.StartupInfo.cb = C.sizeof(a["STARTUPINFOEXW"])
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES
        si.StartupInfo.hStdInput, si.StartupInfo.hStdOutput, si.StartupInfo.hStdError = in_r, out_w, err_w
        si.lpAttributeList = C.cast(attr, C.c_void_p)
        pi = a["PROCESS_INFORMATION"]()
        cmd = C.create_unicode_buffer(subprocess.list2cmdline(argv))
        ok = k32.CreateProcessW(None, cmd, None, None, True,
                                EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW,
                                None, str(cwd or EMBED_PYTHON.parent), C.byref(si.StartupInfo), C.byref(pi))
        err = C.get_last_error()
        for h in (in_r, out_w, err_w):   # 작업 프로세스 쪽 끝은 본 프로세스가 닫아야 EOF가 전달된다
            k32.CloseHandle(h)
        pipes = [in_w, out_r, err_r]
        if not ok:
            raise C.WinError(err)
        # 멈춘 상태로 만들고 Job에 넣은 뒤에 출발시킨다 (Job 밖에서 한 줄도 돌지 않게)
        if not k32.AssignProcessToJobObject(job, pi.hProcess):
            err = C.get_last_error()
            k32.TerminateProcess(pi.hProcess, 1)
            k32.CloseHandle(pi.hThread)
            k32.CloseHandle(pi.hProcess)
            raise C.WinError(err)
        k32.ResumeThread(pi.hThread)
        k32.CloseHandle(pi.hThread)
        msvcrt = a["msvcrt"]
        stdin = os.fdopen(msvcrt.open_osfhandle(in_w.value, 0), "wb")
        stdout = os.fdopen(msvcrt.open_osfhandle(out_r.value, os.O_RDONLY), "rb")
        stderr = os.fdopen(msvcrt.open_osfhandle(err_r.value, os.O_RDONLY), "rb")
        pipes = []
        threading.Thread(target=_discard, args=(stderr,), daemon=True).start()
        proc = ContainerProcess(argv, pi.hProcess, job, pi.dwProcessId, stdin, stdout)
        job = None
        return proc
    finally:
        for h in pipes:
            k32.CloseHandle(h)
        if job is not None:
            k32.CloseHandle(job)
        k32.DeleteProcThreadAttributeList(attr)
        a["adv"].FreeSid(psid)


def is_alive(pid):
    """pid 프로세스가 아직 살아 있는지 (테스트용)."""
    a = _load()
    C, W, k32 = a["C"], a["W"], a["k32"]
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return False
    code = W.DWORD()
    k32.GetExitCodeProcess(h, C.byref(code))
    k32.CloseHandle(h)
    return code.value == STILL_ACTIVE


def run(code, memory_mb=MEMORY_LIMIT_MB, timeout=30, data=b"", peak=None):
    """임베디드 Python 코드 한 줄을 컨테이너 안에서 돌리고 (종료 코드, stdout)을 돌려준다 (점검·테스트용).

    peak에 빈 list를 넘기면 작업 프로세스 최대 메모리(MB)를 넣어 준다.
    """
    p = spawn([str(EMBED_PYTHON), "-B", "-c", code], memory_mb=memory_mb)
    out = []
    t = threading.Thread(target=lambda: out.append(p.stdout.read()), daemon=True)
    t.start()
    try:
        p.stdin.write(data)
        p.stdin.close()
    except OSError:
        pass
    t.join(timeout)          # 출력을 끝까지 읽은 뒤에 기다린다 (wait가 파이프를 닫기 전에)
    if t.is_alive():
        p.kill()
    if peak is not None:
        peak.append(p.peak_memory_mb())
    try:
        rc = p.wait(5)
    except subprocess.TimeoutExpired:
        rc = None
    return rc, (out[0] if out else b"").decode("utf-8", "replace")


def grant_dirs():
    """(폴더, 하위까지 상속) 목록. 저장소 루트는 주지 않는다 (aidr 패키지만, load_aidr_code 참고)."""
    dirs = [(EMBED_PYTHON.parent, True), (Path(sys.prefix).resolve(), True), (REPO / "aidr", True)]
    capa_rules = Path(os.environ.get("AIDR_CAPA_RULES", r"C:\airm\rules\capa"))
    if capa_rules.is_dir():
        dirs.append((capa_rules, True))   # 에뮬레이션 분석의 capa 규칙 (읽기만)
    return dirs


def _icacls(sid_str, grant):
    ok = True
    for d, inherit in grant_dirs():
        if grant:
            perm = "(OI)(CI)(RX)" if inherit else "(RX)"
            cmd = [str(ICACLS), str(d), "/grant", f"*{sid_str}:{perm}", "/Q"]
        else:
            cmd = [str(ICACLS), str(d), "/remove:g", f"*{sid_str}", "/Q"]
        r = subprocess.run(cmd, capture_output=True, text=True)
        print(f"  {'권한 추가' if grant else '권한 제거'} {'성공' if r.returncode == 0 else '실패'}: {d}")
        if r.returncode != 0:
            print("    " + (r.stdout + r.stderr).strip().replace("\n", "\n    ")[:500])
        ok &= r.returncode == 0
    return ok


PROBE_START = ("import os, traceback\ntry:\n    {load}\n    import aidr.isolate_worker; print('ok')\n"
               "except BaseException:\n    print('error')\n    print(traceback.format_exc().strip().splitlines()[-1])\n"
               "    d = {pkg!r}\n    try:\n        print('listdir', d, len(os.listdir(d)), 'entries')\n"
               "    except OSError as e:\n        print('listdir', d, type(e).__name__, e.winerror)")
PROBE_READ = ("import sys,json\ntry:\n    open(sys.stdin.readline().strip(),'rb').read(1); print('read')\n"
              "except OSError as e: print('blocked', type(e).__name__)")
PROBE_NET = ("import socket\ntry:\n    socket.create_connection(('1.1.1.1',443),timeout=3).close(); print('connected')\n"
             "except OSError as e: print('blocked', type(e).__name__)")
PROBE_CHILD = ("import subprocess,sys\ntry:\n    subprocess.run([sys.executable,'-c','0'],check=True); print('spawned')\n"
               "except OSError as e: print('blocked', type(e).__name__)")
PROBE_MEMORY = ("try:\n    b = bytearray({mb} * 1024 * 1024); print('allocated')\n"
                "except MemoryError: print('blocked MemoryError')")


PROBE_PE = ("import sys, traceback\n{load}\ndata = sys.stdin.buffer.read()\nprint('bytes', len(data), flush=True)\n"
            "for i in (1, 2):\n    try:\n        import thrember\n        r = thrember.PEFeatureExtractor().raw_features(data)\n"
            "        print(i, 'ok', len(r), 'keys', flush=True)\n    except BaseException:\n"
            "        print(i, 'error', flush=True)\n        traceback.print_exc(file=sys.stdout)\n        sys.stdout.flush()")


def probe(path):
    data = Path(path).read_bytes()
    peak = []
    rc, out = run(PROBE_PE.format(load=load_aidr_code()), timeout=120, data=data, peak=peak)
    print(out)
    print(f"종료 코드 {rc}, 최대 메모리 {peak[0]:.0f}MB (상한 {MEMORY_LIMIT_MB}MB)" if peak and peak[0]
          else f"종료 코드 {rc}")
    return 0 if rc == 0 else 1


def status():
    print(f"임베디드 Python: {EMBED_PYTHON} ({'있음' if EMBED_PYTHON.is_file() else '없음'}), 프로필 {NAME}")
    if sys.platform != "win32" or not EMBED_PYTHON.is_file():
        _mark(False)
        print("준비 안 됨")
        return 1
    probe = Path.home() / "aidr_sandbox_probe.txt"
    probe.write_text("probe", encoding="ascii")
    try:
        checks = [
            ("작업 프로세스 시작", PROBE_START.format(load=load_aidr_code(), pkg=str(REPO / "aidr")), b"", "ok"),
            ("사용자 파일 읽기", PROBE_READ, str(probe).encode() + b"\n", "blocked"),
            ("네트워크 1.1.1.1:443", PROBE_NET, b"", "blocked"),
            ("자식 프로세스 만들기", PROBE_CHILD, b"", "blocked"),
            ("메모리 상한 넘기기", PROBE_MEMORY.format(mb=MEMORY_LIMIT_MB + 256), b"", "blocked"),
        ]
        bad = 0
        for label, code, data, want in checks:
            rc, out = run(code, data=data)
            first = (out.strip().splitlines() or [f"(출력 없음, 종료 코드 {rc})"])[0]
            good = first.startswith(want)
            bad += not good
            print(f"  {'통과' if good else '실패'} {label}: {first}")
            if not good and label == "작업 프로세스 시작":
                print("\n".join("      " + line for line in out.strip().splitlines()[1:]))
        marked = _mark(not bad)
        print("준비됨 (검사가 격리 안에서 돎)" if not bad and marked else "준비 안 됨 (격리 없이 동작, 앱에 꺼짐으로 보임)")
        return 0 if not bad and marked else 1
    finally:
        probe.unlink(missing_ok=True)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if sys.platform != "win32":
        print("Windows 전용")
        return 1
    if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
        sys.stdout.reconfigure(encoding="utf-8")
    cmd = argv[0] if argv else "status"
    if cmd == "setup":
        if not EMBED_PYTHON.is_file():
            print(f"임베디드 Python 없음: {EMBED_PYTHON}")
            return 1
        psid, sid_str = _sid(create=True)
        _load()["adv"].FreeSid(psid)
        print(f"프로필 {NAME} 준비")
        if not _icacls(sid_str, grant=True):
            _mark(False)
            print("준비 안 됨 (폴더 권한 실패)")
            return 1
        return status()   # 권한을 준 뒤 실제로 컨테이너 안에서 돌려 봐야 준비됨 표시를 남긴다
    if cmd == "cleanup":
        psid, sid_str = _sid()
        _load()["adv"].FreeSid(psid)
        _mark(False)
        _icacls(sid_str, grant=False)
        hr = _load()["uenv"].DeleteAppContainerProfile(NAME)
        print(f"프로필 삭제 {'성공' if hr == 0 else f'실패 0x{hr & 0xFFFFFFFF:08X}'}")
        return 0
    if cmd == "status":
        return status()
    if cmd == "probe" and len(argv) > 1:
        return probe(argv[1])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
