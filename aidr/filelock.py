"""검사하는 동안 파일을 쓰기·이름 바꾸기 못 하게 잡아 둔다 (Windows 전용, 1/2 검증 3).

- 읽기 권한만, 공유는 읽기만 허락(FILE_SHARE_READ)해서 연다. 연 동안 다른 프로세스는 쓰기·삭제·이름 바꾸기로 못 연다
- 이미 누가 쓰기로 열어 둔 파일(쓰는 중인 로그·DB)은 못 잡는다 → False. 부르는 쪽이 검사 뒤 해시를 다시 잰다
- 실행 중인 프로그램 파일은 Windows가 이미 쓰기를 막고 있고, 이 잠금과 같이 열 수 있다
- Windows가 아니면 잡지 않는다 (False)
"""
import contextlib
import sys

GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x1
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x80
ERROR_SHARING_VIOLATION = 32

_k32 = None


def _api():
    global _k32
    if _k32 is None:
        import ctypes
        from ctypes import wintypes as W
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, ctypes.c_void_p, W.DWORD, W.DWORD, W.HANDLE]
        k32.CreateFileW.restype = ctypes.c_void_p
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = W.BOOL
        _k32 = k32
    return _k32


def _open(path):
    """잡은 핸들, 누가 쓰는 중이면 None. 그 밖의 실패는 OSError."""
    import ctypes
    k32 = _api()
    h = k32.CreateFileW(str(path), GENERIC_READ, FILE_SHARE_READ, None, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, None)
    if h in (None, ctypes.c_void_p(-1).value):
        err = ctypes.get_last_error()
        if err == ERROR_SHARING_VIOLATION:
            return None
        raise ctypes.WinError(err)
    return h


@contextlib.contextmanager
def hold(path, quiet=False):
    """with hold(p) as locked: locked가 True면 그 안에서 파일 내용과 이름이 바뀌지 않는다.
    quiet=True면 잡지 못한 이유가 무엇이든 False (실행 검사: 잠금 실패가 곧 차단이 되지 않게)."""
    h = None
    if sys.platform == "win32":
        try:
            h = _open(path)
        except OSError:
            if not quiet:
                raise
    try:
        yield h is not None
    finally:
        if h is not None:
            _api().CloseHandle(h)
