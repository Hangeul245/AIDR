import ctypes
from ctypes import Structure, byref, c_int32, c_uint32, c_uint64, c_ubyte, c_void_p, sizeof

PORT_NAME = "\\ScannerPort"
PATH_BYTES = 2048
ASYNC_HANDLE = 0       # 비동기 핸들: 받기를 기다리는 동안 다른 스레드가 답할 수 있게
HR_IO_PENDING = -2147023899   # HRESULT_FROM_WIN32(ERROR_IO_PENDING) = 0x800703E5


class Overlapped(Structure):
    _fields_ = [("internal", ctypes.c_size_t), ("internal_high", ctypes.c_size_t),
                ("offset", c_uint32), ("offset_high", c_uint32), ("event", c_void_p)]


class MessageHeader(Structure):
    _fields_ = [("reply_length", c_uint32), ("message_id", c_uint64)]

class Notification(Structure):
    _fields_ = [("path_bytes", c_uint32), ("reserved", c_uint32), ("path", c_ubyte * PATH_BYTES)]

class Message(Structure):
    _fields_ = [("header", MessageHeader), ("notification", Notification)]

class ReplyHeader(Structure):
    _fields_ = [("status", c_int32), ("message_id", c_uint64)]

class Reply(Structure):
    _fields_ = [("safe_to_open", c_ubyte)]

class ReplyMessage(Structure):
    _fields_ = [("header", ReplyHeader), ("reply", Reply)]


REPLY_SIZE = sizeof(ReplyHeader) + sizeof(Reply)


def path(msg: Message) -> str:
    """드라이버가 보낸 경로(UTF-16). path_bytes와 PATH_BYTES 중 작은 만큼, 짝수 바이트로 잘라 디코딩"""
    n = min(msg.notification.path_bytes, PATH_BYTES) & ~1
    return bytes(msg.notification.path[:n]).decode("utf-16-le", errors="replace")


class Port:
    def __init__(self, name: str = PORT_NAME): 
        self._name = name
        self._handle = None
        self._flt = None
        self._k32 = None

    def connect(self) -> None:
        from ctypes import wintypes
        self._k32 = ctypes.WinDLL("kernel32")
        self._flt = ctypes.WinDLL("fltlib")

        f = self._flt.FilterConnectCommunicationPort

        f.restype = ctypes.HRESULT

        f.argtypes = [
            wintypes.LPCWSTR,      
            wintypes.DWORD,       
            c_void_p,     
            wintypes.WORD,       
            c_void_p,       
            ctypes.POINTER(wintypes.HANDLE), # hPort (byref(handle)로 넘기는 부분)
        ]
        f = self._flt.FilterGetMessage
        f.restype = ctypes.c_long    # 비동기라 IO_PENDING을 직접 본다

        f.argtypes = [wintypes.HANDLE, c_void_p, wintypes.DWORD, c_void_p]

        f = self._flt.FilterReplyMessage
        f.restype = ctypes.HRESULT

        f.argtypes = [
            wintypes.HANDLE,       
            c_void_p,     
            wintypes.DWORD   
        ]

        f = self._k32.CreateEventW
        f.restype = wintypes.HANDLE
        f.argtypes = [c_void_p, wintypes.BOOL, wintypes.BOOL, c_void_p]

        f = self._k32.GetOverlappedResult
        f.restype = wintypes.BOOL
        f.argtypes = [wintypes.HANDLE, c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL]

        f = self._k32.CancelIoEx
        f.restype = wintypes.BOOL
        f.argtypes = [wintypes.HANDLE, c_void_p]

        f = self._k32.CloseHandle
        f.restype = wintypes.BOOL
        f.argtypes = [wintypes.HANDLE]

        handle = wintypes.HANDLE()
        self._flt.FilterConnectCommunicationPort(self._name, ASYNC_HANDLE, None, 0, None, byref(handle))
        self._handle = handle

    def get(self) -> Message:
        """메시지가 올 때까지 기다린다. 동기 핸들은 받기를 기다리는 동안 같은 핸들의 답장까지 줄 세워서
        (답이 10초를 넘겨 드라이버가 차단함) 비동기로 받고 이벤트로 기다린다."""
        from ctypes import wintypes
        msg = Message()
        ov = Overlapped()
        ov.event = self._k32.CreateEventW(None, True, False, None)
        if not ov.event:
            raise ctypes.WinError()
        try:
            hr = self._flt.FilterGetMessage(self._handle, byref(msg), sizeof(Message), byref(ov))
            if hr == HR_IO_PENDING:
                n = wintypes.DWORD()
                if not self._k32.GetOverlappedResult(self._handle, byref(ov), byref(n), True):
                    raise ctypes.WinError()
            elif hr != 0:
                raise OSError(f"FilterGetMessage 실패 0x{hr & 0xFFFFFFFF:08X}")
            return msg
        finally:
            self._k32.CloseHandle(ov.event)

    def reply(self, message_id: int, safe: bool) -> None:
        r = ReplyMessage()
        r.header.message_id = message_id
        r.reply.safe_to_open = int(safe)

        self._flt.FilterReplyMessage(self._handle, byref(r), REPLY_SIZE)



    @property
    def closed(self) -> bool:
        return self._handle is None

    def close(self) -> None:
        """먼저 닫힘으로 표시한 뒤 기다리던 받기를 취소한다 (취소 에러를 받은 스레드가 closed를 보고 조용히 끝나게)"""
        handle, self._handle = self._handle, None
        if handle is None:
            return
        self._k32.CancelIoEx(handle, None)
        self._k32.CloseHandle(handle)
