import ctypes
from ctypes import Structure, byref, c_int32, c_uint32, c_uint64, c_ubyte, c_void_p, sizeof

PORT_NAME = "\\ScannerPort"
READ_SIZE = 1024


class MessageHeader(Structure):
    _fields_ = [("reply_length", c_uint32), ("message_id", c_uint64)]

class Notification(Structure):
    _fields_ = [("bytes_to_scan", c_int32), ("reserved", c_uint32), ("contents", c_ubyte * 1024)]
class Message(Structure):
    _fields_ = [("header", MessageHeader), ("notification", Notification)]

class ReplyHeader(Structure):
    _fields_ = [("status", c_int32), ("message_id", c_uint64)]

class Reply(Structure):
    _fields_ = [("safe_to_open", c_ubyte)]

class ReplyMessage(Structure):
    _fields_ = [("header", ReplyHeader), ("reply", Reply)]


def contents(msg: Message) -> bytes:
    """bytes_to_scan과 READ_SIZE 중 작은 만큼만 잘라서 반환"""
    n = min(msg.notification.bytes_to_scan, READ_SIZE)
    return bytes(msg.notification.contents[:n])
    
    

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
        f.restype = ctypes.HRESULT

        f.argtypes = [
            wintypes.HANDLE,      
            wintypes.DWORD,       
            c_void_p,     
            wintypes.DWORD   
        ]

        f = self._k32.FilterReplayMessage
        f.restype = ctypes.HRESULT

        f.argtypes = [
            wintypes.HANDLE,       
            c_void_p,     
            wintypes.DWORD   
        ]

        f = self._k32.CloseHandle
        f.restype = wintypes.BOOL
        f.argtypes = [wintypes.HANDLE]

        handle = wintypes.HANDLE()
        self._flt.FilterConnectCommunicationPort(self._name, 0, None, 0, None, byref(handle))
        self._handle = handle

    def get(self) -> Message:
        """FilterGetMessage 올 때까지 대기"""
        msg = Message()
        self._flt.FilterGetMessage(self._handle, byref(msg), sizeof(Message), None)
        return msg
    
    def reply(self, message_id: int, safe: bool) -> None:
        r = ReplyMessage()
        r.header.message_id = message_id
        r.reply.safe_to_open = int(safe)

        self._flt.FilterReplyMessage(self._handle, byref(r), sizeof(ReplyMessage))



    def close(self) -> None:

        if self._handle is None:
            return
        self._k32.CloseHandle(self._handle)
        self._handle = None