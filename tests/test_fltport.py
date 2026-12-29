from ctypes import sizeof

from aidr.fltport import (
    PATH_BYTES, REPLY_SIZE, Message, MessageHeader, Notification, ReplyHeader, ReplyMessage, path,
)


def _msg(raw: bytes, n: int) -> Message:
    msg = Message()
    msg.notification.path_bytes = n
    msg.notification.path[:len(raw)] = raw
    return msg


def test_struct_sizes():
    assert sizeof(MessageHeader) == 16
    assert sizeof(Notification) == 2056
    assert sizeof(Message) == 2072
    assert sizeof(ReplyHeader) == 16
    assert sizeof(ReplyMessage) == 24
    assert REPLY_SIZE == 17


def test_path_uses_path_bytes():
    raw = "\\Device\\HarddiskVolume3\\한글\\a.exe".encode("utf-16-le")
    assert path(_msg(raw + "zz".encode("utf-16-le"), len(raw))) == "\\Device\\HarddiskVolume3\\한글\\a.exe"


def test_path_clamps_to_buffer():
    assert len(path(_msg(b"", 999999))) == PATH_BYTES // 2


def test_path_ignores_odd_byte():
    assert path(_msg("ab".encode("utf-16-le") + b"c", 5)) == "ab"
