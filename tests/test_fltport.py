from ctypes import sizeof

from aidr.fltport import (
    READ_SIZE, Message, MessageHeader, Notification, ReplyHeader, ReplyMessage, contents,
)


def test_struct_sizes():
    assert sizeof(MessageHeader) == 16
    assert sizeof(Notification) == 1032
    assert sizeof(Message) == 1048
    assert sizeof(ReplyHeader) == 16
    assert sizeof(ReplyMessage) == 24


def test_contents_uses_bytes_to_scan():
    """bytes_to_scan=4, 앞 4칸에 b"abcd" → contents(msg) == b"abcd" """
    msg = Message()
    msg.notification.bytes_to_scan = 4
    msg.notification.contents[:4] = b"abcd"
    assert contents(msg) == b"abcd"


def test_contents_clamps_to_read_size():
    """bytes_to_scan=4096 → 결과 길이가 READ_SIZE(1024)"""
    msg = Message()
    msg.notification.bytes_to_scan = 4096
    assert len(contents(msg)) == READ_SIZE