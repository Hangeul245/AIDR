"""실행 검사 요청 하나의 남은 시간 (0.1.4 3차 검증 1).

드라이버는 요청을 보낸 뒤 10초가 지나면 스스로 막는다. 그 10초에는 파일 해시 시간도 들어가서,
서명 확인 대기(차례 4초 + 답 4초)와 같은 패키지 대기만 따로 정하면 큰 파일에서 넘칠 수 있었다.
guard가 요청을 받을 때 시작하고, 기다리는 곳들은 남은 시간 안에서만 기다린다.
스레드마다 따로다. 시작하지 않은 스레드(목록 다시 읽기 등)는 제한 없음.
"""
import contextlib
import math
import threading
import time

BUDGET = 9.5   # 드라이버 10초에서 답을 보내고 기록할 여유를 뺀 것

_local = threading.local()


@contextlib.contextmanager
def start(seconds=BUDGET, clock=time.monotonic):
    _local.until, _local.clock = clock() + seconds, clock
    try:
        yield
    finally:
        _local.until = None


def left():
    """남은 초. 시작하지 않았으면 무한."""
    until = getattr(_local, "until", None)
    return math.inf if until is None else until - _local.clock()
