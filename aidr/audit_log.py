"""해시 체인 로그 (5주차, 교과서 9장).

- 줄마다 앞 줄의 해시를 품는다. 중간 줄을 고치거나 지우면 그 뒤 해시가 전부 안 맞는다
- 한 줄: {"seq", "time", "event", "data", "prev", "hash"}, hash = SHA-256(prev + 나머지 칸 JSON)
- 감독자 훅으로 붙인다. 기록에는 길이·종류만 남기고 대화 내용·파일 내용은 남기지 않는다
- 기록이 실패하면 훅이 예외를 내고 → 하네스가 막고 → 최소 검토 필요 (기록 없는 판정은 없다)
"""
import hashlib
import json
import time

GENESIS = "0" * 64
TAIL_BYTES = 65536


def _digest(prev, body):
    raw = prev + json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path, clock=time.time):
        self.path = path
        self.clock = clock
        self.seq, self.prev = self._tail()

    def _tail(self):
        """마지막 기록만 필요해서 끝의 64KB만 읽는다 (0.1.5 리뷰 9). 그 안에 온전한 줄이 없으면 전체를 읽는다.
        끝부분만 보므로 중간이 깨진 로그에도 이어 쓴다. 조작 탐지는 verify()가 파일 전체로 한다 (0.1.5 검증 2)"""
        try:
            with open(self.path, "rb") as f:
                end = f.seek(0, 2)
                start = max(0, end - TAIL_BYTES)
                f.seek(start)
                lines = [l for l in f.read().splitlines()[1 if start else 0:] if l.strip()]
                if not lines and start:
                    f.seek(0)
                    lines = [l for l in f.read().splitlines() if l.strip()]
        except FileNotFoundError:
            return 0, GENESIS
        last = json.loads(lines[-1].decode("utf-8")) if lines else None
        return (last["seq"] + 1, last["hash"]) if last else (0, GENESIS)

    def write(self, event, data=None):
        body = {"seq": self.seq, "time": round(self.clock(), 3), "event": event, "data": data or {}}
        h = _digest(self.prev, body)
        line = json.dumps({**body, "prev": self.prev, "hash": h}, ensure_ascii=False)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
            f.flush()
        self.seq, self.prev = self.seq + 1, h

    def hooks(self):
        """감독자에 넘길 [(시점, 함수)]. 내용 대신 개수·길이만 적는다."""
        def size(messages):
            return sum(len(m.get("content", "")) for m in messages)
        return [
            ("before_llm", lambda p: self.write("before_llm", {"messages": len(p["messages"]), "chars": size(p["messages"])})),
            ("after_llm", lambda p: self.write("after_llm", {"chars": len(p["output"])})),
            ("on_error", lambda p: self.write("on_error", {"reason": p["reason"]})),
            ("on_end", lambda p: self.write("on_end", {"result": p["result"] if isinstance(p["result"], str) else None})),
        ]


def verify(path):
    """(맞음 여부, 처음 틀린 seq 또는 None). 파일이 없으면 빈 로그로 맞음."""
    prev = GENESIS
    try:
        with open(path, encoding="utf-8") as f:
            lines = [l for l in f if l.strip()]
    except FileNotFoundError:
        return True, None
    for i, line in enumerate(lines):
        try:
            rec = json.loads(line)
            body = {k: rec[k] for k in ("seq", "time", "event", "data")}
            ok = rec["seq"] == i and rec["prev"] == prev and rec["hash"] == _digest(prev, body)
        except (ValueError, KeyError, TypeError):
            ok = False
        if not ok:
            return False, i
        prev = rec["hash"]
    return True, None
