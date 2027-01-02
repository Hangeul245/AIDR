"""검토 대기열과 관리자 판정: 검토 필요·의심 파일을 해시로 기억하고, 사람이 정한 등급을 다음 검사부터 쓴다.

- 판정은 CLI(review decide)로만 한다. AI 쪽 코드는 이 모듈을 부르지 않는다
- 파일 이름·등급·근거 문장만 저장한다 (경로·내용·점수 없음)
- 판정과 되돌림은 해시 체인 로그에 먼저 남긴다. 기록하지 못하면 판정도 하지 않는다
- 판정 로그는 에이전트 로그(audit.jsonl)와 따로 둔다 (같은 체인에 두 프로세스가 쓰면 깨짐)
- 로그와 안 맞는 "정상" 판정은 쓰지 않는다 (review.json만 고친 위조). "악성"은 안 맞아도 쓴다 (로그를 망가뜨려 지우지 못하게)
- watch가 켜진 동안 다른 창에서 판정할 수 있어서, 파일이 바뀌었으면 쓰기 전에 다시 읽는다
"""
import functools
import json
import os
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

from aidr.audit_log import AuditLog, verify
from aidr.grades import ORDER

QUEUED = ("검토 필요", "의심")
DECISIONS = ("정상", "악성")
UNCONFIRMED = "확인 실패"
MIN_PREFIX = 8
MAX_REASONS = 3
LOG_NAME = "review_audit.jsonl"


class ReviewError(Exception):
    pass


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _valid(raw):
    return isinstance(raw, dict) and all(
        isinstance(i, dict) and isinstance(i.get("name"), str) and i.get("grade") in QUEUED
        and isinstance(i.get("reasons"), list) and isinstance(i.get("count"), int)
        and isinstance(i.get("first_seen"), str)
        and (i.get("decision") is None or (i["decision"] in DECISIONS and isinstance(i.get("decided_at"), str))) for i in raw.values())


def _locked(fn):
    """같은 Reviews를 여러 스레드가 쓴다 (guard: 전체 검사의 lookup과 기록의 add·save). 읽기와 쓰기가 겹치면
    기록이 빠지거나 저장이 실패했다 (0.1.5 검증 1·5)"""
    @functools.wraps(fn)
    def wrap(self, *a, **kw):
        with self.lock:
            return fn(self, *a, **kw)
    return wrap


class Reviews:
    """sha256 → {"name", "grade", "reasons", "first_seen", "last_seen", "count"} + 판정했으면 {"decision", "decided_at"}"""

    def __init__(self, path, log_path):
        self.lock = threading.RLock()   # 안에서 다시 잡아도 되게 (remember → add·save)
        self.path = Path(path)
        self.log_path = Path(log_path)
        self.items = {}
        self.stamp = None       # 마지막으로 읽거나 쓴 파일의 (수정 시각, 크기)
        self.readable = True    # False면 저장하지 않는다 (못 읽은 판정을 빈 목록으로 덮어쓰지 않게)
        self.logged = {}        # 해시 앞 12자 → 로그의 마지막 판정 (되돌렸으면 None)
        self.log_stamp = None   # logged를 만들 때 로그의 (수정 시각, 크기)
        self._refresh()

    def _stamp(self):
        st = self.path.stat()
        return st.st_mtime_ns, st.st_size

    def _refresh(self):
        try:
            stamp = self._stamp()
            if stamp == self.stamp:
                self.readable = True
                return
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if not _valid(raw):
                raise ValueError
        except FileNotFoundError:
            if self.stamp is not None:
                self.items, self.stamp = {}, None
            self.readable = True
        except OSError:
            self.readable = False
        except ValueError:
            broken = self.path.with_name(f"review.broken-{datetime.now():%Y%m%d%H%M%S%f}.json")
            print(f"검토 대기열 파일이 깨져서 새로 시작함, 원본은 {broken.name}", file=sys.stderr)
            self.items, self.stamp = {}, None
            try:
                os.replace(self.path, broken)
                self.readable = True
            except OSError:
                self.readable = False
        else:
            self.items, self.stamp, self.readable = raw, stamp, True

    @_locked
    def save(self):
        # shortcut: 읽기와 쓰기 사이 몇 ms에 다른 창이 쓴 것은 덮어쓴다, 여러 프로세스가 자주 쓰게 되면 파일 잠금으로
        if not self.readable:
            raise PermissionError("review.json을 읽지 못함")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.items, ensure_ascii=False, indent=1), encoding="utf-8")
        os.replace(tmp, self.path)
        self.stamp = self._stamp()

    @_locked
    def add(self, result):
        """검토 필요·의심이고 아직 판정되지 않았으면 대기열에 넣거나 횟수를 올리고 True. 저장은 save()."""
        sha = result.get("sha256")
        if result["verdict"] not in QUEUED or not sha:   # 읽지 못한 파일은 해시가 없어 기억할 수 없다
            return False
        if result.get("unstable") and result["verdict"] == "검토 필요":
            # 검사하는 동안 바뀌기만 한 파일(쓰는 중인 로그 등)은 쌓지 않는다 (1/2 검증 9).
            # 의심 이상은 실제 근거가 있어서 남긴다 (2차 검증 7)
            return False
        item = self.items.get(sha)
        if item and item.get("decision"):
            return False
        name = "".join(c if c.isprintable() else "?" for c in Path(result["path"]).name)
        now = _now()
        grade, reasons = result["verdict"], result["reasons"][:MAX_REASONS]
        if item and ORDER[item["grade"]] > ORDER[grade]:
            # 더 높은 등급으로 이미 기다리는 중이면 그 등급과 근거를 지킨다 (에뮬레이션 실패가 의심을 덮던 것, 1/2 검증 5)
            grade, reasons = item["grade"], item["reasons"]
        self.items[sha] = {
            "name": name,
            "grade": grade,
            "reasons": reasons,
            "first_seen": item["first_seen"] if item else now,
            "last_seen": now,
            "count": item["count"] + 1 if item else 1,
        }
        return True

    @_locked
    def remember(self, results):
        """검사 결과들을 대기열에 넣고 저장한다. 저장 실패가 검사를 멈추지는 않는다."""
        self._refresh()
        if not any([self.add(r) for r in results]):
            return
        try:
            self.save()
        except OSError:
            print("검토 대기열을 저장하지 못함 (검사 결과는 그대로)", file=sys.stderr)

    @_locked
    def lookup(self, sha256):
        """관리자 판정("정상"/"악성"). 없으면 None, 로그와 안 맞는 정상 판정이면 UNCONFIRMED."""
        self._refresh()
        decision = self.items.get(sha256, {}).get("decision")
        return UNCONFIRMED if decision == "정상" and not self.matches_log(sha256) else decision

    def matches_log(self, sha256):
        """지금 판정이 로그의 마지막 판정 기록과 같은지."""
        return self._logged().get(sha256[:12]) == self.items[sha256].get("decision")

    def _logged(self):
        """로그의 마지막 판정들. 로그가 없거나 못 읽거나 깨졌으면 빈 dict. 로그가 바뀌었을 때만 다시 읽는다."""
        try:
            st = self.log_path.stat()
            stamp = st.st_mtime_ns, st.st_size
            if stamp != self.log_stamp:
                self.logged = self._read_log()
                self.log_stamp = stamp
        except OSError:
            return {}
        return self.logged

    def _read_log(self):
        last = {}
        try:
            if not verify(self.log_path)[0]:
                return {}
            with open(self.log_path, encoding="utf-8") as f:
                for rec in (json.loads(line) for line in f if line.strip()):
                    if rec["event"] in ("review_decide", "review_undo"):
                        last[rec["data"]["sha256"]] = rec["data"]["verdict"] if rec["event"] == "review_decide" else None
        except (ValueError, KeyError, TypeError):
            return {}
        return last

    def waiting(self):
        return {sha: i for sha, i in self.items.items() if not i.get("decision")}

    def decided(self):
        return {sha: i for sha, i in self.items.items() if i.get("decision")}

    @_locked
    def decide(self, prefix, verdict):
        """대기 항목 하나를 판정한다. 전체 해시를 돌려준다."""
        if verdict not in DECISIONS:
            raise ReviewError("판정은 정상 또는 악성만 됨")
        self._refresh()
        sha = self._find(prefix, self.waiting())
        self._write_log("review_decide", sha, verdict)
        self.items[sha].update(decision=verdict, decided_at=_now())
        self._save_or_error()
        return sha

    @_locked
    def undo(self, prefix):
        """판정을 지우고 대기열로 되돌린다. 전체 해시를 돌려준다."""
        self._refresh()
        sha = self._find(prefix, self.decided())
        self._write_log("review_undo", sha, self.items[sha]["decision"])
        del self.items[sha]["decision"], self.items[sha]["decided_at"]
        self._save_or_error()
        return sha

    @staticmethod
    def _find(prefix, items):
        prefix = prefix.lower()
        if len(prefix) < MIN_PREFIX:
            raise ReviewError(f"해시 앞자리는 {MIN_PREFIX}자 이상이어야 함")
        found = [sha for sha in items if sha.startswith(prefix)]
        if len(found) != 1:
            raise ReviewError(f"맞는 항목이 {len(found)}개")
        return found[0]

    def _write_log(self, event, sha, verdict):
        if not self.readable:
            raise ReviewError("검토 대기열을 읽지 못함")
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            AuditLog(self.log_path).write(event, {"sha256": sha[:12], "verdict": verdict})
        except (OSError, ValueError, KeyError, TypeError):
            raise ReviewError("판정 기록을 남기지 못해 바꾸지 않음") from None

    def _save_or_error(self):
        try:
            self.save()
        except OSError:
            raise ReviewError("저장하지 못함, 판정이 바뀌지 않음") from None
