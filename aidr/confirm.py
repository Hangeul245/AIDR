"""실행 전 확인 (7주차). 막힌 실행 파일을 사용자에게 보여 주고 [취소 / 1회 실행]을 받는다.

- 영구 허용 없음. "1회 실행"은 그 해시에 짧은 1회용 허용권만 준다
- 요청에는 파일 이름·등급·근거 앞 3개·sha256만 (경로·내용 없음)
- 답은 해시 체인 로그(confirm_audit.jsonl)에 먼저 남긴다. 못 남기면 허용도 안 한다
- 창을 닫거나 답이 없으면 계속 막힌 상태 (아무것도 안 줌)
"""
import json
import os
import secrets
import time
import re
from pathlib import Path, PureWindowsPath

from aidr.audit_log import AuditLog

CHOICES = ("cancel", "run_once")
ALLOW_SECONDS = 60          # 허용권 유효 시간
REQUEST_SECONDS = 300       # 답 없는 요청은 이 시간이 지나면 무효
LOG_NAME = "confirm_audit.jsonl"


class ConfirmError(Exception):
    pass


def valid_id(req_id) -> bool:
    return isinstance(req_id, str) and len(req_id) == 16 and re.fullmatch(r"[0-9a-f]{16}", req_id) is not None


class AllowOnce:
    """sha256 → 허용권 만료 시각. 파일(allow_once.json)에 저장."""

    def __init__(self, path, ttl=ALLOW_SECONDS, clock=time.time):
        self.path = Path(path)  # 문자열이 들어와도 Path 객체로 변환해 저장
        self.ttl = ttl
        self.clock = clock
     

    def _load(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}
        
               # 파일 읽기. 없거나 깨졌으면 {} (깨졌으면 허용 없음 = 안전한 쪽)

    def _save(self, items):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(items, ensure_ascii=False, indent=1), encoding="utf-8")
        os.replace(tmp, self.path)   # tmp에 쓰고 os.replace (review.py save와 같은 방식)

    def grant(self, sha256):
        items = self._load()
        items[sha256] = self.clock() + self.ttl
        self._save(items)
        # items[sha256] = 지금 + ttl, 저장

    def consume(self, sha256) -> bool:
        items = self._load()
        expire_at = items.get(sha256)
        if expire_at is None:
            return False
        if self.clock() >= expire_at:
            del items[sha256]
            self._save(items)
            return False
        del items[sha256]
        self._save(items)
        return True
        # 있고 안 지났으면: 지우고 저장하고 True. 없거나 지났으면 False (지난 건 지우기)


class Requests:
    """확인 요청. 요청 하나 = 파일 하나 (<dir>/<id>.json)."""

    def __init__(self, folder, log_path, allow, clock=time.time):
        self.log_path = Path(log_path)
        self.allow = allow
        self.clock = clock
        self.folder = Path(folder)

    def create(self, result) -> str:
        raw_name = PureWindowsPath(result["path"]).name   # 드라이버가 주는 경로는 Windows 형식 (리눅스 CI에서도 폴더가 빠지게)
        req_id = secrets.token_hex(8)
        safe_name = "".join(ch if ch.isprintable() else "?" for ch in raw_name) 
        data = {
            "name": safe_name,
            "grade": result["verdict"],
            "reasons": list(result["reasons"])[:3],
            "sha256": result["sha256"],
            "created": self.clock(),
        }
        self.folder.mkdir(parents=True, exist_ok=True)
        target = self.folder / f"{req_id}.json"
        tmp = target.with_suffix(".tmp")
        tmp.write_text(
            json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8"
        )
        os.replace(tmp, target)   #저장 → id 반환 
        return req_id

    def show(self, req_id) -> dict:
        data = self._read(req_id)
        if not valid_id(req_id):
            raise ConfirmError
        if self.clock() - data["created"] >= REQUEST_SECONDS:
            raise ConfirmError
        sha = data.pop("sha256", None) or ""   # 읽지 못한 파일은 해시가 None으로 저장된다 (1/2 검증 11)
        data["sha256_prefix"] = sha[:12] if isinstance(sha, str) else ""
        return data
    
    def _read(self, req_id) -> dict:
        if not valid_id(req_id):
            raise ConfirmError("id 형식이 일치하지 않습니다.") 
        target = self.folder / f"{req_id}.json"
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise ConfirmError("파일이 존재하지 않습니다.")
        except (OSError, ValueError):
            raise ConfirmError("파일을 읽을 수 없습니다.")
        if (self.clock() - data["created"] > REQUEST_SECONDS):
            raise ConfirmError("Time out")
        return data
        
       

    def answer(self, req_id, choice) -> str:
        if choice not in CHOICES:
            raise ConfirmError("결과 미상") from None  # choice가 CHOICES 아니면 ConfirmError
        data = self._read(req_id)
        sha = data.get("sha256") if isinstance(data.get("sha256"), str) else ""
        if choice == "run_once" and not sha:
            raise ConfirmError("읽지 못한 파일(해시 없음)은 1회 실행을 허용할 수 없음")
        try:
            AuditLog(self.log_path).write("confirm", {"sha256": sha[:12], "choice": choice})
        except (OSError, ValueError, KeyError, TypeError):
            raise ConfirmError("기록을 남기지 못해 허용하지 않음") from None        # 요청 읽기(show와 같은 확인) → 로그 먼저: AuditLog(log).write("confirm", {"sha256": 앞12, "choice": choice})
        # 로그 실패면 ConfirmError (허용 안 함)
        if choice == "run_once":
            self.allow.grant(sha)      # run_once면 allow.grant(sha256)
        (self.folder / f"{req_id}.json").unlink(missing_ok=True)
        return choice     # 요청 파일 지우기 (두 번 답하기 막기) → choice 반환