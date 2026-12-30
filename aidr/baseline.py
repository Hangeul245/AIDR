"""Windows 기본 실행 파일 기준선 (7주차). 설치 때 한 번, 공식 서명으로 확인한 파일의 sha256을 남긴다.

- baseline.json = {"items": {sha256: 경로}}
- 바꿀 때마다 해시 체인 로그(baseline_audit.jsonl)에 먼저 전체 요약값(digest)을 남긴다. 로그를 못 남기면 바꾸지 않는다
- 읽을 때 로그 체인과 마지막 digest가 파일과 맞아야 쓴다. 안 맞으면 빈 기준선 (= 실행마다 서명 확인, 안전한 쪽)
- 진짜 보호는 드라이버: AIDR이 연결돼 있는 동안 다른 프로세스는 이 폴더에 못 쓴다. 로그는 그걸 넘은 조작을 알아채는 용도
"""
import hashlib
import json
import os
from pathlib import Path

from aidr.audit_log import AuditLog, verify


class BaselineError(Exception):
    pass


def digest(items: dict) -> str:
    raw = json.dumps(sorted(items.items()), ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class Baseline:
    def __init__(self, folder):
        self.folder = Path(folder)
        self.path = self.folder / "baseline.json"
        self.log_path = self.folder / "baseline_audit.jsonl"
        self.items = {}
        self.ok = self._load()
        self._paths = {p.lower() for p in self.items.values()}

    def _last_digest(self):
        try:
            with open(self.log_path, encoding="utf-8") as f:
                lines = [l for l in f if l.strip()]
            return json.loads(lines[-1])["data"]["digest"]
        except (OSError, ValueError, KeyError, TypeError, IndexError):
            return None

    def _load(self) -> bool:
        try:
            items = json.loads(self.path.read_text(encoding="utf-8"))["items"]
        except (OSError, ValueError, KeyError, TypeError):
            return False
        if not isinstance(items, dict) or not verify(self.log_path)[0] or self._last_digest() != digest(items):
            return False
        self.items = items
        return True

    def has(self, sha256) -> bool:
        return sha256 in self.items

    def known_path(self, path) -> bool:
        return str(path).lower() in self._paths

    def _commit(self, event, data) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        AuditLog(self.log_path).write(event, {**data, "count": len(self.items), "digest": digest(self.items)})
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"items": self.items}, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.path)

    def build(self, items: dict) -> None:
        old = self.items
        self.items = dict(items)
        try:
            self._commit("build", {})
        except (OSError, ValueError, TypeError):
            self.items = old
            raise BaselineError("기준선을 저장하지 못함") from None
        self._paths = {p.lower() for p in self.items.values()}
        self.ok = True

    def add(self, sha256, path, why) -> None:
        if sha256 in self.items:
            return
        self.items[sha256] = str(path)
        try:
            self._commit("add", {"sha256": sha256[:12], "why": why})
        except (OSError, ValueError, TypeError):
            del self.items[sha256]
            raise BaselineError("기준선에 추가하지 못함") from None
        self._paths.add(str(path).lower())
