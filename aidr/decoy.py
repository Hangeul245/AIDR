"""미끼 파일: 사용자가 고른 폴더에 깔아 두고, 바뀌거나 없어지면 알린다 (랜섬웨어 행위 신호).

- 내용은 무작위 바이트라 열어도 아무 일도 안 일어난다. 사용자 파일은 절대 덮어쓰지 않는다
- 목록(매니페스트)에는 경로·해시·크기·만든 시각만. 목록이 깨졌으면 빈 목록으로 치지 않고 오류를 낸다
- 바뀐 미끼는 증거라서 지우지 않는다
- 누가 바꿨는지(프로세스)는 알 수 없다
"""
import hashlib
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path

from aidr.hashes import sha256_file

NAMES = ("!aidr-decoy-문서.docx", "!aidr-decoy-표.xlsx", "!aidr-decoy-사진.jpg")
MIN_BYTES, MAX_BYTES = 4 * 1024, 64 * 1024
SAME, CHANGED, GONE = "그대로", "바뀜", "없어짐"


class DecoyError(Exception):
    pass


def _norm(path):
    """폴더만 실제 위치로 바꾼다. 파일까지 풀면 미끼가 링크로 바뀌었을 때 못 알아본다."""
    path = Path(path)
    return path.parent.resolve() / path.name


class Decoys:
    def __init__(self, manifest):
        self.manifest = Path(manifest)
        self.items = {}   # 경로 → {"path", "sha256", "size", "created_at"}
        try:
            raw = json.loads(self.manifest.read_text(encoding="utf-8"))
            self.items = {Path(item["path"]): item for item in raw if item["sha256"]}
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError):
            raise DecoyError("미끼 목록을 읽을 수 없음") from None

    def _save(self):
        self.manifest.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.manifest.with_suffix(".tmp")
        tmp.write_text(json.dumps(list(self.items.values()), ensure_ascii=False, indent=1), encoding="utf-8")
        os.replace(tmp, self.manifest)

    def plant(self, folders):
        """폴더마다 미끼를 만든다. (만든 수, 건너뛴 수)"""
        planted = skipped = 0
        for folder in folders:
            for name in NAMES:
                path = _norm(Path(folder) / name)
                if path in self.items:
                    skipped += 1
                    continue
                data = os.urandom(MIN_BYTES + secrets.randbelow(MAX_BYTES - MIN_BYTES + 1))
                try:
                    f = open(path, "xb")   # "x": 이미 있으면 실패 → 사용자 파일을 덮어쓰지 않음
                except FileExistsError:
                    skipped += 1
                    continue
                try:
                    with f:
                        f.write(data)
                    self.items[path] = {
                        "path": str(path),
                        "sha256": hashlib.sha256(data).hexdigest(),
                        "size": len(data),
                        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    }
                    self._save()
                except OSError:   # 목록에 없는 미끼를 남기지 않는다
                    self.items.pop(path, None)
                    path.unlink(missing_ok=True)
                    raise
                planted += 1
        return planted, skipped

    def status(self, path):
        try:
            same = sha256_file(_norm(path)) == self.items[_norm(path)]["sha256"]
        except FileNotFoundError:
            return GONE
        except OSError:   # 누가 잡고 있어 못 읽는 것도 그대로라고 하지 않는다
            return CHANGED
        return SAME if same else CHANGED

    def check(self):
        """[(경로, 상태)]"""
        return [(path, self.status(path)) for path in self.items]

    def remove(self, folders=None):
        """그대로인 미끼만 지우고 목록에서 뺀다. (지운 수, 남긴 수)"""
        wanted = None if folders is None else {Path(f).resolve() for f in folders}
        removed = kept = 0
        try:
            for path, status in self.check():
                if wanted is not None and path.parent not in wanted:
                    continue
                if status != SAME:
                    kept += 1
                    continue
                try:
                    path.unlink()
                except OSError:
                    kept += 1
                    continue
                del self.items[path]
                removed += 1
        finally:
            self._save()
        return removed, kept

    def forget(self, paths):
        """바뀌거나 없어진 미끼를 목록에서만 뺀다 (파일은 안 건드림). [(경로, 상태)], 목록에 없으면 상태가 None."""
        out = []
        for path in map(_norm, paths):
            status = self.status(path) if path in self.items else None
            if status in (CHANGED, GONE):
                del self.items[path]
            out.append((path, status))
        self._save()
        return out

    def is_decoy(self, path):
        return _norm(path) in self.items

    def under(self, path):
        """path 자신이거나 그 아래에 있는 미끼들 (폴더째 옮기거나 지우면 이벤트가 폴더에만 올 수 있음)."""
        path = _norm(path)
        return [p for p in self.items if p.is_relative_to(path)]

    def folders(self):
        return sorted({p.parent for p in self.items})
