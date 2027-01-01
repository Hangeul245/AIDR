"""검사 결과 캐시 (12/19, 기획 검토 안건 1).

- 같은 파일(SHA-256)을 같은 규칙·모델·검사 코드로 다시 보면 지난 결과를 쓴다 (YARA·ML·추출기를 다시 안 돌림)
- 버전 = 규칙 파일 내용 + 모델 임계값 파일 + 검사 엔진 코드 파일 해시. 하나라도 바뀌면 전부 새로 검사
- 악성 해시 목록 비교는 캐시 앞에서 매번 한다 (목록에 새로 들어온 해시는 바로 잡힘)
- 실패(읽기·YARA·ML·추출 실패)는 저장하지 않는다. 다음에 다시 시도
- 파일 경로·내용은 저장하지 않는다. 등급·근거 문구·검사 내역만
- 저장소 밖(C:\\airm\\cache). 파일이 깨졌으면 빈 캐시로 시작
"""
import hashlib
import json
import os
from pathlib import Path

ENGINE_FILES = ("scanner.py", "verdict.py", "yara_scan.py", "bigfile.py", "pe_features.py", "ml_score.py",
                "script_scan.py", "macro_scan.py", "filetype.py", "isolate_worker.py", "isolate.py")
# 판정에 영향을 주는 라이브러리. 올리면 지난 결과를 다시 쓰지 않는다 (1/2 감사 32)
ENGINE_PACKAGES = ("yara-python", "lightgbm", "thrember", "pefile", "oletools", "numpy")
FIELDS = ("verdict", "reasons", "signals", "checks", "notes")
MAX_ITEMS = 20000
FAILED_PREFIXES = ("읽기 실패", "YARA 검사 실패", "ML 판정 실패", "스크립트·매크로 검사 실패")


def version(rule_files=(), models_dir=None):
    """규칙·모델·검사 코드가 같으면 같은 값."""
    h = hashlib.sha256()
    here = Path(__file__).resolve().parent
    for name in ENGINE_FILES:
        h.update(name.encode() + b"\0" + (here / name).read_bytes())
    from importlib import metadata
    for name in ENGINE_PACKAGES:
        try:
            ver = metadata.version(name)
        except metadata.PackageNotFoundError:
            ver = "-"
        h.update(f"pkg\0{name}\0{ver}".encode())
    for p in rule_files:
        p = Path(p)
        h.update(b"rule\0" + (p.read_bytes() if p.exists() else b"-"))
    if models_dir:
        t = Path(models_dir) / "thresholds.json"
        h.update(b"model\0" + (t.read_bytes() if t.exists() else b"-"))
    return h.hexdigest()[:32]


def cacheable(result):
    """실패는 저장 안 함. 단, 크기 초과는 다시 해도 같으니 저장 (큰 파일을 매번 다시 안 보려고)."""
    return result.get("verdict") is not None and not any(
        r.startswith(FAILED_PREFIXES) and "크기 초과" not in r for r in result.get("reasons", []))


class ResultCache:
    def __init__(self, path, version):
        self.path = Path(path) if path else None
        self.version = version
        self.data = {}
        self.hits = 0
        self.dirty = False
        if self.path:
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and raw.get("version") == version and isinstance(raw.get("items"), dict):
                    self.data = raw["items"]
            except (OSError, ValueError):
                self.data = {}

    def get(self, sha256):
        item = self.data.get(sha256)
        if not isinstance(item, dict) or item.get("verdict") not in ("정상", "검토 필요", "의심", "악성"):
            return None
        self.hits += 1
        return {k: item[k] for k in FIELDS if k in item}

    def put(self, sha256, result):
        if not cacheable(result):
            return
        self.data.pop(sha256, None)
        self.data[sha256] = {k: result[k] for k in FIELDS if k in result}
        while len(self.data) > MAX_ITEMS:
            self.data.pop(next(iter(self.data)))
        self.dirty = True

    def save(self):
        if not (self.path and self.dirty):
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"version": self.version, "items": self.data}, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, self.path)
            self.dirty = False
        except OSError:
            pass
