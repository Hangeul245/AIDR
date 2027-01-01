import hashlib
import mmap
import os
from pathlib import Path

import yara

# 규칙 meta에 severity가 없으면 약한 신호로 취급한다 (오탐을 줄이는 쪽, ADR 0001)
DEFAULT_SEVERITY = "low"
# YARA Forge 규칙은 severity 대신 score(0~100)가 있다. 이 값 이상만 high (12/19, 측정 후 ADR로 확정)
HIGH_SCORE = 80
# 이보다 큰 파일은 앞뒤 WINDOW만 검사하고 "부분 검사"로 표시한다 (검토 필요로 감. 안건 1)
FULL_SCAN_MAX = 64 * 1024 * 1024
WINDOW = 32 * 1024 * 1024


def severity_of(meta):
    """규칙 meta → "high" 또는 "low". severity가 있으면 그것, 없으면 score로, 둘 다 없으면 low."""
    sev = meta.get("severity")
    if sev in ("high", "low"):
        return sev
    score = meta.get("score")
    if isinstance(score, int) and score >= HIGH_SCORE:
        return "high"
    return DEFAULT_SEVERITY


def _cache_key(sources):
    h = hashlib.sha256(yara.__version__.encode())
    for ns, p in sources.items():
        h.update(ns.encode() + b"\0" + Path(p).read_bytes() + b"\0")
    return h.hexdigest()


def load_rules(path, extra=(), cache_dir=None):
    """규칙 파일들을 컴파일해서 돌려준다. 문법 오류면 yara.SyntaxError가 난다.

    - path(저장소 규칙)는 꼭 있어야 하고, extra(YARA Forge 등 저장소 밖 규칙)는 있는 것만 넣는다
    - 파일마다 이름 공간을 따로 둬서 규칙 이름이 겹쳐도 컴파일된다
    - cache_dir가 있으면 컴파일 결과를 규칙 내용 해시로 저장해 두고 다음부터 불러온다 (5천 개 컴파일 1초대 → 불러오기 0.1초 미만)
    """
    sources = {"aidr": str(path)}
    for i, p in enumerate(extra):
        if Path(p).exists():
            sources[f"extra{i}"] = str(p)
    cached = None
    if cache_dir:
        try:
            cached = Path(cache_dir) / f"{_cache_key(sources)}.yarc"
            if cached.exists():
                return yara.load(str(cached))
        except (OSError, yara.Error):
            pass   # 캐시가 깨졌으면 새로 컴파일해서 덮어쓴다
    rules = yara.compile(filepaths=sources)
    if cached is not None:
        try:
            cached.parent.mkdir(parents=True, exist_ok=True)
            tmp = cached.with_suffix(".tmp")
            rules.save(str(tmp))
            os.replace(tmp, cached)
        except (OSError, yara.Error):
            pass
    return rules


def count_rules(rules):
    return sum(1 for _ in rules)


def _match(rules, data, timeout):
    return [(m.rule, severity_of(m.meta)) for m in rules.match(data=data, timeout=timeout)]


def _match_part(rules, view, start, end, timeout):
    """view[start:end]를 검사하고 조각을 꼭 놓는다. 놓지 않은 조각이 남으면 mmap을 닫을 때 BufferError가 나서
    시간 초과 하나가 폴더 검사 전체를 멈췄다 (1/2 감사 6)."""
    part = view[start:end]
    try:
        return _match(rules, part, timeout)
    finally:
        part.release()


def match_file(rules, path, timeout=10, info=None, body_end=None, data=None):
    """걸린 규칙을 [(규칙 이름, 심각도), ...]로 돌려준다.

    경로를 YARA에 직접 넘기면 Windows에서 한글 경로를 못 연다(yara-python 이슈 #176).
    그래서 파일을 mmap으로 열어 내용(data)을 넘긴다. 통째로 복사하지 않아서 큰 파일도 메모리를 안 먹는다.
    FULL_SCAN_MAX보다 크면 앞뒤 WINDOW만 보고 info["partial"] = True (부르는 쪽이 검토 필요로).
    body_end(PE 본체 끝)가 FULL_SCAN_MAX 이하면 본체는 전부 + 덧붙은 데이터는 앞뒤만 보고 info["body_full"] = True.
    시간 초과(yara.TimeoutError)나 오류(yara.Error, OSError, MemoryError)는 부르는 쪽(scanner)으로 올린다.
    """
    if data is not None and len(data) <= FULL_SCAN_MAX:
        return _match(rules, data, timeout)   # 이미 읽은 내용 (해시와 같은 바이트, 1/2 검증 3)
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        if size == 0:
            return _match(rules, b"", timeout)
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            if size <= FULL_SCAN_MAX:
                return _match(rules, m, timeout)
            if info is not None:
                info["partial"] = True
            view = memoryview(m)
            try:
                if body_end and body_end <= FULL_SCAN_MAX:
                    if info is not None:
                        info["body_full"] = True
                    found = (_match_part(rules, view, 0, body_end, timeout)
                             + _match_part(rules, view, body_end, min(size, body_end + WINDOW), timeout)
                             + _match_part(rules, view, max(body_end, size - WINDOW), size, timeout))
                else:
                    found = (_match_part(rules, view, 0, WINDOW, timeout)
                             + _match_part(rules, view, size - WINDOW, size, timeout))
            finally:
                view.release()
    seen, out = set(), []
    for item in found:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out
