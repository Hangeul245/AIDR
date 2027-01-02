"""검사 기록 (5주차 대시보드용). 검사가 끝날 때마다 리포트 dict를 C:\\airm\\cache\\scans에 하나씩 쌓는다 (저장소 밖).

- 리포트와 같은 내용만: 등급, 근거 문장, 검사한 것, AI 결과 요약. 파일 내용·점수·임계값 없음
- 최근 KEEP개만 남기고 오래된 것부터 지운다
- 깨진 파일은 건너뛴다 (대시보드가 기록 하나 때문에 죽지 않게)
"""
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

DEFAULT_DIR = Path(r"C:\airm\cache\scans")
KEEP = 200


def default_dir():
    """AIDR_HISTORY_DIR가 있으면 그쪽 (테스트가 실제 기록을 더럽히지 않게)."""
    return Path(os.environ.get("AIDR_HISTORY_DIR") or DEFAULT_DIR)


def save(rep, scanned_at_iso, folder=None, keep=KEEP):
    """report.build() 결과를 기록. 반환: 저장한 경로."""
    folder = Path(folder or default_dir())
    folder.mkdir(parents=True, exist_ok=True)
    stamp = datetime.fromisoformat(scanned_at_iso).strftime("%Y%m%d-%H%M%S-%f")
    path = folder / f"scan-{stamp}.json"
    record = dict(rep, scanned_at_iso=scanned_at_iso)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)
    old = sorted(folder.glob("scan-*.json"))[:-keep] if keep else []
    for p in old:
        try:
            p.unlink()
        except OSError:
            pass
    return path


def load(folder=None, days=None):
    """오래된 것부터 기록 목록. 읽을 수 없거나 모양이 틀린 파일은 건너뛴다.
    days를 주면 파일 이름의 날짜로 열기 전에 거른다 (이름은 UTC라 하루 여유). 마지막 검사는 오래됐어도 화면에 필요해서 남긴다
    (0.1.5 리뷰 5: 7일 치 화면에 기록 200개를 전부 읽던 것)"""
    paths = sorted(Path(folder or default_dir()).glob("scan-*.json"))
    if days:
        cut = (datetime.now(timezone.utc) - timedelta(days=days + 1)).strftime("scan-%Y%m%d")
        paths = [p for p in paths[:-1] if p.name >= cut] + paths[-1:]
    out = []
    for p in paths:
        try:
            rec = json.loads(p.read_text(encoding="utf-8"))
            datetime.fromisoformat(rec["scanned_at_iso"])
            if isinstance(rec.get("items"), list) and isinstance(rec.get("summary"), dict):
                out.append(rec)
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return out
