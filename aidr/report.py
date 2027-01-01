"""사용자 리포트 (5주차). 검사 결과 JSON → 사람이 읽는 리포트(dict, HTML).

- 화면(Tauri, 12/15)은 build()가 만든 dict를 그대로 쓴다. 밀리면 render_html()이 만든 HTML 파일이 리포트
- 모든 글자는 html.escape 뒤에만 HTML에 넣는다 (파일 이름·신호에 공격자 문자열이 들어올 수 있음)
- 파일 내용·점수·임계값 숫자는 넣지 않는다 (결과 JSON에 처음부터 없음)
- 순서: 악성 → 의심 → 검토 필요 → 정상. 정상은 접어 둔다
- 파일마다 검사한 것 → 검사 결과 → AI 분석 결과 → 최종 결과 순서. 등급 글자는 위험도별 색 (12/14 사용자 의견)
"""
import html
from datetime import datetime
from pathlib import Path

ORDER = ("악성", "의심", "검토 필요", "정상")
RANK = {"정상": 0, "검토 필요": 1, "의심": 2, "악성": 3}

HEADLINE = {
    "악성": "악성 코드로 판정했습니다",
    "의심": "위험할 수 있는 신호가 여러 개 겹쳤습니다",
    "검토 필요": "아직 판단하지 못했습니다",
    "정상": "문제가 발견되지 않았습니다",
}

ACTION = {
    "악성": "열거나 실행하지 마세요. 격리하지 않았다면 scan --quarantine으로 격리하세요. 격리는 언제든 되돌릴 수 있습니다.",
    "의심": "출처를 확인하기 전에는 열거나 실행하지 마세요.",
    "검토 필요": "정상으로 처리하지 않았습니다. 출처를 모르면 열지 말고 검토를 기다리세요.",
    "정상": "따로 할 일은 없습니다.",
}

AI_CODES = {
    "downloads_and_runs": "인터넷에서 받아서 실행합니다",
    "hides_code": "인코딩·난독화로 코드를 숨깁니다",
    "persists": "재부팅 뒤에도 다시 실행되게 등록합니다",
    "touches_credentials": "비밀번호·토큰·브라우저 저장소에 손댑니다",
    "hash": "악성 해시 목록과 일치합니다",
    "yara": "YARA 규칙에 걸렸습니다",
    "ml": "ML 모델이 위험하다고 봤습니다",
    "script": "스크립트 검사에서 신호가 나왔습니다",
    "macro": "매크로 검사에서 신호가 나왔습니다",
}


def _ai_summary(ai):
    """AI 결과 → {"grade", "reasons"(문장), "cached", "failed"}. 실패 원문은 넣지 않는다."""
    if not ai:
        return None
    if ai.get("failed"):
        return {"grade": None, "reasons": [], "cached": False, "failed": True}
    return {"grade": ai.get("grade"), "reasons": [AI_CODES.get(c, "알 수 없는 근거") for c in ai.get("reasons", [])],
            "cached": bool(ai.get("cached")), "failed": False}


def local_time(iso):
    """UTC ISO 시각 → 이 PC 시간대 'YYYY-MM-DD HH:MM'. 못 읽으면 그대로."""
    try:
        return datetime.fromisoformat(iso).astimezone().strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError):
        return iso or ""


def build(scan):
    """scan_folder 결과 → 리포트 dict. 파일마다 검사한 것 → 검사 결과 → AI 분석 결과 → 최종 결과."""
    items = []
    for r in scan.get("results", []):
        grade = r.get("verdict") if r.get("verdict") in ORDER else "검토 필요"
        scan_grade = r.get("fast_verdict", grade)
        scan_grade = scan_grade if scan_grade in ORDER else "검토 필요"
        notes = []
        if r.get("quarantine_id"):
            notes.append("격리했습니다")
        if r.get("quarantine_error"):
            notes.append("격리하지 못했습니다")
        found = list(r.get("signals", [])) + list(r.get("reasons", []))
        items.append({
            "name": Path(r.get("path", "?")).name,
            "path": r.get("path", "?"),
            "sha256": r.get("sha256"),
            "file_type": r.get("file_type"),
            "grade": grade,
            "scan_grade": scan_grade,
            "headline": HEADLINE[grade],
            "checks": list(r.get("checks", [])),
            "found": found,
            "ai": _ai_summary(r.get("ai")),
            "action": ACTION[grade],
            "notes": notes,
        })
    items.sort(key=lambda i: (ORDER.index(i["grade"]), i["name"]))
    ai_used = [r["ai"] for r in scan.get("results", []) if r.get("ai")]
    return {
        "scanned_at": local_time(scan.get("scanned_at")),
        "root": scan.get("root"),
        "total": scan.get("total", len(items)),
        "summary": {g: sum(1 for i in items if i["grade"] == g) for g in ORDER},
        "llm": bool(scan.get("llm")),
        "ai": {"files": len(ai_used), "cached": sum(1 for a in ai_used if a.get("cached")),
               "failed": sum(1 for a in ai_used if a.get("failed"))},
        "missing_engines": [str(m) for m in scan.get("missing_engines") or []],   # 빠진 검사 엔진 (1/2 검증 8)
        "items": items,
    }


def _e(s):
    return html.escape(str(s), quote=True)


def _list(values):
    return "<ul>" + "".join(f"<li>{_e(v)}</li>" for v in values) + "</ul>" if values else ""


def _grade(g, colored=False):
    """등급 글자. 색은 최종 결과에만 쓴다 (나머지는 굵은 검정)."""
    if g not in ORDER:
        return _e(g or "알 수 없음")
    return f"<span class=c{ORDER.index(g)}>{_e(g)}</span>" if colored else f"<b>{_e(g)}</b>"


def _step(title, value="", body=""):
    return f"<div class=step><p class=k>{_e(title)}{': ' + value if value else ''}</p>{body}</div>"


def _item(i):
    steps = _step("검사한 것", body=_list(i["checks"]))
    found = _list(i["found"]) or "<p class=none>찾은 것 없음</p>"
    steps += _step("검사 결과", _grade(i["scan_grade"]), found)
    if i["ai"]:
        ai = i["ai"]
        if ai["failed"]:
            steps += _step("AI 분석 결과", "<b>끝내지 못함</b>", "<p class=none>그래서 정상으로 처리하지 않았습니다</p>")
        else:
            tag = " <small>이전 분석 재사용</small>" if ai["cached"] else ""
            steps += _step("AI 분석 결과", _grade(ai["grade"]) + tag, _list(ai["reasons"]))
    steps += _step("최종 결과", _grade(i["grade"], colored=True), f"<p><b>{_e(i['headline'])}</b></p>" + _list(i["notes"]))
    return (f"<section class=g{ORDER.index(i['grade'])}><h3>{_e(i['name'])}</h3>"
            f"<p class=path>{_e(i['path'])}</p>{steps}<p class=act>{_e(i['action'])}</p></section>")


STYLE = ("body{font-family:sans-serif;max-width:860px;margin:2em auto;padding:0 1em;color:#222}"
         "section{border:1px solid #ddd;border-left:6px solid #999;border-radius:6px;padding:.6em 1em;margin:.8em 0}"
         ".g0{border-left-color:#b71c1c}.g1{border-left-color:#d84315}.g2{border-left-color:#8d6e00}.g3{border-left-color:#c8c8c8}"
         ".c0,.c1,.c2,.c3{font-weight:bold}.c0{color:#b71c1c}.c1{color:#d84315}.c2{color:#8d6e00}.c3{color:#2e7d32}"
         ".path{color:#666;font-size:.85em;word-break:break-all}.step{border-top:1px dashed #e0e0e0;padding:.2em 0}"
         ".k{margin:.4em 0 .2em;font-weight:bold;color:#333}.none{color:#888;margin:.2em 0 .2em 1.2em}small{color:#888;font-weight:normal}"
         "ul{margin:.2em 0}.act{background:#f5f5f5;padding:.4em .6em;border-radius:4px}.note{color:#666;font-size:.9em}"
         "table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:.3em .8em}")


def render_html(rep):
    rows = "".join(f"<tr><td>{_grade(g)}</td><td>{rep['summary'][g]}</td></tr>" for g in ORDER)
    llm = "켜짐" if rep["llm"] else "꺼짐"
    ai = f"AI 분석: {llm}"
    if rep["llm"]:
        ai += f" (회색 지대 {rep['ai']['files']}개, 재사용 {rep['ai']['cached']}개, 실패 {rep['ai']['failed']}개)"
    shown = [i for i in rep["items"] if i["grade"] != "정상"]
    normal = [i for i in rep["items"] if i["grade"] == "정상"]
    body = "".join(_item(i) for i in shown) or "<p>위험하거나 판단하지 못한 파일이 없습니다.</p>"
    missing = rep.get("missing_engines") or []
    warn = (f"<p class=act><b>기능 축소</b>: {_e(', '.join(missing))} 없이 검사했습니다. 정상은 남은 검사 기준입니다.</p>"
            if missing else "")
    if normal:
        body += f"<details><summary>정상 {len(normal)}개 보기</summary>" + "".join(_item(i) for i in normal) + "</details>"
    return ("<!DOCTYPE html><html lang=ko><head><meta charset=utf-8>"
            "<meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f"<title>AIDR 검사 리포트</title><style>{STYLE}</style></head><body>"
            f"<h1>AIDR 검사 리포트</h1><p>{_e(rep['root'])} · {_e(rep['scanned_at'])} · 파일 {rep['total']}개 · {_e(ai)}</p>"
            "<p class=note>최종 결과는 검사 결과와 AI 분석 결과 중 더 위험한 쪽입니다. AI는 등급을 낮출 수 없습니다.</p>"
            f"{warn}<table><tr><th>등급</th><th>개수</th></tr>{rows}</table>{body}</body></html>")
