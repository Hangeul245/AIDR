"""사용자 리포트 (5주차). 검사 결과 JSON → 사람이 읽는 리포트(dict, HTML).

- 화면(Tauri, 12/15)은 build()가 만든 dict를 그대로 쓴다. 밀리면 render_html()이 만든 HTML 파일이 리포트
- 모든 글자는 html.escape 뒤에만 HTML에 넣는다 (파일 이름·신호에 공격자 문자열이 들어올 수 있음)
- 파일 내용·점수·임계값 숫자는 넣지 않는다 (결과 JSON에 처음부터 없음)
- 순서: 악성 → 의심 → 검토 필요 → 정상. 정상은 접어 둔다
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


def _ai_summary(ai, final):
    if not ai:
        return None
    if ai.get("failed"):
        return {"text": "AI 분석을 끝내지 못했습니다. 그래서 정상으로 처리하지 않았습니다.", "reasons": []}
    reasons = [AI_CODES.get(c, "알 수 없는 근거") for c in ai.get("reasons", [])]
    grade = ai.get("grade") or "알 수 없음"
    text = f"AI 분석 결과: {grade}"
    if RANK.get(grade, 99) < RANK[final]:
        text += f" (AI는 등급을 낮출 수 없어서 최종 등급은 {final} 그대로)"
    if ai.get("cached"):
        text += " (이전 분석 재사용)"
    return {"text": text, "reasons": reasons}


def local_time(iso):
    """UTC ISO 시각 → 이 PC 시간대 'YYYY-MM-DD HH:MM'. 못 읽으면 그대로."""
    try:
        return datetime.fromisoformat(iso).astimezone().strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError):
        return iso or ""


def build(scan):
    """scan_folder 결과 → 리포트 dict."""
    items = []
    for r in scan.get("results", []):
        grade = r.get("verdict") if r.get("verdict") in ORDER else "검토 필요"
        notes = []
        if r.get("quarantine_id"):
            notes.append("격리했습니다")
        if r.get("quarantine_error"):
            notes.append("격리하지 못했습니다")
        items.append({
            "name": Path(r.get("path", "?")).name,
            "path": r.get("path", "?"),
            "grade": grade,
            "headline": HEADLINE[grade],
            "reasons": list(r.get("reasons", [])),
            "signals": list(r.get("signals", [])) if grade != "정상" else [],
            "checks": list(r.get("checks", [])),
            "ai": _ai_summary(r.get("ai"), grade),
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
        "items": items,
    }


def _e(s):
    return html.escape(str(s), quote=True)


def _list(title, values):
    if not values:
        return ""
    return f"<p class=k>{_e(title)}</p><ul>" + "".join(f"<li>{_e(v)}</li>" for v in values) + "</ul>"


def _item(i):
    ai = ""
    if i["ai"]:
        ai = f"<p class=k>{_e(i['ai']['text'])}</p>" + ("<ul>" + "".join(f"<li>{_e(r)}</li>" for r in i["ai"]["reasons"]) + "</ul>" if i["ai"]["reasons"] else "")
    return (f"<section class=g{ORDER.index(i['grade'])}><h3>{_e(i['name'])} <span>{_e(i['grade'])}</span></h3>"
            f"<p class=path>{_e(i['path'])}</p><p><b>{_e(i['headline'])}</b></p>"
            + _list("근거", i["reasons"]) + _list("약한 신호", i["signals"]) + ai
            + _list("검사한 것", i["checks"]) + _list("처리", i["notes"])
            + f"<p class=act>{_e(i['action'])}</p></section>")


STYLE = ("body{font-family:sans-serif;max-width:860px;margin:2em auto;padding:0 1em;color:#222}"
         "section{border:1px solid #ddd;border-left:6px solid #999;border-radius:6px;padding:.6em 1em;margin:.8em 0}"
         ".g0{border-left-color:#c62828}.g1{border-left-color:#ef6c00}.g2{border-left-color:#f9a825}.g3{border-left-color:#2e7d32}"
         "h3 span{font-size:.8em;color:#555}.path{color:#666;font-size:.85em;word-break:break-all}.k{margin:.4em 0 0;color:#444}"
         ".act{background:#f5f5f5;padding:.4em .6em;border-radius:4px}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:.3em .8em}")


def render_html(rep):
    rows = "".join(f"<tr><td>{_e(g)}</td><td>{rep['summary'][g]}</td></tr>" for g in ORDER)
    llm = "켜짐" if rep["llm"] else "꺼짐"
    ai = f"AI 분석: {llm}"
    if rep["llm"]:
        ai += f" (회색 지대 {rep['ai']['files']}개, 재사용 {rep['ai']['cached']}개, 실패 {rep['ai']['failed']}개)"
    shown = [i for i in rep["items"] if i["grade"] != "정상"]
    normal = [i for i in rep["items"] if i["grade"] == "정상"]
    body = "".join(_item(i) for i in shown) or "<p>위험하거나 판단하지 못한 파일이 없습니다.</p>"
    if normal:
        body += f"<details><summary>정상 {len(normal)}개 보기</summary>" + "".join(_item(i) for i in normal) + "</details>"
    return ("<!DOCTYPE html><html lang=ko><head><meta charset=utf-8>"
            "<meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f"<title>AIDR 검사 리포트</title><style>{STYLE}</style></head><body>"
            f"<h1>AIDR 검사 리포트</h1><p>{_e(rep['root'])} · {_e(rep['scanned_at'])} · 파일 {rep['total']}개 · {_e(ai)}</p>"
            f"<table><tr><th>등급</th><th>개수</th></tr>{rows}</table>{body}</body></html>")
