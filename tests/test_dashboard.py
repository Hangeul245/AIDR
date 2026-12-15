import base64
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone

from aidr import dashboard, history

KST = timezone(timedelta(hours=9))
NOW = datetime(2026, 12, 14, 18, 0, tzinfo=KST)


def rep(total=3, risky=1, review=0, ai=0, items=None):
    return {"root": "C:/t", "scanned_at": "2026-12-14 18:00", "total": total, "llm": bool(ai),
            "summary": {"악성": 0, "의심": risky, "검토 필요": review, "정상": total - risky - review},
            "ai": {"files": ai, "cached": 0, "failed": 0},
            "items": items if items is not None else [
                {"name": "a.ps1", "path": "C:/t/a.ps1", "grade": "의심", "scan_grade": "의심", "found": ["스크립트: 다운로드", "약한 신호 2개가 겹침"],
                 "checks": [], "ai": None, "headline": "h", "action": "x", "notes": []},
                {"name": "b.txt", "path": "C:/t/b.txt", "grade": "정상", "scan_grade": "정상", "found": ["스크립트: 창 숨기기"],
                 "checks": [], "ai": None, "headline": "h", "action": "x", "notes": []}]}


def iso(days_ago, hour=12):
    return (NOW - timedelta(days=days_ago)).replace(hour=hour).isoformat()


def test_save_and_load_round_trip(tmp_path):
    history.save(rep(), iso(0), tmp_path)
    recs = history.load(tmp_path)
    assert len(recs) == 1 and recs[0]["scanned_at_iso"] == iso(0)


def test_default_dir_from_env(tmp_path, monkeypatch):
    monkeypatch.setenv("AIDR_HISTORY_DIR", str(tmp_path / "x"))
    history.save(rep(), iso(0))
    assert len(list((tmp_path / "x").glob("scan-*.json"))) == 1


def test_keep_only_latest(tmp_path):
    for i in range(5):
        history.save(rep(), iso(5 - i), tmp_path, keep=3)
    assert len(history.load(tmp_path)) == 3


def test_broken_files_skipped(tmp_path):
    history.save(rep(), iso(0), tmp_path)
    (tmp_path / "scan-20000101-000000-000000.json").write_text("{깨짐", encoding="utf-8")
    (tmp_path / "scan-20000101-000001-000000.json").write_text(json.dumps({"scanned_at_iso": "모름"}), encoding="utf-8")
    assert len(history.load(tmp_path)) == 1


def test_build_days_and_totals():
    recs = [dict(rep(total=10, risky=2, review=1, ai=2), scanned_at_iso=iso(1)),
            dict(rep(total=4, risky=0), scanned_at_iso=iso(0)),
            dict(rep(total=99), scanned_at_iso=iso(30))]
    data = dashboard.build(recs, days=7, now=NOW)
    assert [d["date"] for d in data["days"]][-2:] == ["12/13", "12/14"]
    assert data["days"][-2] == {"date": "12/13", "files": 10, "risky": 2, "review": 1, "ai": 2}
    assert data["totals"]["files"] == 14 and data["totals"]["scans"] == 2
    assert data["latest"]["items"][0]["name"] == "a.ps1"


def test_findings_skip_normal_files():
    data = dashboard.build([dict(rep(), scanned_at_iso=iso(0))], now=NOW)
    texts = [t for t, _ in data["findings"]]
    assert "스크립트: 다운로드" in texts and "스크립트: 창 숨기기" not in texts


def test_empty_history():
    data = dashboard.build([], now=NOW)
    assert data["latest"] is None and data["totals"]["files"] == 0 and len(data["days"]) == 7


def test_html_cannot_break_out_of_data_script():
    evil = rep(items=[{"name": "</script><script>alert(1)</script>", "path": "p", "grade": "의심", "scan_grade": "의심",
                       "found": ["<img src=x onerror=alert(1)>"], "checks": [], "ai": None, "headline": "h", "action": "x", "notes": []}])
    out = dashboard.render_html(dashboard.build([dict(evil, scanned_at_iso=iso(0))], now=NOW))
    data_part = out.split("<script id=aidr-data type=application/json>")[1].split("</script>")[0]
    assert "<" not in data_part and ">" not in data_part
    assert json.loads(data_part)["latest"]["items"][0]["name"].startswith("</script>")


def test_csp_hash_matches_script():
    out = dashboard.render_html(dashboard.build([], now=NOW))
    want = base64.b64encode(hashlib.sha256(dashboard.APP_JS.encode()).digest()).decode()
    assert f"script-src 'sha256-{want}'" in out
    assert "default-src 'none'" in out


def test_js_never_parses_html():
    for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert bad not in dashboard.APP_JS


def test_build_ui(tmp_path):
    dist = dashboard.build_ui(tmp_path / "dist")
    assert (dist / "app.js").read_text(encoding="utf-8") == dashboard.APP_JS
    html = (dist / "index.html").read_text(encoding="utf-8")
    assert "<script src=app.js></script>" in html and "aidr-data" not in html


def test_committed_ui_is_up_to_date():
    from pathlib import Path
    dist = Path(__file__).resolve().parent.parent / "ui" / "dist"
    assert (dist / "app.js").read_text(encoding="utf-8") == dashboard.APP_JS


def test_scan_command_saves_history_and_dashboard_json(tmp_path, capsys):
    from aidr.__main__ import main
    target = tmp_path / "t"
    target.mkdir()
    (target / "a.txt").write_text("hello", encoding="utf-8")
    hl = tmp_path / "empty.txt"
    hl.write_text("", encoding="utf-8")
    assert main(["scan", str(target), "--hashes", str(hl), "--models", str(tmp_path / "no"), "--quiet"]) == 0
    assert capsys.readouterr().out == ""
    assert main(["dashboard", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["totals"]["files"] == 1 and data["latest"]["items"][0]["name"] == "a.txt"


def test_no_history_flag(tmp_path):
    from aidr.__main__ import main
    target = tmp_path / "t"
    target.mkdir()
    hl = tmp_path / "empty.txt"
    hl.write_text("", encoding="utf-8")
    main(["scan", str(target), "--hashes", str(hl), "--models", str(tmp_path / "no"), "--quiet", "--no-history"])
    assert history.load() == []
