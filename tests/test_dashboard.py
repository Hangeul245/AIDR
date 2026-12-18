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
    assert set(data["status"]) == {"hashes", "feed_updated", "rules", "ml"}


def test_no_history_flag(tmp_path):
    from aidr.__main__ import main
    target = tmp_path / "t"
    target.mkdir()
    hl = tmp_path / "empty.txt"
    hl.write_text("", encoding="utf-8")
    main(["scan", str(target), "--hashes", str(hl), "--models", str(tmp_path / "no"), "--quiet", "--no-history"])
    assert history.load() == []


def item(name, grade, scan_grade=None, found=(), ai=None):
    return {"name": name, "path": "C:/t/" + name, "grade": grade, "scan_grade": scan_grade or grade, "found": list(found),
            "checks": [], "ai": ai, "headline": "h", "action": "x", "notes": []}


def test_engines_of():
    assert dashboard.engines_of(item("a", "악성", found=["악성 해시 목록과 일치"])) == ["해시"]
    assert dashboard.engines_of(item("b", "의심", found=["YARA 규칙 일치: X (low)", "ML 점수가 1% 선 초과", "약한 신호 2개가 겹침"])) == ["YARA", "ML"]
    assert dashboard.engines_of(item("c", "검토 필요", found=["스크립트·매크로 검사 실패"])) == ["오류"]
    raised = item("d", "의심", "정상", ["스크립트: 창 숨기기"], {"grade": "의심", "reasons": [], "cached": False, "failed": False})
    assert dashboard.engines_of(raised) == ["스크립트", "AI"]
    lower = item("e", "의심", "의심", ["스크립트: 다운로드"], {"grade": "검토 필요", "reasons": [], "cached": True, "failed": False})
    assert dashboard.engines_of(lower) == ["스크립트"]
    failed = item("f", "검토 필요", "정상", ["스크립트: 창 숨기기"], {"grade": None, "reasons": [], "cached": False, "failed": True})
    assert dashboard.engines_of(failed) == ["스크립트", "오류"]


def test_alerts_only_non_normal_newest_scan_first():
    old = dict(rep(items=[item("old.ps1", "의심", found=["스크립트: 다운로드"]), item("ok.txt", "정상")]), scanned_at_iso=iso(1, 9))
    new = dict(rep(items=[item("b.exe", "의심", found=["YARA 규칙 일치: X (low)"]), item("a.exe", "악성", found=["악성 해시 목록과 일치"])]),
               scanned_at_iso=iso(0, 10))
    data = dashboard.build([old, new], now=NOW)
    assert [a["name"] for a in data["alerts"]] == ["a.exe", "b.exe", "old.ps1"]
    assert data["alerts"][0]["time"] == "12/14 10:00" and data["alerts"][0]["engines"] == ["해시"]
    assert data["alerts_total"] == 3
    assert [s["id"] for s in data["scans"]] == [1, 0] and data["scans"][0]["summary"]["의심"] == 1
    assert dict(data["engines"]) == {"해시": 1, "YARA": 1, "스크립트": 1}


def test_stack_by_grade_per_day():
    data = dashboard.build([dict(rep(total=10, risky=2, review=1), scanned_at_iso=iso(0))], now=NOW)
    assert data["stack"][-1] == {"date": "12/14", "악성": 0, "의심": 2, "검토 필요": 1, "정상": 7}
    assert sum(d["정상"] for d in data["stack"]) == 7


def test_alerts_capped(monkeypatch):
    monkeypatch.setattr(dashboard, "MAX_ALERTS", 2)
    data = dashboard.build([dict(rep(items=[item(f"{i}.ps1", "의심") for i in range(5)]), scanned_at_iso=iso(0))], now=NOW)
    assert len(data["alerts"]) == 2 and data["alerts_total"] == 5


def test_engine_status_counts_only(tmp_path):
    h1, h2 = tmp_path / "a.txt", tmp_path / "b.txt"
    h1.write_text("a" * 64 + "\n" + "b" * 64 + "\n", encoding="utf-8")
    h2.write_text("b" * 64 + "\n" + "c" * 64 + "\n", encoding="utf-8")
    rules = tmp_path / "r.yar"
    rules.write_text("rule A { condition: true }\nprivate rule B { condition: true }\n// rule C\n", encoding="utf-8")
    models = tmp_path / "m"
    models.mkdir()
    s = dashboard.engine_status([h1, h2, tmp_path / "없음.txt"], rules, models, h2)
    assert s["hashes"] == 3 and s["rules"] == 2 and s["ml"] is False and re.fullmatch(r"\d\d/\d\d \d\d:\d\d", s["feed_updated"])
    (models / "thresholds.json").write_text("{}", encoding="utf-8")
    s = dashboard.engine_status([], tmp_path / "없음.yar", models)
    assert s == {"hashes": 0, "feed_updated": None, "rules": None, "ml": True}


def test_status_values_cannot_break_out(tmp_path):
    evil = rep(items=[item("x", "의심", found=["</script>"])])
    out = dashboard.render_html(dashboard.build([dict(evil, root="</script><b>", scanned_at_iso=iso(0))], now=NOW,
                                                status={"hashes": 1, "feed_updated": None, "rules": 1, "ml": True}))
    data_part = out.split("<script id=aidr-data type=application/json>")[1].split("</script>")[0]
    assert "<" not in data_part and json.loads(data_part)["alerts"][0]["root"] == "</script><b>"


def test_engine_status_adds_extra_rule_files(tmp_path):
    a = tmp_path / "a.yar"
    a.write_text("rule A { condition: false }\nrule B { condition: false }\n", encoding="utf-8")
    b = tmp_path / "forge.yar"
    b.write_text("rule C { condition: false }\n", encoding="utf-8")
    assert dashboard.engine_status([], [a, b, tmp_path / "없음.yar"], tmp_path)["rules"] == 3
    assert dashboard.engine_status([], [tmp_path / "없음.yar"], tmp_path)["rules"] is None
