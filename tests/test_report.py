from aidr import report

EVIL = "<script>alert(1)</script>.ps1"


def scan():
    return {
        "scanned_at": "2026-12-14T00:00:00+00:00", "root": "C:/t", "total": 4, "llm": True,
        "results": [
            {"path": "C:/t/ok.txt", "verdict": "정상", "reasons": [], "signals": [], "checks": ["YARA: 일치 0개"]},
            {"path": "C:/t/" + EVIL, "verdict": "의심", "reasons": ["약한 신호 2개가 겹침"],
             "signals": ["스크립트: 다운로드", "스크립트: 창 숨기기"], "checks": [],
             "ai": {"used": True, "failed": None, "grade": "의심", "reasons": ["downloads_and_runs", "모르는코드"],
                    "cached": True, "llm_calls": 0}},
            {"path": "C:/t/bad.exe", "verdict": "악성", "reasons": ["악성 해시 목록과 일치"], "signals": [],
             "checks": [], "quarantine_id": "q1"},
            {"path": "C:/t/x.ps1", "verdict": "검토 필요", "reasons": [], "signals": ["스크립트: 다운로드"], "checks": [],
             "ai": {"used": True, "failed": "LLM 실패: connect", "grade": None, "reasons": [], "cached": False, "llm_calls": 1}},
        ],
    }


def test_order_and_summary():
    rep = report.build(scan())
    assert [i["grade"] for i in rep["items"]] == ["악성", "의심", "검토 필요", "정상"]
    assert rep["summary"] == {"악성": 1, "의심": 1, "검토 필요": 1, "정상": 1}
    assert rep["ai"] == {"files": 2, "cached": 1, "failed": 1}


def test_ai_codes_become_sentences():
    ai = report.build(scan())["items"][1]["ai"]
    assert ai["reasons"] == ["인터넷에서 받아서 실행합니다", "알 수 없는 근거"]
    assert ai["cached"] is True and ai["grade"] == "의심"


def test_ai_failure_hides_raw_reason():
    rep = report.build(scan())
    assert rep["items"][2]["ai"]["failed"] is True
    out = report.render_html(rep)
    assert "끝내지 못함" in out and "connect" not in out


def test_quarantine_note():
    assert report.build(scan())["items"][0]["notes"] == ["격리했습니다"]


def test_html_escapes_everything():
    out = report.render_html(report.build(scan()))
    assert "<script>" not in out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;.ps1" in out
    assert "default-src 'none'" in out


def test_unknown_grade_is_review():
    rep = report.build({"results": [{"path": "a", "verdict": "안전"}]})
    assert rep["items"][0]["grade"] == "검토 필요"


def test_normal_folded():
    out = report.render_html(report.build(scan()))
    assert "<details><summary>정상 1개 보기</summary>" in out


def test_steps_in_order_with_scan_and_final_grade():
    s = scan()
    s["results"][1]["fast_verdict"] = "의심"
    s["results"][1]["ai"]["grade"] = "검토 필요"
    rep = report.build(s)
    item = rep["items"][1]
    assert (item["scan_grade"], item["ai"]["grade"], item["grade"]) == ("의심", "검토 필요", "의심")
    html_item = report._item(item)
    pos = [html_item.index(t) for t in ("검사한 것", "검사 결과", "AI 분석 결과", "최종 결과")]
    assert pos == sorted(pos)
    assert "낮출 수 없어서" not in html_item


def test_found_merges_signals_and_reasons():
    item = report.build(scan())["items"][1]
    assert item["found"] == ["스크립트: 다운로드", "스크립트: 창 숨기기", "약한 신호 2개가 겹침"]


def test_color_only_on_final_result():
    s = scan()
    s["results"][1]["fast_verdict"] = "의심"
    s["results"][1]["ai"]["grade"] = "검토 필요"
    html_item = report._item(report.build(s)["items"][1])
    assert html_item.count("<span class=c") == 1
    assert "최종 결과: <span class=c1>의심</span>" in html_item
    assert "검사 결과: <b>의심</b>" in html_item and "AI 분석 결과: <b>검토 필요</b>" in html_item


def test_legend_once():
    out = report.render_html(report.build(scan()))
    assert out.count("AI는 등급을 낮출 수 없습니다") == 1


def test_scanned_at_local_minutes():
    t = report.build(scan())["scanned_at"]
    assert len(t) == 16 and t[4] == "-" and t[13] == ":"
    assert report.local_time("모름") == "모름"
