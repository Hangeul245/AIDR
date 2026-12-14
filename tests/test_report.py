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
    item = report.build(scan())["items"][1]
    assert item["ai"]["reasons"] == ["인터넷에서 받아서 실행합니다", "알 수 없는 근거"]
    assert "재사용" in item["ai"]["text"]


def test_ai_failure_says_not_normal():
    item = report.build(scan())["items"][2]
    assert "정상으로 처리하지 않았습니다" in item["ai"]["text"]
    assert "connect" not in item["ai"]["text"]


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


def test_normal_folded_and_signals_hidden():
    rep = report.build(scan())
    out = report.render_html(rep)
    assert "<details><summary>정상 1개 보기</summary>" in out
    assert rep["items"][3]["signals"] == []


def test_ai_lower_grade_is_explained():
    s = scan()
    s["results"][1]["ai"]["grade"] = "검토 필요"
    item = report.build(s)["items"][1]
    assert "낮출 수 없어서 최종 등급은 의심 그대로" in item["ai"]["text"]


def test_ai_same_grade_no_note():
    assert "낮출 수 없어서" not in report.build(scan())["items"][1]["ai"]["text"]


def test_scanned_at_local_minutes():
    t = report.build(scan())["scanned_at"]
    assert len(t) == 16 and t[4] == "-" and t[13] == ":"
    assert report.local_time("모름") == "모름"
