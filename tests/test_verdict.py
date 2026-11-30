from aidr.verdict import decide, ml_level

LEVELS = {"service": {"threshold": 0.9}, "suspicious": {"threshold": 0.7}, "research": {"threshold": 0.5}}


def test_ml_level_uses_strict_greater_than():
    assert ml_level(0.95, LEVELS) == "service"
    assert ml_level(0.9, LEVELS) == "suspicious"   # 같으면 넘은 게 아님
    assert ml_level(0.6, LEVELS) == "research"
    assert ml_level(0.5, LEVELS) is None

def test_no_evidence_is_normal():
    assert decide({}) == ("정상", [], [])


def test_strong_evidence_is_malicious():
    for ev in ({"hash_match": True}, {"yara": [("R", "high")]}, {"ml_level": "service"}):
        assert decide(ev)[0] == "악성"


def test_ml_middle_band_is_suspicious():
    assert decide({"ml_level": "suspicious"})[0] == "의심"


def test_one_weak_signal_does_not_change_grade():
    grade, reasons, signals = decide({"ml_level": "research"})
    assert grade == "정상"
    assert signals == ["ML 점수가 1% 선 초과"]


def test_two_weak_signals_become_suspicious():
    grade, reasons, _ = decide({"yara": [("R", "low")], "weak": ["확장자 위장 의심"]})
    assert grade == "의심"
    assert any("겹침" in r for r in reasons)


def test_failure_is_never_normal():
    assert decide({"yara_error": "TimeoutError"})[0] == "검토 필요"
    assert decide({"ml_error": "크기 초과"})[0] == "검토 필요"


def test_failure_does_not_lower_malicious():
    # 다른 확정 근거가 있으면 실패가 있어도 악성 유지 (등급은 올리기만)
    assert decide({"hash_match": True, "ml_error": "x"})[0] == "악성"


def test_reasons_have_no_numbers_of_threshold():
    _, reasons, signals = decide({"ml_level": "service"})
    assert all("0.9" not in t for t in reasons + signals)