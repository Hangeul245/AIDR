from aidr.verdict import checks, decide, ml_level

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

def test_extract_error_is_review():
    grade, reasons, _ = decide({"extract_error": "x"})
    assert grade == "검토 필요"
    assert reasons == ["스크립트·매크로 검사 실패: x"]


def test_two_extract_signals_are_suspicious():
    grade, _, signals = decide({"weak": ["스크립트: 다운로드", "스크립트: 코드 실행"]})
    assert grade == "의심"
    assert len(signals) == 2


def test_checks_for_normal_pe():
    ev = {"hash_match": False, "yara": [], "ml_level": None}
    assert checks(ev) == ["악성 해시 목록: 불일치", "YARA: 일치 0개", "ML: 1% 선 이하"]


def test_checks_for_normal_script():
    ev = {"hash_match": False, "yara": [], "ml_not_run": "안 함 (PE 아님)", "extract": "스크립트", "extract_signals": 1}
    assert checks(ev) == ["악성 해시 목록: 불일치", "YARA: 일치 0개", "ML: 안 함 (PE 아님)", "스크립트 검사: 신호 1개"]


def test_checks_after_hash_match():
    assert checks({"hash_match": True}) == ["악성 해시 목록: 일치", "YARA: 건너뜀 (해시 일치)", "ML: 건너뜀 (해시 일치)"]


def test_checks_show_failures():
    ev = {"hash_match": False, "yara_error": "x", "ml_error": "y", "extract_error": "z"}
    assert checks(ev) == ["악성 해시 목록: 불일치", "YARA: 실패", "ML: 실패", "스크립트·매크로 검사: 실패"]


def test_checks_do_not_change_grade():
    ev = {"hash_match": False, "yara": [], "ml_level": None}
    before = decide(dict(ev))
    checks(ev)
    assert decide(ev) == before
