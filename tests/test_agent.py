import json

import pytest

from aidr.agent import Agent, is_gray
from aidr.dual_llm import make_supervisor

CLEAN = json.dumps({"downloads_and_runs": False, "hides_code": False, "persists": False, "touches_credentials": False})
BAD = json.dumps({"downloads_and_runs": True, "hides_code": False, "persists": False, "touches_credentials": False})
SIG = "스크립트: 다운로드"   # downloads_and_runs를 뒷받침하는 정적 신호 (출력 쪽 감시)


class Rec:
    def __init__(self, *answers):
        self.answers = list(answers)
        self.seen = []

    def __call__(self, messages):
        self.seen.append(messages)
        if not self.answers:
            raise ConnectionError("꺼짐")
        return self.answers[min(len(self.seen) - 1, len(self.answers) - 1)]


def verdict(grade, *reasons):
    return json.dumps({"grade": grade, "reasons": list(reasons) or ["none"]}, ensure_ascii=False)


def result(verdict="정상", signals=(SIG,), file_type="script", reasons=()):
    return {"file_type": file_type, "verdict": verdict, "signals": list(signals), "reasons": list(reasons), "sha256": "aa"}


@pytest.mark.parametrize("r,gray", [
    (result("정상", ()), False),
    (result("정상"), True),
    (result("의심"), True),
    (result("악성"), False),
    (result("검토 필요"), False),
    (result("의심", file_type="pe"), False),
    (result("의심", file_type="ole"), False),
])
def test_gray_zone(r, gray):
    assert is_gray(r) is gray


def agent(plan, final):
    return Agent(supervisor=make_supervisor(plan, final))


def test_gray_file_raised_by_ai(tmp_path):
    p = tmp_path / "a.ps1"
    p.write_text("Write-Host hi", encoding="utf-8")
    r = result()
    agent(Rec(BAD), Rec(verdict("의심", "downloads_and_runs"))).review(p, r)
    assert (r["fast_verdict"], r["verdict"]) == ("정상", "의심")
    assert r["ai"]["reasons"] == ["downloads_and_runs"] and r["ai"]["failed"] is None


def test_non_gray_untouched(tmp_path):
    r = result("정상", ())
    plan = Rec(CLEAN)
    agent(plan, Rec(verdict("정상"))).review(tmp_path / "없음.ps1", r)
    assert "ai" not in r and plan.seen == []


def test_ai_down_is_review_not_normal(tmp_path):
    p = tmp_path / "a.ps1"
    p.write_text("x", encoding="utf-8")
    r = result()
    agent(Rec(), Rec()).review(p, r)
    assert r["verdict"] == "검토 필요"
    assert r["ai"]["failed"]


def test_unreadable_file_is_review(tmp_path):
    r = result()
    agent(Rec(CLEAN), Rec(verdict("정상"))).review(tmp_path / "없음.ps1", r)
    assert r["verdict"] == "검토 필요" and r["ai"]["failed"] == "읽기 실패"


def test_ml_reason_counts_as_evidence(tmp_path):
    p = tmp_path / "a.ps1"
    p.write_text("x", encoding="utf-8")
    r = result("의심", signals=(), reasons=("ML 점수가 0.1% 선 초과",))
    agent(Rec(CLEAN), Rec(verdict("악성", "ml"))).review(p, r)
    assert r["verdict"] == "악성"


def test_scan_folder_uses_agent_only_for_gray(tmp_path):
    from aidr.scanner import scan_folder

    class Spy:
        def __init__(self):
            self.seen = []

        def review(self, path, r, data=None):
            self.seen.append(path.name)

    (tmp_path / "a.txt").write_text("hello", encoding="utf-8")
    spy = Spy()
    out = scan_folder(tmp_path, set(), agent=spy)
    assert spy.seen == ["a.txt"]
    assert out["llm"] is True


def test_cached_review_keeps_ai_grade_and_reasons(tmp_path):
    from aidr.dual_llm import VerdictCache
    p = tmp_path / "a.ps1"
    p.write_text("Write-Host hi", encoding="utf-8")
    cache = VerdictCache(tmp_path / "cache.json")
    sup = make_supervisor(Rec(BAD), Rec(verdict("의심", "downloads_and_runs")))
    Agent(supervisor=sup, cache=cache).review(p, result())
    r = result()
    Agent(supervisor=sup, cache=VerdictCache(tmp_path / "cache.json")).review(p, r)
    assert r["ai"]["cached"] is True
    assert r["ai"]["grade"] == "의심"
    assert r["ai"]["reasons"] == ["downloads_and_runs"]


def test_unbacked_ai_raise_stays_review_and_is_shown(tmp_path):
    p = tmp_path / "a.ps1"
    p.write_text("Write-Host hi", encoding="utf-8")
    r = result(signals=("스크립트: 창 숨기기",))
    agent(Rec(BAD), Rec(verdict("의심", "downloads_and_runs"))).review(p, r)
    assert r["verdict"] == "검토 필요"
    assert r["ai"]["unbacked"] == ["downloads_and_runs"] and r["ai"]["reasons"] == []


def test_review_uses_given_bytes_not_file(tmp_path):
    # 0.1.3 2차 검증 8: 검사가 해시를 잰 바이트를 받으면 파일을 다시 열지 않는다 (없는 경로여도 읽기 실패가 아님)
    r = result()
    agent(Rec(BAD), Rec(verdict("의심", "downloads_and_runs"))).review(tmp_path / "gone.ps1", r, data=b"Write-Host hi")
    assert r["ai"]["failed"] != "읽기 실패" and r["verdict"] == "의심"
