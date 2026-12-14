import pytest

from aidr.supervisor import STATES, CircuitBreaker, FormatError, Supervisor, classify


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


class ScriptLLM:
    """정해 둔 답이나 예외를 순서대로 돌려준다. 다 쓰면 마지막 것을 반복."""

    def __init__(self, *script):
        self.script = list(script)
        self.calls = 0

    def __call__(self, messages):
        item = self.script[min(self.calls, len(self.script) - 1)]
        self.calls += 1
        if isinstance(item, BaseException):
            raise item
        return item


def grade_only(answer):
    if answer not in ("정상", "검토 필요", "의심", "악성"):
        raise FormatError(answer)
    return answer


def run(sup, fast="정상"):
    return sup.run(fast, {"yara": 0}, parse_grade=grade_only)


def test_normal_run_follows_states_and_two_calls():
    out = run(Supervisor(ScriptLLM("계획", "의심")))
    assert out == {"grade": "의심", "states": list(STATES), "reason": None, "llm_calls": 2, "ai_grade": "의심"}


def test_ai_cannot_lower_grade():
    assert run(Supervisor(ScriptLLM("계획", "정상")), fast="의심")["grade"] == "의심"


def test_connect_error_gives_up_at_once():
    llm = ScriptLLM(ConnectionError("Ollama 꺼짐"))
    out = run(Supervisor(llm))
    assert out["grade"] == "검토 필요"
    assert out["reason"] == "LLM 실패: connect"
    assert llm.calls == 1


def test_timeout_is_retried_once():
    out = run(Supervisor(ScriptLLM(TimeoutError(), "계획", "악성")))
    assert out["grade"] == "악성"
    assert out["llm_calls"] == 3


def test_timeout_twice_fails():
    out = run(Supervisor(ScriptLLM(TimeoutError(), TimeoutError(), "계획")))
    assert out["grade"] == "검토 필요"
    assert out["reason"] == "LLM 실패: timeout"


def test_bad_format_is_asked_again_once():
    assert run(Supervisor(ScriptLLM("계획", "몰라요", "의심")))["grade"] == "의심"
    out = run(Supervisor(ScriptLLM("계획", "몰라요", "모르겠다니까")))
    assert out["grade"] == "검토 필요"
    assert out["reason"] == "LLM 단계 실패: format"


def test_failure_keeps_fast_grade_if_higher():
    out = run(Supervisor(ScriptLLM(ConnectionError())), fast="악성")
    assert out["grade"] == "악성"


def test_circuit_opens_and_skips_llm_but_never_normal():
    clock = Clock()
    llm = ScriptLLM(ConnectionError())
    sup = Supervisor(llm, breaker=CircuitBreaker(fail_limit=2, cooldown=10, clock=clock))
    run(sup)
    run(sup)
    assert sup.breaker.state == "열림"
    before = llm.calls
    out = run(sup)
    assert llm.calls == before                 # 회로가 열리면 LLM을 부르지 않는다
    assert out["grade"] == "검토 필요"          # 11/18 버그: 여기서 정상이 나오면 안 된다
    assert out["reason"].startswith("기능 축소")


def test_half_open_trial_then_closes():
    clock = Clock()
    llm = ScriptLLM(ConnectionError(), ConnectionError(), "계획", "의심")
    sup = Supervisor(llm, breaker=CircuitBreaker(fail_limit=2, cooldown=10, clock=clock))
    run(sup)
    run(sup)
    clock.t = 10
    out = run(sup)
    assert out["grade"] == "의심"
    assert sup.breaker.state == "닫힘"


def test_half_open_failure_opens_again():
    clock = Clock()
    sup = Supervisor(ScriptLLM(ConnectionError()), breaker=CircuitBreaker(fail_limit=2, cooldown=10, clock=clock))
    run(sup)
    run(sup)
    clock.t = 10
    run(sup)
    assert sup.breaker.state == "열림"
    assert sup.breaker.opened_at == 10


def test_format_error_does_not_trip_breaker():
    sup = Supervisor(ScriptLLM("계획", "몰라요"), breaker=CircuitBreaker(fail_limit=1))
    run(sup)
    assert sup.breaker.state == "닫힘"


def test_hook_failure_is_review():
    def boom(payload):
        raise RuntimeError("훅 버그")

    out = run(Supervisor(ScriptLLM("계획", "정상"), hooks=[("after_llm", boom)]))
    assert out["grade"] == "검토 필요"
    assert out["reason"] == "훅 실패: after_llm"
    assert out["states"][-1] == "기능 축소"


def test_parser_bug_is_review():
    def broken(answer):
        raise KeyError("버그")

    out = Supervisor(ScriptLLM("계획", "의심")).run("정상", {}, parse_grade=broken)
    assert out["grade"] == "검토 필요"


@pytest.mark.parametrize("exc,kind", [(FormatError(), "format"), (TimeoutError(), "timeout"),
                                      (ConnectionRefusedError(), "connect"), (ValueError(), "other")])
def test_classify(exc, kind):
    assert classify(exc) == kind


def test_scan_budget_runs_out_then_degraded():
    from aidr.supervisor import CallBudget
    llm = ScriptLLM("계획", "의심", "계획", "의심")
    sup = Supervisor(llm, budget=CallBudget(limit=2))
    assert run(sup)["grade"] == "의심"
    out = run(sup)
    assert out["grade"] == "검토 필요"
    assert out["reason"] == "기능 축소 (호출 예산 소진)"
    assert llm.calls == 2


def test_budget_runs_out_mid_file_is_review():
    from aidr.supervisor import CallBudget
    out = run(Supervisor(ScriptLLM("계획", "의심"), budget=CallBudget(limit=1)))
    assert out["grade"] == "검토 필요"
    assert out["reason"] == "LLM 실패: budget"


def test_per_file_cap():
    out = run(Supervisor(ScriptLLM(TimeoutError(), "계획", "의심"), per_file=2))
    assert out["grade"] == "검토 필요"
    assert out["reason"] == "LLM 실패: budget"


def test_budget_does_not_trip_breaker():
    from aidr.supervisor import CallBudget
    sup = Supervisor(ScriptLLM("계획", "의심"), budget=CallBudget(limit=1), breaker=CircuitBreaker(fail_limit=1))
    run(sup)
    assert sup.breaker.state == "닫힘"


def test_same_request_twice_is_loop():
    same = lambda *_: [{"role": "user", "content": "같은 요청"}]
    sup = Supervisor(ScriptLLM("계획", "의심"), retries=0)
    out = sup.run("정상", {}, parse_grade=grade_only, plan_prompt=same, final_prompt=same)
    assert out["grade"] == "검토 필요"
    assert out["reason"] == "LLM 실패: loop"


def test_timeout_retry_uses_shrunk_input():
    seen = []

    class Rec(ScriptLLM):
        def __call__(self, messages):
            seen.append(messages[-1]["content"])
            return super().__call__(messages)

    half = lambda ms: [{**m, "content": m["content"][: len(m["content"]) // 2]} for m in ms]
    sup = Supervisor(Rec(TimeoutError(), "계획", "의심"), shrink=half)
    assert run(sup)["grade"] == "의심"
    assert len(seen[1]) == len(seen[0]) // 2
