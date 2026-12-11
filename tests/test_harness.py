import pytest

from aidr.harness import EVENTS, AgentBlocked, Harness, run_agent


class FakeLLM:
    def __init__(self, answer="정상"):
        self.calls = []
        self.answer = answer

    def __call__(self, messages):
        self.calls.append(messages)
        return self.answer


def boom(payload):
    raise RuntimeError("훅 버그")


def test_llm_answer_comes_back_and_conversation_grows():
    llm = FakeLLM("답")
    h = Harness(llm)
    assert h.call_llm([{"role": "user", "content": "q1"}]) == "답"
    h.call_llm([{"role": "user", "content": "q2"}])
    assert [m["content"] for m in h.messages] == ["q1", "답", "q2", "답"]


@pytest.mark.parametrize("event", ["before_llm", "after_llm"])
def test_llm_hook_failure_blocks(event):
    llm = FakeLLM()
    h = Harness(llm)
    h.on(event, boom)
    with pytest.raises(AgentBlocked, match=event):
        h.call_llm([{"role": "user", "content": "q"}])
    if event == "before_llm":
        assert llm.calls == []          # 훅이 고장 나면 LLM은 아예 불리지 않는다
    assert h.messages == []             # 차단된 답은 대화에 안 남는다


def test_before_llm_sees_whole_conversation():
    seen = []
    h = Harness(FakeLLM("a"))
    h.on("before_llm", lambda p: seen.append([m["content"] for m in p["messages"]]))
    h.call_llm([{"role": "user", "content": "q1"}])
    h.call_llm([{"role": "user", "content": "q2"}])
    assert seen[-1] == ["q1", "a", "q2"]


def test_hook_cannot_change_values():
    h = Harness(FakeLLM("a"))
    h.on("before_llm", lambda p: p["messages"].clear())
    h.call_llm([{"role": "user", "content": "q"}])
    assert [m["content"] for m in h.messages] == ["q", "a"]


def test_blocked_harness_refuses_everything():
    llm = FakeLLM()
    h = Harness(llm, tools={"t": lambda: 1})
    h.on("before_llm", boom)
    with pytest.raises(AgentBlocked):
        h.call_llm([])
    with pytest.raises(AgentBlocked):
        h.call_tool("t")
    with pytest.raises(AgentBlocked):
        h.finish("정상")
    assert llm.calls == []


def test_unknown_tool_is_refused():
    h = Harness(FakeLLM(), tools={"t": lambda: 1})
    with pytest.raises(AgentBlocked, match="등록 안 된 도구"):
        h.call_tool("rm")


@pytest.mark.parametrize("event", ["before_tool", "after_tool"])
def test_tool_hook_failure_blocks(event):
    ran = []
    h = Harness(FakeLLM(), tools={"t": lambda x: ran.append(x) or x})
    h.on(event, boom)
    with pytest.raises(AgentBlocked, match=event):
        h.call_tool("t", {"x": 1})
    assert ran == ([] if event == "before_tool" else [1])


def test_llm_or_tool_crash_blocks():
    def bad_llm(m):
        raise ConnectionError("Ollama 꺼짐")

    with pytest.raises(AgentBlocked, match="LLM 실패"):
        Harness(bad_llm).call_llm([])
    with pytest.raises(AgentBlocked, match="도구 실패"):
        Harness(FakeLLM(), tools={"t": lambda: 1 / 0}).call_tool("t")


def test_non_text_llm_output_blocks():
    with pytest.raises(AgentBlocked, match="형식"):
        Harness(lambda m: {"grade": "정상"}).call_llm([])


def test_on_error_failure_keeps_block():
    h = Harness(FakeLLM())
    h.on("before_llm", boom)
    h.on("on_error", boom)
    with pytest.raises(AgentBlocked):
        h.call_llm([])
    assert h.blocked == "훅 실패: before_llm"


def test_block_reason_does_not_carry_exception_text():
    def evil(payload):
        raise RuntimeError("<공격자 문자열>")

    h = Harness(FakeLLM())
    h.on("before_llm", evil)
    with pytest.raises(AgentBlocked) as e:
        h.call_llm([])
    assert "공격자" not in str(e.value)


def test_unknown_event_is_rejected():
    with pytest.raises(ValueError):
        Harness(FakeLLM()).on("before_everything", boom)


def agent_says(grade):
    def agent(h):
        h.call_llm([{"role": "user", "content": "판정"}])
        return grade
    return agent


def test_run_agent_can_only_raise():
    assert run_agent(Harness(FakeLLM()), agent_says("악성"), "정상") == ("악성", None)
    assert run_agent(Harness(FakeLLM()), agent_says("정상"), "의심") == ("의심", None)


@pytest.mark.parametrize("event", EVENTS[:4] + ("on_end",))
def test_run_agent_blocked_is_at_least_review(event):
    h = Harness(FakeLLM(), tools={"t": lambda: 1})
    h.on(event, boom)

    def agent(h):
        h.call_tool("t")
        h.call_llm([{"role": "user", "content": "판정"}])
        return "정상"

    grade, reason = run_agent(h, agent, "정상")
    assert grade == "검토 필요"
    assert reason == f"훅 실패: {event}"


def test_run_agent_crash_is_review():
    def crash(h):
        raise KeyError("버그")

    assert run_agent(Harness(FakeLLM()), crash, "정상") == ("검토 필요", "에이전트 실패")
