"""에이전트 하네스: LLM과 도구 호출을 한 길로 모으고, 훅이 실패하면 막는다 (5주차, 11/28 PL님 조언).

- 훅 시점 6개: before_llm, before_tool, after_tool, after_llm, on_error, on_end
- 훅에서 예외가 나면 종류를 가리지 않고 차단한다 (AgentBlocked). 훅이 고장 나서 통과되는 일이 없게(fail-closed)
- LLM은 call_llm으로만, 도구는 call_tool로만 부른다. 등록 안 된 도구는 거절
- before_llm 훅은 마지막 메시지가 아니라 대화 전체를 받는다
- 훅은 검사만 한다. 받은 값은 복사본이라 고쳐도 원본에 영향 없음
- 한 번 차단되면 그 하네스로는 더 아무것도 못 한다
- 차단 이유는 정해진 문구만 남긴다. 예외 메시지(LLM·파일에서 온 글자일 수 있음)는 옮기지 않는다
"""
import copy

from aidr.grades import combine

EVENTS = ("before_llm", "before_tool", "after_tool", "after_llm", "on_error", "on_end")


class AgentBlocked(Exception):
    pass


class Harness:
    def __init__(self, llm, tools=None):
        self._llm = llm                     # messages(list) -> 답 문자열
        self._tools = dict(tools or {})     # 이름 -> 함수(**args)
        self._hooks = {e: [] for e in EVENTS}
        self.messages = []
        self.blocked = None                 # 차단 이유 (정해진 문구)

    def on(self, event, fn):
        if event not in EVENTS:
            raise ValueError(f"모르는 훅 시점: {event}")
        self._hooks[event].append(fn)

    def _block(self, reason):
        self.blocked = reason
        for fn in self._hooks["on_error"]:
            try:
                fn({"reason": reason})
            except BaseException:   # on_error 훅이 실패해도 차단은 그대로
                pass
        raise AgentBlocked(reason) from None

    def _fire(self, event, payload):
        if self.blocked:
            raise AgentBlocked(self.blocked)
        for fn in self._hooks[event]:
            try:
                fn(copy.deepcopy(payload))
            except KeyboardInterrupt:
                raise
            except BaseException:   # 버그로 난 예외도 차단 (훅 실패가 통과가 되면 안 된다)
                self._block(f"훅 실패: {event}")

    def call_llm(self, new_messages):
        """대화에 메시지를 붙이고 LLM을 한 번 부른다. LLM을 부르는 길은 여기 하나뿐이다."""
        if self.blocked:
            raise AgentBlocked(self.blocked)
        convo = self.messages + list(new_messages)
        self._fire("before_llm", {"messages": convo})
        try:
            out = self._llm(copy.deepcopy(convo))
        except Exception:
            self._block("LLM 실패")
        if not isinstance(out, str):
            self._block("LLM 출력 형식 오류")
        self._fire("after_llm", {"messages": convo, "output": out})
        self.messages = convo + [{"role": "assistant", "content": out}]
        return out

    def call_tool(self, name, args=None):
        """등록된 도구만 부른다."""
        if self.blocked:
            raise AgentBlocked(self.blocked)
        if name not in self._tools:
            self._block("등록 안 된 도구")
        args = dict(args or {})
        self._fire("before_tool", {"name": name, "args": args})
        try:
            result = self._tools[name](**copy.deepcopy(args))
        except Exception:
            self._block("도구 실패")
        self._fire("after_tool", {"name": name, "args": args, "result": result})
        return result

    def finish(self, result):
        """에이전트가 끝날 때 한 번. on_end 훅이 실패해도 차단."""
        self._fire("on_end", {"result": result})
        return result


def run_agent(harness, agent, fast_grade):
    """agent(harness) → AI 등급(또는 None)을 돌리고 Fast path 등급과 합친다.

    차단되거나 에이전트가 죽으면 AI 판정 없음(None)으로 보고 최소 검토 필요 (grades.combine).
    반환: (최종 등급, 차단 이유 또는 None)
    """
    try:
        ai_grade = harness.finish(agent(harness))
    except AgentBlocked as e:
        return combine(fast_grade, None), str(e)
    except Exception:
        return combine(fast_grade, None), "에이전트 실패"
    return combine(fast_grade, ai_grade), None
