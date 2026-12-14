"""감독자: 에이전트를 정해진 순서로만 돌리고, LLM이 고장 나도 판정이 정상으로 빠지지 않게 한다 (5주차).

- 상태 기계: 준비 → 사전 계산 → 계획 → 종합 → 끝. LLM이 다음 단계를 정하지 못한다. LLM 단계는 계획·종합 2개뿐
- 오류 분류 + 복구 사다리: 시간 초과·형식 오류는 한 번만 다시, 연결 실패는 바로 포기
- 회로 차단기: 연결 실패·시간 초과가 연속으로 쌓이면 LLM을 건너뛴다 (기능 축소)
- 어떤 길로 실패하든(차단, 회로 열림, 재시도 소진, 버그) 최종 등급은 grades.combine(fast, None) → 최소 검토 필요
  (11/18 실습 버그: 회로가 열렸을 때 Fast path 정상을 그대로 돌려줘서 "LLM 먼저 죽이고 악성 넣기"가 통했음)
- LLM은 harness.Harness를 거쳐서만 부른다
- 단계마다 대화를 비운다. 종합 단계 LLM은 계획 단계가 본 것(파일 내용)을 못 본다 (이중 LLM, 12/12)
- 호출 예산(12/13): 검사 전체 상한(CallBudget, 파일 사이 공유) + 파일당 상한(per_file). 넘으면 기능 축소
- 루프 감지(12/13): 한 파일에서 똑같은 요청이 retries+1번을 넘게 나가면 멈춤
- 시간 초과 재시도 때 shrink가 있으면 입력을 줄여서 다시 보낸다 (11/18 노트의 사다리)
"""
import hashlib
import json
import time

from aidr.grades import combine
from aidr.harness import AgentBlocked, Harness

STATES = ("준비", "사전 계산", "계획", "종합", "끝")
DEGRADED = "기능 축소"
BREAKER_ERRORS = ("timeout", "connect")   # LLM이 고장 났다는 신호 (형식 오류는 답이 이상한 것뿐)


class FormatError(Exception):
    """LLM 답이 정해진 모양이 아님 (JSON 강제는 다음 단계에서 이 예외를 쓴다)."""


class BudgetExceeded(Exception):
    pass


class LoopDetected(Exception):
    pass


class CallBudget:
    """검사 하나 동안 LLM 호출 상한. 파일 사이에 공유한다."""

    def __init__(self, limit=200):
        self.limit = limit
        self.used = 0

    @property
    def remaining(self):
        return self.limit - self.used

    def take(self):
        if self.used >= self.limit:
            return False
        self.used += 1
        return True


class StepFailed(Exception):
    def __init__(self, kind):
        super().__init__(kind)
        self.kind = kind


def classify(exc):
    """예외 → 오류 종류. 모르는 예외는 other (다시 시도하지 않는다)."""
    if isinstance(exc, FormatError):
        return "format"
    if isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, ConnectionError):
        return "connect"
    return "other"


class CircuitBreaker:
    """두꺼비집. 닫힘(정상) → 연속 실패 fail_limit번 → 열림(건너뜀) → cooldown초 뒤 반쯤 열림(한 번만 시험)."""

    def __init__(self, fail_limit=3, cooldown=60, clock=time.monotonic):
        self.state = "닫힘"
        self.fails = 0
        self.fail_limit = fail_limit
        self.cooldown = cooldown
        self.clock = clock
        self.opened_at = 0.0

    def allow(self):
        if self.state == "열림":
            if self.clock() - self.opened_at >= self.cooldown:
                self.state = "반쯤 열림"
                return True
            return False
        return True

    def trip(self):
        """바로 열림으로. 예열 실패처럼 LLM이 없다는 게 확실할 때 쓴다."""
        self.state = "열림"
        self.fails = self.fail_limit
        self.opened_at = self.clock()

    def success(self):
        self.state = "닫힘"
        self.fails = 0

    def failure(self):
        self.fails += 1
        if self.state == "반쯤 열림" or self.fails >= self.fail_limit:
            self.state = "열림"
            self.opened_at = self.clock()


class Supervisor:
    """파일 하나마다 run()을 부른다. 회로 차단기는 파일 사이에 공유된다."""

    def __init__(self, llm, breaker=None, hooks=None, retries=1, final_llm=None,
                 budget=None, per_file=6, shrink=None):
        self.llm = llm                       # messages -> 문자열 (실제로는 Ollama, 테스트에서는 가짜)
        self.final_llm = final_llm or llm    # 종합 단계에 따로 쓸 LLM (이중 LLM의 지휘 LLM)
        self._active = llm
        self.budget = budget                 # CallBudget 또는 None(검사 전체 상한 없음)
        self.per_file = per_file             # 파일 하나에 LLM 호출 상한 (2단계 × 재시도 포함)
        self.shrink = shrink                 # messages -> 줄인 messages (시간 초과 재시도용)
        self.breaker = breaker or CircuitBreaker()
        self.hooks = hooks or []             # [(시점, 함수)] → 파일마다 새 Harness에 붙인다
        self.retries = retries

    def _transport(self, calls, errors):
        """실제 LLM 호출 + 예산 + 루프 감지 + 회로 차단기 + 시간 초과 재시도. 끝내 실패하면 예외 → harness가 차단한다."""
        seen = {}

        def guard(messages):
            if len(calls) >= self.per_file or (self.budget and not self.budget.take()):
                errors.append("budget")
                raise BudgetExceeded("호출 예산 초과")
            key = hashlib.sha256(json.dumps(messages, ensure_ascii=False, sort_keys=True).encode()).hexdigest()
            seen[key] = seen.get(key, 0) + 1
            if seen[key] > self.retries + 1:
                errors.append("loop")
                raise LoopDetected("같은 요청 반복")

        def llm(messages):
            for attempt in range(self.retries + 1):
                if not self.breaker.allow():
                    errors.append("circuit_open")
                    raise ConnectionError("회로 열림")
                guard(messages)
                calls.append(1)
                try:
                    out = self._active(messages)
                except Exception as e:
                    kind = classify(e)
                    errors.append(kind)
                    if kind in BREAKER_ERRORS:
                        self.breaker.failure()
                    if kind != "timeout" or attempt == self.retries:
                        raise
                    if self.shrink:
                        messages = self.shrink(messages)
                    continue
                self.breaker.success()
                return out
            raise ConnectionError("재시도 소진")   # 여기까지 오지 않지만, 혹시 와도 실패로

        return llm

    def _step(self, harness, llm, messages, parse, errors):
        """LLM 단계 하나. 대화를 비우고 시작한다. 답의 형식이 틀리면 한 번만 다시 묻는다."""
        self._active = llm
        harness.messages = []
        for attempt in range(self.retries + 1):
            ask = messages if attempt == 0 else [{"role": "user", "content": "정해진 형식으로만 다시 답하라"}]
            answer = harness.call_llm(ask)
            try:
                return parse(answer)
            except FormatError:
                errors.append("format")
        raise StepFailed("format")

    def run(self, fast_grade, context, parse_plan=str, parse_grade=str, plan_prompt=None, final_prompt=None):
        """반환: {"grade", "states", "reason", "llm_calls"}. reason이 None이면 AI 판정까지 끝난 것."""
        states, calls, errors = ["준비"], [], []
        harness = Harness(self._transport(calls, errors))
        for event, fn in self.hooks:
            harness.on(event, fn)

        def fail(reason):
            states.append(DEGRADED)
            return {"grade": combine(fast_grade, None), "states": states, "reason": reason, "llm_calls": len(calls)}

        if not self.breaker.allow():
            return fail("기능 축소 (회로 열림, LLM 건너뜀)")
        if self.budget and self.budget.remaining < 1:
            return fail("기능 축소 (호출 예산 소진)")
        try:
            states.append("사전 계산")
            facts = dict(context)                     # LLM 없이 미리 정리한 근거 (파일 원문 아님)
            states.append("계획")
            plan_prompt_ = plan_prompt or (lambda f: [{"role": "user", "content": f"계획: {f}"}])
            final_prompt_ = final_prompt or (lambda f, p: [{"role": "user", "content": f"종합: {p}"}])
            plan = self._step(harness, self.llm, plan_prompt_(facts), parse_plan, errors)
            states.append("종합")
            ai_grade = self._step(harness, self.final_llm, final_prompt_(facts, plan), parse_grade, errors)
            harness.finish(ai_grade)
        except StepFailed as e:
            return fail(f"LLM 단계 실패: {e.kind}")
        except AgentBlocked as e:
            kind = errors[-1] if errors and str(e) == "LLM 실패" else None
            return fail(f"LLM 실패: {kind}" if kind else str(e))
        except Exception:
            return fail("감독자 실패")
        states.append("끝")
        return {"grade": combine(fast_grade, ai_grade), "states": states, "reason": None, "llm_calls": len(calls),
                "ai_grade": ai_grade}
