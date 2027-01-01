"""회색 지대 파일만 AI 에이전트로 (5주차, ADR 0004). 기본 꺼짐: scan --llm일 때만.

- 회색 지대: 스크립트 파일 중 Fast path가 의심이거나, 정상인데 약한 신호가 있는 것
  (악성은 이미 확정, 검토 필요는 오류라 LLM이 보탤 것이 없음, 신호 없는 정상은 비용만 듦,
  관리자가 정상으로 판정한 것은 최종이라 다시 묻지 않음)
- 문서·PE는 아직 안 보냄: 격리 LLM에 줄 글자가 없음 (매크로 원문은 작업 프로세스 밖으로 안 꺼냄)
- 파일 내용은 격리 LLM에만, 앞 64KB만 읽고 그중 앞부분만 보냄. 결과에는 내용을 남기지 않음
- 최종 등급은 judge(감독자)가 combine으로 정함 → AI는 올리기만, 실패하면 최소 검토 필요
"""
from pathlib import Path

from aidr import script_scan

GRAY_TYPES = {"script"}
MAX_READ = 64 * 1024


def is_gray(result):
    if result.get("file_type") not in GRAY_TYPES or result.get("reviewed"):
        return False
    return result.get("verdict") == "의심" or (result.get("verdict") == "정상" and bool(result.get("signals")))


class Agent:
    """검사 하나 동안 쓰는 에이전트. 예열·예산·캐시·로그는 검사 전체에서 공유한다."""

    def __init__(self, supervisor=None, cache=None, budget_limit=200, log_path=None):
        from aidr.dual_llm import make_supervisor, warm_up
        from aidr.supervisor import CallBudget
        self.cache = cache
        if supervisor is None:
            hooks = []
            if log_path:
                from aidr.audit_log import AuditLog
                hooks = AuditLog(log_path).hooks()
            supervisor = make_supervisor(hooks=hooks, budget=CallBudget(limit=budget_limit))
        self.supervisor = supervisor
        self.ready = warm_up(supervisor)

    def review(self, path, result, data=None):
        """회색 지대면 이중 LLM으로 한 번 더 보고 result를 고친다. 아니면 그대로.
        data(검사가 해시를 잰 바이트)를 주면 파일을 다시 열지 않는다 (2차 검증 8)."""
        if not is_gray(result):
            return
        from aidr.dual_llm import judge
        fast = result["verdict"]
        result["fast_verdict"] = fast
        try:
            if data is not None:
                text = script_scan.to_text(data[:MAX_READ])
            else:
                with open(path, "rb") as f:
                    text = script_scan.to_text(f.read(MAX_READ))
        except OSError:
            result["verdict"] = "검토 필요" if fast == "정상" else fast
            result["ai"] = {"used": False, "failed": "읽기 실패", "grade": None, "reasons": [], "cached": False, "llm_calls": 0}
            return
        evidence = list(result.get("signals", [])) + list(result.get("reasons", []))
        out = judge(self.supervisor, fast, evidence, text, cache=self.cache, file_hash=result.get("sha256"))
        result["verdict"] = out["grade"]
        result["ai"] = {
            "used": True,
            "failed": out["reason"],
            "grade": out.get("ai_grade"),
            "reasons": out.get("ai_reasons", []),
            "cached": out.get("cached", False),
            "llm_calls": out["llm_calls"],
            "unbacked": out.get("unbacked", []),   # 출력 쪽 감시: 정적 신호 없이 AI만 참이라고 한 칸 (있으면 AI 등급은 검토 필요까지만)
        }
