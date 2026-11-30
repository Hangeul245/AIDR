"""판정 엔진: 근거를 모아 최종 등급을 정한다. 파일을 읽지 않는 순수 함수만 둔다.

근거별 신뢰도 (개발계획 "근거별 신뢰도" 표)
- 확정 악성: 악성 해시 일치, YARA high, ML 0.01% 선 초과
- 중간(의심): ML 0.1% 선 초과 ~ 0.01% 선 이하
- 약한 신호: YARA low, ML 1% 선 초과 ~ 0.1% 선 이하, 확장자 위장 → 혼자서는 판정 안 바꿈, 겹치면 의심
- 실패(YARA 오류, 특징 추출·점수 실패): 최소 검토 필요
"""
from aidr.grades import ORDER

# ML 단계: 높은 선부터 본다
ML_LEVELS = ("service", "suspicious", "research")
def raise_to(current, grade):
    """등급은 올리기만 한다."""
    return max(current, grade, key=ORDER.get)
def decide(evidence):
    """근거 dict → (등급, reasons, signals)

    evidence 키 (없으면 해당 검사를 안 한 것)
      hash_match: bool
      yara: [(규칙 이름, 심각도), ...]
      yara_error: str
      ml_level: "service" | "suspicious" | "research" | None
      ml_error: str
      weak: [약한 신호 문장, ...]   (확장자 위장 등 scanner가 모은 것)
    """
    grade = "정상"
    reasons, signals = [], list(evidence.get("weak", []))

    if evidence.get("hash_match"):
        grade = raise_to(grade, "악성")
        reasons.append("악성 해시 목록과 일치")

    for name, severity in evidence.get("yara", []):
        if severity == "high":
            grade = raise_to(grade, "악성")
            reasons.append(f"YARA 규칙 일치: {name} (high)")
        else:
            signals.append(f"YARA 규칙 일치: {name} ({severity})")

    level = evidence.get("ml_level")
    if level == "service":
        grade = raise_to(grade, "악성")
        reasons.append("ML 점수가 0.01% 선 초과")
    elif level == "suspicious":
        grade = raise_to(grade, "의심")
        reasons.append("ML 점수가 0.1% 선 초과")
    elif level == "research":
        signals.append("ML 점수가 1% 선 초과")

    for key, label in (("yara_error", "YARA 검사 실패"), ("ml_error", "ML 판정 실패")):
        if evidence.get(key):
            grade = raise_to(grade, "검토 필요")
            reasons.append(f"{label}: {evidence[key]}")

    if len(signals) >= WEAK_TO_SUSPICIOUS:
        grade = raise_to(grade, "의심")
        reasons.append(f"약한 신호 {len(signals)}개가 겹침")

    return grade, reasons, signals
WEAK_TO_SUSPICIOUS = 2  # 약한 신호가 이 개수 이상 겹치면 의심


def ml_level(score, levels):
    """점수가 넘은 가장 높은 단계 이름. 아무 선도 못 넘으면 None. 판정 규칙은 초과(>)."""
    for name in ML_LEVELS:
        if score > levels[name]["threshold"]:
            return name
    return None