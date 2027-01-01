"""판정 엔진: 근거를 모아 최종 등급을 정한다. 파일을 읽지 않는 순수 함수만 둔다.

근거별 신뢰도 (개발계획 "근거별 신뢰도" 표)
- 확정 악성: 악성 해시 일치, YARA high, ML 0.01% 선 초과
- 중간(의심): ML 0.1% 선 초과 ~ 0.01% 선 이하
- 약한 신호: YARA low, ML 1% 선 초과 ~ 0.1% 선 이하, 확장자 위장 → 혼자서는 판정 안 바꿈, 겹치면 의심
- 실패(YARA 오류, 특징 추출·점수 실패, 스크립트·매크로 검사 실패): 최소 검토 필요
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
      yara_partial: str            (큰 파일이라 앞뒤만 봄 → 못 본 곳이 있으니 검토 필요)
      ml_level: "service" | "suspicious" | "research" | None
      ml_error: str
      weak: [약한 신호 문장, ...]   (확장자 위장, 스크립트·매크로 신호 등 scanner가 모은 것)
      extract_error: str           (스크립트·매크로 검사 실패)
      inflated: int                (64MB 넘는 PE의 큰 영역이 거의 비어 있음 = 크기 부풀리기 흔적, 바이트)
      ml_body_only: int            (큰 PE라 본체만 ML에 넣음, 뺀 덧붙은 데이터 바이트. 등급에는 영향 없음)
      broken_pe: str               (MZ로 시작하지만 PE 구조가 없음 → 검토 필요)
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
    if evidence.get("ml_body_only") and level in ("service", "suspicious"):
        # 본체만 넣은 점수는 학습 때(파일 전체)와 모양이 달라 약한 신호까지만 (12/19 실측: 330MB 설치 파일이 0.1% 선 초과)
        signals.append(f"ML 점수가 {ML_LEVEL_TEXT[level]} (본체만)")
        level = None
    if level == "service":
        grade = raise_to(grade, "악성")
        reasons.append("ML 점수가 0.01% 선 초과")
    elif level == "suspicious":
        grade = raise_to(grade, "의심")
        reasons.append("ML 점수가 0.1% 선 초과")
    elif level == "research":
        signals.append("ML 점수가 1% 선 초과")

    if evidence.get("inflated"):
        mb = evidence["inflated"] // (1024 * 1024)
        if evidence.get("ml_error"):   # 본체까지 부풀려서 ML도 못 봄 (리소스 부풀리기)
            grade = raise_to(grade, "의심")
            reasons.append(f"크기 부풀리기 흔적: 거의 빈 영역 {mb}MB, ML로 볼 수 없음")
        else:
            signals.append(f"크기 부풀리기 흔적: 거의 빈 영역 {mb}MB")

    for key, label in (("broken_pe", "실행 파일 구조 깨짐"), ("yara_error", "YARA 검사 실패"), ("yara_partial", "YARA 부분 검사"), ("ml_error", "ML 판정 실패"),
                       ("extract_error", "스크립트·매크로 검사 실패")):
        if evidence.get(key):
            grade = raise_to(grade, "검토 필요")
            reasons.append(f"{label}: {evidence[key]}")

    if len(signals) >= WEAK_TO_SUSPICIOUS:
        grade = raise_to(grade, "의심")
        reasons.append(f"약한 신호 {len(signals)}개가 겹침")

    return grade, reasons, signals
WEAK_TO_SUSPICIOUS = 2  # 약한 신호가 이 개수 이상 겹치면 의심

ML_LEVEL_TEXT = {None: "1% 선 이하", "research": "1% 선 초과", "suspicious": "0.1% 선 초과", "service": "0.01% 선 초과"}


def checks(evidence):
    """무엇을 검사했고 결과가 어땠는지. 정상 판정일 때 "왜 정상인지"의 근거가 된다.

    등급에는 영향을 주지 않는다 (decide와 따로). 문자열 목록.
    """
    out = []
    if "hash_match" in evidence:
        out.append("악성 해시 목록: " + ("일치" if evidence["hash_match"] else "불일치"))
    if evidence.get("broken_pe"):
        out.append("PE 구조: 깨짐 (" + evidence["broken_pe"] + ")")
    skipped = "건너뜀 (해시 일치)" if evidence.get("hash_match") else None

    if "yara" in evidence:
        how = " (앞뒤만 검사)" if evidence.get("yara_partial") else " (본체 전체, 덧붙은 압축 데이터는 앞뒤만)" if evidence.get("yara_overlay_skipped") else ""
        out.append(f"YARA: 일치 {len(evidence['yara'])}개" + how)
    elif evidence.get("yara_error"):
        out.append("YARA: 실패")
    else:
        out.append("YARA: " + (skipped or "안 함 (규칙 없음)"))

    body = f" (본체만, 덧붙은 데이터 {evidence['ml_body_only'] // (1024 * 1024)}MB 제외)" if evidence.get("ml_body_only") else ""
    if "ml_level" in evidence:
        out.append("ML: " + ML_LEVEL_TEXT.get(evidence["ml_level"], "알 수 없음") + body)
    elif evidence.get("ml_error"):
        out.append("ML: 실패")
    elif evidence.get("ml_skipped"):
        out.append("ML: 대상 아님 (32비트 아님)" + body)
    else:
        out.append("ML: " + (skipped or evidence.get("ml_not_run", "안 함")))

    if "extract" in evidence:
        out.append(f"{evidence['extract']} 검사: 신호 {evidence.get('extract_signals', 0)}개")
    elif evidence.get("extract_error"):
        out.append("스크립트·매크로 검사: 실패")
    return out


def ml_level(score, levels):
    """점수가 넘은 가장 높은 단계 이름. 아무 선도 못 넘으면 None. 판정 규칙은 초과(>)."""
    for name in ML_LEVELS:
        if score > levels[name]["threshold"]:
            return name
    return None
