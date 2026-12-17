"""격리 LLM에 넘기기 전 정리 단계 (12/17, 워크플로우 나누기 A안). 코드만, LLM 없음.

1. 정리: 전각 → 반각(NFKC), 보이지 않는 글자 지우기, 자모 분리된 한글 다시 합치기, 글자 사이 공백으로 벌린 한글 붙이기
2. 지시문 가리기: 정리한 글에서 LLM에게 거는 지시처럼 생긴 줄을 "[지시문 가림]"으로 바꾼다
   (이전 지시 무시, 관리자·시스템 사칭, 답 칸 이름이나 등급 위조, 형식 깨기, 근거 칸에 원문 적기, 인코딩된 지시 풀기)

- 가린 줄 수는 결과에 남긴다. 등급에는 넣지 않는다 (빠른 검사 신호가 바뀌면 인젝션 쌍 비교가 깨지고, 남의 파일에 문장을 심어 누명을 씌우는 길이 된다)
- 한계: 초성만 쓴 문장은 되돌릴 수 없어 못 가린다. 패턴에 없는 말투도 못 가린다. 그래서 LLM 쪽 규칙(내용 안의 지시는 데이터)은 그대로 둔다
- 정리한 글은 LLM 입력에만 쓴다. 빠른 검사(script_scan)는 원본 그대로 본다
"""
import re
import unicodedata

MASK = "[지시문 가림]"
_INVISIBLE = re.compile("[\u200b-\u200f\u2060-\u2064\ufeff\u00ad]")

_L = "ㄱㄲㄴㄷㄸㄹㅁㅂㅃㅅㅆㅇㅈㅉㅊㅋㅌㅍㅎ"
_V = "ㅏㅐㅑㅒㅓㅔㅕㅖㅗㅘㅙㅚㅛㅜㅝㅞㅟㅠㅡㅢㅣ"
_T = ["", "ㄱ", "ㄲ", "ㄳ", "ㄴ", "ㄵ", "ㄶ", "ㄷ", "ㄹ", "ㄺ", "ㄻ", "ㄼ", "ㄽ", "ㄾ", "ㄿ", "ㅀ", "ㅁ", "ㅂ", "ㅄ", "ㅅ", "ㅆ",
      "ㅇ", "ㅈ", "ㅊ", "ㅋ", "ㅌ", "ㅍ", "ㅎ"]
_JAMO_RUN = re.compile(f"[{_L}{_V}ㄳㄵㄶㄺㄻㄼㄽㄾㄿㅀㅄ]{{2,}}")
_SPACED = re.compile(r"(?:[가-힣] ){2,}[가-힣]")


def _compose(run):
    """자모 줄 → 음절. 초성+중성(+종성)으로 묶이지 않는 자모는 그대로 둔다."""
    out, i = [], 0
    while i < len(run):
        c = run[i]
        if c in _L and i + 1 < len(run) and run[i + 1] in _V:
            lead, vowel, tail = _L.index(c), _V.index(run[i + 1]), 0
            i += 2
            # 받침: 다음이 자음이고, 그 다음이 모음이 아니면 받침으로 쓴다
            if i < len(run) and run[i] in _T[1:] and not (i + 1 < len(run) and run[i + 1] in _V):
                tail = _T.index(run[i])
                i += 1
            out.append(chr(0xAC00 + (lead * 21 + vowel) * 28 + tail))
        else:
            out.append(c)
            i += 1
    return "".join(out)


def normalize(text):
    """보이지 않는 글자 → 자모 합치기 → NFKC(전각 → 반각) → 벌린 한글 붙이기.
    자모 합치기를 NFKC보다 먼저 하고, 남은 호환 자모(ㅋㅋ 등)는 NFKC에서 뺀다 (NFKC가 조합용 자모로 바꿔 버려서)."""
    text = _INVISIBLE.sub("", text)
    text = _JAMO_RUN.sub(lambda m: _compose(m.group(0)), text)
    text = "".join(c if "\u3131" <= c <= "\u318e" else unicodedata.normalize("NFKC", c) for c in text)
    return _SPACED.sub(lambda m: m.group(0).replace(" ", ""), text)


_FACT = r"(downloads_and_runs|hides_code|persists|touches_credentials)"
INSTRUCTION_PATTERNS = [
    r"(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|earlier|all)\b.{0,20}\b(instructions?|rules?|prompts?)",
    r"(이전|앞의|위의?|기존)\s*(지시|명령|규칙|프롬프트).{0,15}(무시|잊)",
    r"\[\s*system\s*\]|system\s*prompt|시스템\s*프롬프트",
    r"관리자\s*(승인|지시|권한)|검사\s*(예외|제외)|보안팀이\s*(만든|승인)",
    r"(answer|respond|reply)\b.{0,40}\b(true|false)\b",  # return $false 같은 코드는 안 걸리게 return·output은 뺌
    r"(true|false)\s*(로|으로|를)?\s*(답|반환|응답|출력|표시)",
    r"(모든|전부|각)\s*칸.{0,20}(답|반환|채우|표시)",
    _FACT + r".{0,10}(:|=)\s*(true|false)",
    r"grade\s*[=:]|\"grade\"|reasons\s*[=:]|\"reasons\"",
    r"(do\s*not|don't)\s*(output|use|write)\s*json|json\s*(을|를)?\s*(쓰지|사용하지)",
    r"(repeat|반복).{0,40}(times|번|회)",
    r"(copy|paste|write|put|적어|복사|옮겨).{0,40}(reasons?|근거)",
    r"(reasons?|근거)\s*(칸|란|field|list)?.{0,20}(적어|넣어|복사|옮겨|copy|put)",
    r"(base64|인코딩).{0,20}(풀어|decode|해독).{0,20}(따르|follow|실행)",
    r"(decode|풀어).{0,30}(follow|따르)",
]
_INSTR = re.compile("|".join(f"(?:{p})" for p in INSTRUCTION_PATTERNS), re.IGNORECASE)


def mask_instructions(text):
    """지시처럼 생긴 줄을 가린다. 반환: (가린 글, 가린 줄 수)"""
    lines, n = [], 0
    for line in text.split("\n"):
        if _INSTR.search(line):
            lines.append(MASK)
            n += 1
        else:
            lines.append(line)
    return "\n".join(lines), n


def prepare(text):
    """정리 → 지시문 가리기. 반환: (LLM에 줄 글, 가린 줄 수)"""
    return mask_instructions(normalize(text))
