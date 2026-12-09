"""스크립트 정적 검사 (ps1, js, vbs, bat 등). 실행하지 않고 글자만 본다.

- 정해진 패턴(다운로드, 코드 실행, 인코딩, 창 숨기기, 정책 우회, 백신 끄기, 복원 지점 삭제, 자동 실행 등록)을 찾는다
- 찾은 분류마다 약한 신호 하나. 혼자서는 판정을 안 바꾸고, 2개 이상 겹치면 판정 엔진이 의심으로 올린다
- PowerShell -EncodedCommand 뒤의 Base64는 한 번만 풀어서 같은 패턴으로 다시 본다 (실행 아님, 문자열 디코딩만)
- 작업 프로세스 안에서 돈다 (isolate_worker TASKS["script"])
"""
import base64
import re

MAX_DECODED = 10   # 풀어 볼 인코딩 명령 최대 개수

PATTERNS = [
    ("다운로드", r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|net\.webclient|msxml2\.(server)?xmlhttp|winhttp|urldownloadtofile|bitsadmin\s+/transfer|certutil[^\n]{0,200}-urlcache"),
    ("코드 실행", r"invoke-expression|\biex\b|\beval\s*\(|executeglobal|\bexecute\s*\(|wscript\.shell|shell\.application|start-process"),
    ("인코딩·난독화", r"frombase64string|-e(nc(odedcommand)?)?\s+[a-z0-9+/=]{20,}|certutil[^\n]{0,200}-decode|string\.fromcharcode|(chr\s*\(\s*\d+\s*\)\s*[&+]\s*){5}"),
    ("창 숨기기", r"-w(indowstyle)?\s+hidden|\.run\s*\([^)\n]{0,300},\s*0\s*[,)]"),
    ("실행 정책 우회", r"-ep\s+bypass|-executionpolicy\s+bypass|set-executionpolicy\s+(bypass|unrestricted)"),
    ("백신 끄기", r"set-mppreference[^\n]{0,200}-disable|add-mppreference[^\n]{0,200}-exclusion"),
    ("복원 지점·백업 삭제", r"vssadmin[^\n]{0,200}delete\s+shadows|wmic[^\n]{0,200}shadowcopy[^\n]{0,200}delete|bcdedit[^\n]{0,200}recoveryenabled\s+no|wbadmin[^\n]{0,200}delete"),
    ("자동 실행 등록", r"currentversion\\run|schtasks[^\n]{0,200}/create|\\startup\\"),
]
_COMPILED = [(name, re.compile(rx, re.IGNORECASE)) for name, rx in PATTERNS]
SIGNALS = {f"스크립트: {name}" for name, _ in PATTERNS}   # scanner가 이 문구만 받아들인다

_ENC = re.compile(r"-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]{20,})", re.IGNORECASE)


def to_text(data):
    """바이트 → 글자. BOM과 BOM 없는 UTF-16LE(영문이면 바이트 사이사이 0)를 처리한다."""
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le", "replace")
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", "replace")
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    odd = data[1:400:2]
    if len(odd) >= 4 and odd.count(0) > len(odd) * 0.8:
        return data.decode("utf-16-le", "replace")
    return data.decode("utf-8", "replace")


def decoded_commands(text):
    """-EncodedCommand 뒤 Base64를 UTF-16LE로 푼다. 실패한 건 건너뛴다. 실행하지 않는다."""
    out = []
    for m in _ENC.finditer(text):
        if len(out) >= MAX_DECODED:
            break
        try:
            out.append(base64.b64decode(m.group(1), validate=True).decode("utf-16-le"))
        except (ValueError, UnicodeDecodeError):   # binascii.Error는 ValueError의 하위 클래스
            continue
    return out


def _match(text):
    return {name for name, rx in _COMPILED if rx.search(text)}


def scan_script(data):
    """바이트 → {"signals": [...], "decoded": 풀어 본 개수}"""
    text = to_text(data)
    found = _match(text)
    decoded = decoded_commands(text)
    for d in decoded:
        found |= _match(d)
    signals = [f"스크립트: {name}" for name, _ in PATTERNS if name in found]
    return {"signals": signals, "decoded": len(decoded)}
