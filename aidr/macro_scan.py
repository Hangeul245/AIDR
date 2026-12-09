"""오피스 매크로 정적 검사 (oletools olevba). 매크로를 실행하지 않고 코드만 읽는다.

- 매크로가 없거나 오피스 파일이 아니면 신호 없음
- 분류별 약한 신호: 자동 실행(AutoExec), 의심 키워드(Suspicious), URL·실행 파일 이름(IOC)
- 매크로 내용, URL, 키워드 원문은 결과에 넣지 않는다 (공격자 문자열)
- 작업 프로세스 안에서 돈다 (isolate_worker TASKS["macro"])
"""

KINDS = {
    "AutoExec": "자동 실행",
    "Suspicious": "의심 키워드",
    "IOC": "URL·실행 파일 이름",
}
OFFICE_TYPES = {"OLE", "OpenXML"}   # olevba는 아무 글자나 "VBA 소스(Text)"로 읽으므로 오피스 컨테이너만 받는다
SIGNALS = {f"매크로: {label}" for label in KINDS.values()}   # scanner가 이 문구만 받아들인다


class MacroError(Exception):
    pass


def scan_macro(data):
    """바이트 → {"has_macro": bool, "signals": [...]}"""
    from oletools.olevba import FileOpenError, VBA_Parser   # 무거워서 쓸 때만 불러온다

    try:
        parser = VBA_Parser("sample", data=data)
    except FileOpenError:
        return {"has_macro": False, "signals": []}          # 오피스 파일이 아님 (일반 zip 등)
    except Exception as e:                                   # 망가진 파일에서 무엇이 나올지 모름
        raise MacroError(f"매크로 검사 실패: {type(e).__name__}") from None
    try:
        if parser.type not in OFFICE_TYPES or not parser.detect_vba_macros():
            return {"has_macro": False, "signals": []}
        kinds = {kind for kind, _, _ in parser.analyze_macros()}
    except Exception as e:
        raise MacroError(f"매크로 검사 실패: {type(e).__name__}") from None
    finally:
        parser.close()
    return {"has_macro": True, "signals": [f"매크로: {KINDS[k]}" for k in KINDS if k in kinds]}
