"""파서 격리 작업 프로세스 (상주). 요청을 반복해서 받는다.

python -m aidr.isolate_worker
- 요청 (stdin):  머리 한 줄 {"task": "...", "size": N} + 바이트 N개
- 응답 (stdout): JSON 한 줄. 성공 {"ok": true, "result": ...} / 예상한 실패 {"ok": false, "error": "..."}
- 모르는 작업, 머리 형식 오류 → 종료 코드 2 (본 프로세스가 IsolationError)
- stdin이 닫히면(EOF) 종료 코드 0
"""
import json
import os
import sys

from aidr import emulate, macro_scan, pe_features, script_scan

TASKS = {
    "pe_raw": pe_features.extract_bytes,
    "script": script_scan.scan_script,
    "macro": macro_scan.scan_macro,
    "emulate": emulate.emulate_bytes,   # 에뮬레이션 (Speakeasy)
    "capa": emulate.capa_bytes,         # 능력 찾기 (capa)
}
EXPECTED_ERRORS = (pe_features.FeatureError, macro_scan.MacroError, emulate.EmulateError)   # 예상한 실패는 ok: false로 답하고 계속


def serve(inp, out):
    """요청을 하나씩 처리한다. 정상 종료면 0, 규칙 위반이면 2."""
    while True:
        header = inp.readline()
        if not header:
            return 0
        try:
            req = json.loads(header)
            task, size = req["task"], req["size"]
        except (ValueError, KeyError, TypeError):
            return 2
        if task not in TASKS or not isinstance(size, int) or size < 0:
            return 2
        data = inp.read(size)
        if len(data) != size:
            return 2
        try:
            reply = {"ok": True, "result": TASKS[task](data)}
        except EXPECTED_ERRORS as e:
            reply = {"ok": False, "error": str(e)}
        out.write(json.dumps(reply).encode("ascii") + b"\n")
        out.flush()


def main():
    out = os.fdopen(os.dup(sys.stdout.fileno()), "wb")  # 통신 전용 통로 (원래 stdout 복사본)
    os.dup2(sys.stderr.fileno(), sys.stdout.fileno())   # 라이브러리가 print해도 stderr로 가게
    return serve(sys.stdin.buffer, out)


if __name__ == "__main__":
    sys.exit(main())
