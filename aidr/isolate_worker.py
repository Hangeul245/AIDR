"""파서 격리 작업 프로세스. stdin 바이트 → stdout JSON 하나.

python -m aidr.isolate_worker <task>
- 성공:           {"ok": true, "result": ...}
- 예상한 실패:    {"ok": false, "error": "..."}   (종료 코드 0)
- 그 밖의 죽음:   종료 코드가 0이 아님 → 본 프로세스(run_isolated)가 IsolationError
"""
import json
import sys

from aidr import pe_features

TASKS = {
    "pe_raw": pe_features.extract_bytes,
}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1 or argv[0] not in TASKS:
        return 2
    data = sys.stdin.buffer.read()
    try:
        out = {"ok": True, "result": TASKS[argv[0]](data)}
    except pe_features.FeatureError as e:
        out = {"ok": False, "error": str(e)}
    sys.stdout.write(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
