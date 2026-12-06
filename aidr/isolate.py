"""파싱을 별도 작업 프로세스에서 돌린다 (파서 격리, 4주차).

- 작업 프로세스가 시간 초과, 크래시, 이상한 출력을 내면 IsolationError → scanner가 검토 필요로 처리
- 경계를 넘는 건 stdin 바이트와 stdout JSON뿐이다
- 파일 읽기는 본 프로세스, 파싱은 작업 프로세스 (나중에 AppContainer 안에서는 사용자 파일을 못 읽으므로)
"""
import json
import subprocess
import sys

from aidr import pe_features

DEFAULT_TIMEOUT = 30  # 초. 실제 파일 크기를 보고 다시 정한다
WORKER_CMD = [sys.executable, "-m", "aidr.isolate_worker"]  # 테스트에서 가짜 작업 프로세스로 바꾼다


class IsolationError(Exception):
    pass


def run_isolated(task, data, timeout=DEFAULT_TIMEOUT):
    """task를 작업 프로세스에서 실행하고 결과 dict를 돌려준다."""
    cmd = WORKER_CMD + [task]
    try:
        proc = subprocess.run(cmd, input=data, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise IsolationError(f"시간 초과 ({timeout}초)") from None
    if proc.returncode != 0:
        raise IsolationError(f"작업 프로세스 비정상 종료 (코드 {proc.returncode})")
    try:
        result = json.loads(proc.stdout)
    except ValueError:
        raise IsolationError("작업 프로세스 출력이 JSON이 아님") from None
    if not isinstance(result, dict):
        raise IsolationError("작업 프로세스 출력 형식 오류")
    return result


def extract_pe_raw(path, timeout=DEFAULT_TIMEOUT):
    """경로 → PE raw 특징. 읽기는 여기서, 파싱은 작업 프로세스에서. 실패는 전부 FeatureError."""
    bytez = pe_features.read_checked(path)
    try:
        out = run_isolated("pe_raw", bytez, timeout)
    except IsolationError as e:
        raise pe_features.FeatureError(f"격리 실패: {e}") from None
    if out.get("ok") is not True or not isinstance(out.get("result"), dict):
        raise pe_features.FeatureError("추출 실패 (작업 프로세스)")  # 작업 프로세스가 준 문자열은 옮기지 않는다
    return out["result"]
