"""파싱을 별도 작업 프로세스에서 돌린다 (파서 격리, 4주차).

- 작업 프로세스는 한 번 띄워 두고 재사용한다 (12/6 측정: 파일마다 새로 띄우면 2초대)
- 시간 초과, 크래시, 이상한 출력 → IsolationError (그 파일만 검토 필요), 작업 프로세스는 죽이고 다음 요청 때 새로 띄움
- 경계를 넘는 건 요청 머리 + 바이트, 응답 JSON 한 줄뿐이다
- 파일 읽기는 본 프로세스, 파싱은 작업 프로세스 (AppContainer 안에서는 사용자 파일을 못 읽으므로)
- Windows에서 준비돼 있으면 AppContainer + Job Object 안에서 띄운다 (aidr.sandbox, ADR 0005)
  AIDR_SANDBOX=auto(기본): 준비돼 있으면 컨테이너, 아니면 일반 프로세스
               required: 컨테이너가 아니면 작업 프로세스를 띄우지 않는다 (모든 파일 검토 필요)
               off: 일반 프로세스
"""
import atexit
import json
import os
import subprocess
import sys
import threading

from aidr import pe_features, sandbox

# 시간 상한 = 기본 15초 + 1MB당 1초 (12/10 컨테이너 실측: 18.4MB 9.39초, 1MB당 약 0.5초의 2배 여유)
BASE_TIMEOUT = 15
TIMEOUT_PER_MB = 1.0
WORKER_CMD = [sys.executable, "-m", "aidr.isolate_worker"]
MODES = ("auto", "required", "off")


class IsolationError(Exception):
    pass


def timeout_for(size):
    """바이트 수에 맞춘 시간 상한(초). 64MB면 79초."""
    return BASE_TIMEOUT + TIMEOUT_PER_MB * size / (1024 * 1024)


def sandbox_mode():
    """AIDR_SANDBOX 값. 모르는 값이면 가장 엄격한 required로 본다."""
    mode = os.environ.get("AIDR_SANDBOX", "auto").strip().lower()
    return mode if mode in MODES else "required"


_warned = False


def _warn_unisolated(mode):
    """Windows에서 임베디드 Python은 있는데 점검 통과 표시가 없어 격리 없이 돌 때 한 번 알린다 (0.1.3 2차 검증 1).
    앱에만 '꺼짐'으로 보이고 scan·watch는 조용히 격리 없이 돌던 것."""
    global _warned
    if _warned or mode != "auto" or sys.platform != "win32" or not sandbox.EMBED_PYTHON.is_file():
        return
    _warned = True
    print("경고: 파서 격리(AppContainer) 점검 표시가 없어 격리 없이 파싱함. python -m aidr.sandbox status "
          "(권한이 없다고 나오면 setup)를 한 번 하세요", file=sys.stderr, flush=True)


def _launch_default():
    """기본 작업 프로세스를 띄운다. 컨테이너를 쓸 수 있으면 컨테이너 안에서."""
    mode = sandbox_mode()
    if mode != "off" and sandbox.ready():
        return sandbox.spawn(sandbox.worker_argv())
    if mode == "required":
        raise IsolationError("AppContainer 실행기를 쓸 수 없음")
    _warn_unisolated(mode)
    return subprocess.Popen(WORKER_CMD, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)


class Worker:
    """상주 작업 프로세스 하나. 실패하면 죽이고, 다음 요청 때 새로 띄운다."""

    def __init__(self, cmd=None):
        self.cmd = cmd          # None이면 기본 작업 프로세스 (컨테이너 또는 WORKER_CMD)
        self.proc = None
        self.started = 0        # 몇 번 띄웠는지 (테스트·측정용)

    def _start(self):
        try:
            if self.cmd is not None:
                self.proc = subprocess.Popen(self.cmd, stdin=subprocess.PIPE,
                                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            else:
                self.proc = _launch_default()
        except OSError:
            raise IsolationError("작업 프로세스를 띄우지 못함") from None
        self.started += 1

    def kill(self):
        if self.proc is not None:
            self.proc.kill()
            self.proc.wait()
            self.proc = None

    def close(self):
        """정상 종료: stdin을 닫으면 작업 프로세스가 EOF를 보고 끝난다."""
        if self.proc is not None:
            try:
                self.proc.stdin.close()
                self.proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                self.proc.kill()
                self.proc.wait()
            self.proc = None

    def request(self, task, data, timeout=None):
        """요청 하나를 보내고 결과 dict를 돌려준다. timeout이 없으면 크기에 맞춰 정한다."""
        if timeout is None:
            timeout = timeout_for(len(data))
        if self.proc is None or self.proc.poll() is not None:
            self._start()
        proc = self.proc
        header = json.dumps({"task": task, "size": len(data)}).encode("ascii") + b"\n"
        box = []

        def talk():
            try:
                proc.stdin.write(header)   # 붙여서 쓰면 최대 64MB를 한 번 더 복사한다 (0.1.5 리뷰)
                proc.stdin.write(data)
                proc.stdin.flush()
                box.append(proc.stdout.readline())
            except (OSError, ValueError):   # 파이프가 끊겼거나 닫힘
                box.append(b"")

        t = threading.Thread(target=talk, daemon=True)
        t.start()
        t.join(timeout)
        if t.is_alive():
            self.kill()
            raise IsolationError(f"시간 초과 ({timeout:.0f}초)")
        line = box[0]
        if not line:
            try:
                code = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                code = None
            self.kill()
            raise IsolationError(f"작업 프로세스 비정상 종료 (코드 {code})")
        try:
            result = json.loads(line)
        except ValueError:
            self.kill()
            raise IsolationError("작업 프로세스 출력이 JSON이 아님") from None
        if not isinstance(result, dict):
            self.kill()
            raise IsolationError("작업 프로세스 출력 형식 오류")
        return result


_worker = Worker()
atexit.register(_worker.close)


def run_isolated(task, data, timeout=None):
    """task를 상주 작업 프로세스에서 실행하고 결과 dict를 돌려준다."""
    return _worker.request(task, data, timeout)


def extract_pe_raw(path, timeout=None, info=None, data=None):
    """경로 → PE raw 특징. 읽기는 여기서(큰 파일은 본체만), 파싱은 작업 프로세스에서. 실패는 전부 FeatureError.
    data를 주면 파일을 다시 읽지 않는다 (해시와 같은 바이트)."""
    bytez = data if data is not None else pe_features.read_for_ml(path, info)
    try:
        out = run_isolated("pe_raw", bytez, timeout)
    except IsolationError as e:
        raise pe_features.FeatureError(f"격리 실패: {e}") from None
    if out.get("ok") is not True or not isinstance(out.get("result"), dict):
        raise pe_features.FeatureError("추출 실패 (작업 프로세스)")  # 작업 프로세스가 준 문자열은 옮기지 않는다
    return out["result"]


def run_task(task, path, timeout=None, data=None):
    """경로 → 작업 결과 dict (스크립트·매크로 검사용). 읽기는 여기서, 검사는 작업 프로세스에서.

    실패는 IsolationError 또는 FeatureError(읽기 실패). 작업 프로세스가 보낸 오류 문자열은 옮기지 않는다.
    """
    bytez = data if data is not None else pe_features.read_checked(path)
    out = run_isolated(task, bytez, timeout)
    if out.get("ok") is not True or not isinstance(out.get("result"), dict):
        raise IsolationError("검사 실패 (작업 프로세스)")
    return out["result"]
