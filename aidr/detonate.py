"""샌드박스 실행 (1/1): 의심 파일을 격리된 VirtualBox VM 안에서 실제로 실행하고 행위를 본다.

- 호스트(Windows Home)에는 Windows 샌드박스가 없어서, 이미 격리용으로 쓰던 VirtualBox VM을 쓴다
- 외부 서버로 보내지 않는다. 파일은 VBoxManage로 VM 안에만 복사한다. 호스트에서는 절대 실행하지 않는다
- 순서: 깨끗한 스냅샷으로 되돌림 → 네트워크가 전부 끊겼는지 확인(하나라도 연결이면 거부)
        → 화면 없이 켬 → 파일·관찰 스크립트 복사 → 정해진 시간 실행하며 관찰 → 끄고 다시 되돌림
- 행위 결과는 등급을 올리기만 한다. VM을 알아채고 가만히 있는 악성코드가 있어서, 아무 일도 없었다고 내리지 않는다
- VM 계정 비밀번호는 파일(저장소 밖)로만 넘긴다 (--passwordfile). 명령줄·로그·화면에 비밀번호를 남기지 않는다

설정 (환경 변수)
  AIDR_VM            VM 이름 (필수)
  AIDR_VM_SNAPSHOT   되돌릴 스냅샷 이름 (기본 aidr-clean)
  AIDR_VM_USER       VM 안 계정 (기본 aidr)
  AIDR_VM_PASSFILE   비밀번호 파일 (기본 C:\\airm\\lab\\vm_pass.txt)
  AIDR_VBOXMANAGE    VBoxManage.exe 경로 (기본 Program Files\\Oracle\\VirtualBox)
"""
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

VBOX = Path(os.environ.get("AIDR_VBOXMANAGE", r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"))
MONITOR = Path(__file__).resolve().parent.parent / "setup" / "sandbox_monitor.ps1"
def out_dir():
    """결과 폴더 (저장소 밖). AIDR_CACHE_DIR가 있으면 그 아래 (테스트용)."""
    return Path(os.environ.get("AIDR_CACHE_DIR") or r"C:\airm\cache") / "detonations"
GUEST_DIR = r"C:\aidr_in"
GUEST_PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
RUN_SECONDS = 60
BOOT_TIMEOUT = 240
EXTS = {".exe", ".com", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi"}
BEGIN, END = "AIDR-REPORT-BEGIN", "AIDR-REPORT-END"

DANGEROUS = [
    (re.compile(r"vssadmin(\.exe)?\s+delete\s+shadows", re.I), "섀도 복사본 삭제 명령"),
    (re.compile(r"wmic(\.exe)?\s+shadowcopy\s+delete", re.I), "섀도 복사본 삭제 명령"),
    (re.compile(r"wbadmin(\.exe)?\s+delete", re.I), "백업 삭제 명령"),
    (re.compile(r"bcdedit(\.exe)?.*recoveryenabled\s+no", re.I), "복구 모드 끄기 명령"),
    (re.compile(r"Set-MpPreference.*-Disable", re.I), "Defender 끄기 명령"),
]
ENCODED = re.compile(r"powershell(\.exe)?\b.*\s-(e|en|enc|encodedcommand)\s", re.I)
MASS_CHANGES = 30


class SandboxError(Exception):
    pass


def config():
    return {
        "vm": os.environ.get("AIDR_VM", ""),
        "snapshot": os.environ.get("AIDR_VM_SNAPSHOT", "aidr-clean"),
        "user": os.environ.get("AIDR_VM_USER", "aidr"),
        "passfile": os.environ.get("AIDR_VM_PASSFILE", r"C:\airm\lab\vm_pass.txt"),
    }


def _vbox(args, timeout=120, runner=subprocess.run):
    try:
        p = runner([str(VBOX), *args], capture_output=True, timeout=timeout,
                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired) as e:
        raise SandboxError(f"VBoxManage 실패: {type(e).__name__}") from None
    out = p.stdout.decode("utf-8", "replace") if isinstance(p.stdout, bytes) else (p.stdout or "")
    return p.returncode, out


def vm_info(vm, runner=subprocess.run):
    code, out = _vbox(["showvminfo", vm, "--machinereadable"], runner=runner)
    if code != 0:
        raise SandboxError("VM을 찾지 못함 (AIDR_VM 이름 확인)")
    info = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            info[k.strip().strip('"')] = v.strip().strip('"')
    return info


def network_off(info):
    """모든 네트워크 어댑터가 없거나(none·null) 케이블이 끊겼으면 True."""
    for i in range(1, 9):
        nic = info.get(f"nic{i}")
        if nic is None or nic in ("none", "null"):
            continue
        if info.get(f"cableconnected{i}") != "off":
            return False
    return True


def snapshot_exists(vm, name, runner=subprocess.run):
    code, out = _vbox(["snapshot", vm, "list", "--machinereadable"], runner=runner)
    return code == 0 and any(line.split("=", 1)[1].strip().strip('"') == name
                             for line in out.splitlines() if line.startswith("SnapshotName"))


def _guest(cfg, sub, args, timeout=120, runner=subprocess.run):
    return _vbox(["guestcontrol", cfg["vm"], sub, "--username", cfg["user"], "--passwordfile", cfg["passfile"], *args],
                 timeout=timeout, runner=runner)


def check(cfg=None, runner=subprocess.run):
    """쓸 수 있는지 확인한 항목 목록 [(항목, 됨?, 설명)]. VM을 켜지는 않는다."""
    cfg = cfg or config()
    rows = [("VBoxManage", VBOX.is_file(), str(VBOX))]
    rows.append(("VM 이름 (AIDR_VM)", bool(cfg["vm"]), cfg["vm"] or "설정 안 됨"))
    rows.append(("비밀번호 파일", Path(cfg["passfile"]).is_file(), cfg["passfile"]))
    rows.append(("관찰 스크립트", MONITOR.is_file(), MONITOR.name))
    if rows[0][1] and rows[1][1]:
        try:
            info = vm_info(cfg["vm"], runner)
            rows.append(("스냅샷 " + cfg["snapshot"], snapshot_exists(cfg["vm"], cfg["snapshot"], runner), "깨끗한 상태로 찍어 둔 것"))
            rows.append(("네트워크 전부 끊김", network_off(info), "어댑터 없음 또는 케이블 끊김"))
        except SandboxError as e:
            rows.append(("VM", False, str(e)))
    return rows


def _restore(cfg, runner):
    info = vm_info(cfg["vm"], runner)
    if info.get("VMState") not in ("poweroff", "saved", "aborted"):
        _vbox(["controlvm", cfg["vm"], "poweroff"], runner=runner)
        time.sleep(3)
    code, _ = _vbox(["snapshot", cfg["vm"], "restore", cfg["snapshot"]], runner=runner)
    if code != 0:
        raise SandboxError("스냅샷으로 되돌리지 못함")


def _wait_guest(cfg, runner, timeout=BOOT_TIMEOUT, sleep=time.sleep):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        code, _ = _guest(cfg, "run", ["--exe", r"C:\Windows\System32\cmd.exe", "--timeout", "15000", "--",
                               "cmd.exe", "/c", "echo", "ok"], timeout=30, runner=runner)
        if code == 0:
            return
        sleep(5)
    raise SandboxError("VM이 준비되지 않음 (Guest Additions, 계정 확인)")


def parse_report(stdout):
    if BEGIN not in stdout or END not in stdout:
        raise SandboxError("관찰 결과를 받지 못함")
    body = stdout.split(BEGIN, 1)[1].split(END, 1)[0]
    try:
        data = json.loads(body)
    except ValueError:
        raise SandboxError("관찰 결과 형식이 잘못됨") from None
    if not isinstance(data, dict):
        raise SandboxError("관찰 결과 형식이 잘못됨")
    return data


def _clean(text, limit=300):
    return "".join(c if c.isprintable() else "?" for c in str(text))[:limit]


def judge(report):
    """관찰 결과 → (등급, 근거, 약한 신호). 아무 일도 없으면 '정상'이지만, 호출하는 쪽에서 등급을 내리는 데 쓰지 않는다."""
    grade_rank = {"정상": 0, "검토 필요": 1, "의심": 2, "악성": 3}
    grade, reasons, signals = "정상", [], []

    def up(g):
        nonlocal grade
        if grade_rank[g] > grade_rank[grade]:
            grade = g

    procs = [p for p in report.get("processes", []) if isinstance(p, dict)]
    cmdlines = [_clean(p.get("cmd", "")) for p in procs]
    decoys = int(report.get("decoys_changed", 0) or 0)
    files = [f for f in report.get("files_changed", []) if isinstance(f, str)]
    if decoys:
        up("악성")
        reasons.append(f"미끼 파일 {decoys}개를 바꾸거나 지움")
    if len(files) >= MASS_CHANGES:
        up("악성")
        reasons.append(f"사용자 폴더 파일 {len(files)}개를 바꿈 (랜섬웨어 같은 행위)")
    seen = set()
    for cmd in cmdlines:
        for pat, label in DANGEROUS:
            if pat.search(cmd) and label not in seen:
                seen.add(label)
                up("악성")
                reasons.append(f"위험 명령 실행: {label}")
    persist = []
    persist += [f"시작 프로그램 등록: {_clean(x, 120)}" for x in report.get("run_keys_added", [])]
    persist += [f"시작 폴더에 파일: {_clean(x, 120)}" for x in report.get("startup_files", [])]
    persist += [f"서비스 추가: {_clean(x, 120)}" for x in report.get("services_added", [])]
    persist += [f"예약 작업 추가: {_clean(x, 120)}" for x in report.get("tasks_added", [])]
    if persist:
        up("의심")
        reasons.extend(persist[:5])
    if any(ENCODED.search(c) for c in cmdlines):
        signals.append("인코딩된 PowerShell 명령 실행")
    nets = [x for x in report.get("connections", []) if isinstance(x, str)]
    if nets:
        signals.append(f"외부 연결 시도 {len(nets)}곳 (네트워크는 끊겨 있음)")
    if 0 < len(files) < MASS_CHANGES:
        signals.append(f"사용자 폴더 파일 {len(files)}개 변경")
    if len(signals) >= 2:
        up("의심")
        reasons.append(f"약한 행위 신호 {len(signals)}개가 겹침")
    return grade, reasons, signals


def run(path, cfg=None, seconds=RUN_SECONDS, runner=subprocess.run, sleep=time.sleep):
    """파일을 VM에서 실행하고 결과 dict를 돌려준다. 실패하면 SandboxError. 끝나면 항상 스냅샷으로 되돌린다."""
    from aidr.hashes import sha256_file
    path = Path(path)
    cfg = cfg or config()
    if not path.is_file():
        raise SandboxError("파일이 없음")
    if path.suffix.lower() not in EXTS:
        raise SandboxError("실행할 수 있는 형식이 아님")
    bad = [name for name, ok, _ in check(cfg, runner) if not ok]
    if bad:
        raise SandboxError("준비 안 됨: " + ", ".join(bad))
    sha = sha256_file(path)
    guest_name = f"sample_{sha[:12]}{path.suffix.lower()}"
    staged = out_dir() / "tmp" / sha[:16]
    _restore(cfg, runner)
    if not network_off(vm_info(cfg["vm"], runner)):   # 되돌린 스냅샷의 설정으로 다시 확인
        raise SandboxError("스냅샷의 네트워크가 연결돼 있음, 실행 안 함")
    started = time.time()
    try:
        code, _ = _vbox(["startvm", cfg["vm"], "--type", "headless"], timeout=120, runner=runner)
        if code != 0:
            raise SandboxError("VM을 켜지 못함")
        _wait_guest(cfg, runner, sleep=sleep)
        _guest(cfg, "mkdir", ["--parents", GUEST_DIR], runner=runner)
        staged.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, staged / guest_name)   # VM 안 이름으로 복사만 한다 (호스트에서 실행 안 함)
        for src in (staged / guest_name, MONITOR):
            code, _ = _guest(cfg, "copyto", ["--target-directory", GUEST_DIR, str(src)], timeout=300, runner=runner)
            if code != 0:
                raise SandboxError("VM으로 파일을 복사하지 못함")
        code, out = _guest(cfg, "run", ["--exe", GUEST_PS, "--wait-stdout", "--timeout", str((seconds + 90) * 1000), "--",
                                 "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                                 GUEST_DIR + "\\" + MONITOR.name, "-Sample", GUEST_DIR + "\\" + guest_name,
                                 "-Seconds", str(seconds)], timeout=seconds + 150, runner=runner)
        report = parse_report(out)
    finally:
        shutil.rmtree(staged, ignore_errors=True)
        try:
            _restore(cfg, runner)
        except SandboxError:
            pass
    grade, reasons, signals = judge(report)
    result = {"path": str(path), "sha256": sha, "grade": grade, "reasons": reasons, "signals": signals,
              "seconds": seconds, "ran_at": time.strftime("%Y-%m-%d %H:%M", time.localtime(started)),
              "started": bool(report.get("started")), "processes": [_clean(p.get("name", ""), 80) for p in report.get("processes", []) if isinstance(p, dict)][:30]}
    return result


def save(result, folder=None):
    folder = Path(folder or out_dir())
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{result['sha256']}.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")


def load(sha256, folder=None):
    p = Path(folder or out_dir()) / f"{sha256}.json"
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
