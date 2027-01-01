"""에뮬레이션 분석 (1/1): VM 없이 의심 파일이 무엇을 하려는지 본다.

- Speakeasy(Mandiant): 가상의 Windows 환경에서 PE를 실행해 API 호출·파일·레지스트리·프로세스·네트워크 행위를 기록
  진짜 CPU·진짜 Windows API를 쓰지 않는다 (Unicorn 에뮬레이터). 호스트에서 파일을 실행하지 않는다
- capa(Mandiant): 실행 없이 코드에서 능력(시작 프로그램 등록, 코드 주입 등)을 규칙으로 찾고 ATT&CK에 매핑
- 둘 다 파서 격리 작업 프로세스(AppContainer가 준비돼 있으면 그 안) 안에서 돈다. 파일은 바이트로만 넘긴다
- 결과는 등급을 올리기만 한다. 에뮬레이션은 지원 안 하는 API에서 멈추거나, 에뮬레이션 환경을 알아채고 얌전히 있을 수 있어서
  아무 일도 없었다고 등급을 내리지 않는다. capa 혼자서는 악성으로 올리지 않는다 (정상 프로그램도 기능이 많이 잡힘)

함수 두 종류
  emulate_bytes, capa_bytes  작업 프로세스 안에서 도는 것 (isolate_worker의 작업)
  analyze, judge             본 프로세스에서 부르는 것
"""
import hashlib
import json
import os
import re
from pathlib import Path

CAPA_RULES = Path(os.environ.get("AIDR_CAPA_RULES", r"C:\airm\rules\capa"))
EMU_SECONDS = 30
EMU_TIMEOUT = 120      # 작업 프로세스 시간 상한 (불러오기 포함)
CAPA_TIMEOUT = 300     # capa는 큰 파일에서 느리다 (12MB 안팎에서 수십 초)
MAX_ITEMS = 40

DANGEROUS = [
    (re.compile(r"vssadmin(\.exe)?\s+delete\s+shadows", re.I), "섀도 복사본 삭제 명령"),
    (re.compile(r"wmic(\.exe)?\s+shadowcopy\s+delete", re.I), "섀도 복사본 삭제 명령"),
    (re.compile(r"wbadmin(\.exe)?\s+delete", re.I), "백업 삭제 명령"),
    (re.compile(r"bcdedit(\.exe)?.*recoveryenabled\s+no", re.I), "복구 모드 끄기 명령"),
    (re.compile(r"Set-MpPreference.*-Disable", re.I), "Defender 끄기 명령"),
]
PERSIST_KEYS = re.compile(r"\\(Run|RunOnce|RunServices|Winlogon|Image File Execution Options)(\\|$)|\\Services\\", re.I)
STARTUP_DIR = re.compile(r"\\Start Menu\\Programs\\Startup\\", re.I)
# capa 능력 중 행위 신호로 세는 것 (이름공간 앞부분). 나머지는 근거로 보여만 준다
CAPA_SIGNAL = {
    "persistence": "지속성(자동 실행 등록)",
    "host-interaction/process/inject": "다른 프로세스에 코드 주입",
    "impact": "파괴·암호화 같은 영향",
    "collection/keylog": "키 입력 가로채기",
    "anti-analysis/anti-av": "백신 회피",
    "communication/c2": "원격 제어(C2) 통신",
}


class EmulateError(Exception):
    pass


def _s(text, limit=200):
    return "".join(c if c.isprintable() else "?" for c in str(text))[:limit]


# ───────────── 작업 프로세스 안 ─────────────

def _summarize(report):
    out = {"apis": {}, "processes": [], "injects": [], "files_written": [], "files_deleted": [], "reg_writes": [],
           "dns": [], "http": [], "dynamic_code": 0, "api_calls": 0, "errors": []}

    def add(key, value):
        if value and value not in out[key] and len(out[key]) < MAX_ITEMS:
            out[key].append(value)

    for err in report.get("errors") or []:
        add("errors", _error_name(err))
    for run in report.get("runs") or []:
        if run.get("error"):   # 실행(run)마다 멈춘 이유. 맨 위 errors만 보던 것 (1/2 검증 1)
            add("errors", _error_name(run["error"]))
        out["api_calls"] += int(run.get("api_call_count") or 0)
        out["dynamic_code"] += len(run.get("dynamic_code") or [])
        for ev in run.get("events") or []:
            kind = ev.get("event")
            if kind == "api":
                name = _s(ev.get("api_name", ""), 80)
                out["apis"][name] = out["apis"].get(name, 0) + int(ev.get("calls") or 1)
            elif kind == "process_create":
                add("processes", _s(ev.get("command_line") or ev.get("path")))
            elif kind == "thread_inject":
                add("injects", _s(ev.get("path")))
            elif kind in ("file_write", "file_create") and (kind == "file_write" or "CREATE" in " ".join(ev.get("open_flags") or [])):
                add("files_written", _s(ev.get("path")))
            elif kind == "file_delete":
                add("files_deleted", _s(ev.get("path")))
            elif kind == "reg_write_value":
                add("reg_writes", _s(f"{ev.get('path')}\\{ev.get('value_name') or ''}"))
            elif kind == "net_dns":
                add("dns", _s(ev.get("query"), 120))
            elif kind == "net_http":
                add("http", _s(f"{ev.get('server')}:{ev.get('port')}", 120))
    top = sorted(out["apis"].items(), key=lambda kv: -kv[1])[:MAX_ITEMS]
    out["apis"] = dict(top)
    return out


LIMIT_ERRORS = ("per_run_time_limit", "total_time_limit", "instruction_limit", "api_call_limit", "api_loop_limit")


def _error_name(err):
    """Speakeasy 오류 → 종류 이름만 (주소·메시지는 옮기지 않는다)."""
    if isinstance(err, dict):
        return _s(err.get("type") or err.get("error") or "오류", 80)
    return _s(err, 80)


def emulate_bytes(data: bytes):
    """PE 바이트를 에뮬레이션하고 요약 dict를 돌려준다 (작업 프로세스 안)."""
    import speakeasy
    from speakeasy.config import get_default_config_dict
    cfg = get_default_config_dict()
    cfg["limits"].update(per_run_time=EMU_SECONDS, total_time=EMU_SECONDS + 15, api_calls=20000)
    cfg["runs"]["exports"] = False   # DLL의 내보낸 함수까지 다 돌리면 너무 길다
    try:
        se = speakeasy.Speakeasy(config=cfg)
        module = se.load_module(data=data)
        se.run_module(module)
        report = json.loads(se.get_json_report())
    except Exception as e:   # 에뮬레이션 실패는 그 파일만의 문제. 오류 종류만 남긴다
        raise EmulateError(f"에뮬레이션 실패: {type(e).__name__}") from None
    return _summarize(report)


_rules = None


def capa_bytes(data: bytes):
    """PE 바이트에서 capa 능력을 찾는다 (작업 프로세스 안). 규칙은 한 번만 불러 둔다."""
    global _rules
    try:
        import capa.rules
        import capa.capabilities.common as cc
        import io
        import vivisect
        from capa.features.extractors.viv.extractor import VivisectFeatureExtractor
        if _rules is None:
            if not CAPA_RULES.is_dir():
                raise EmulateError("capa 규칙 없음")
            # cache_dir를 주지 않으면 capa가 캐시를 끈 상태에서도 %LOCALAPPDATA%\flare\capa\cache를 먼저 만든다.
            # 격리 작업 프로세스(AppContainer)는 사용자 폴더에 못 써서 PermissionError가 났다 (1/1). 캐시는 안 쓰니 아무 폴더나 준다
            rules = capa.rules.get_rules([CAPA_RULES], cache_dir=CAPA_RULES, enable_cache=False)
            if not len(rules):
                raise EmulateError("capa 규칙 없음")
            _rules = rules
        vw = vivisect.VivWorkspace()
        vw.loadFromFd(io.BytesIO(data), fmtname="pe")   # 파일 경로 없이 바이트로
        vw.analyze()
        extractor = _BytesExtractor(VivisectFeatureExtractor, vw, data)
        caps = cc.find_capabilities(_rules, extractor, disable_progress=True)
    except EmulateError:
        raise
    except Exception as e:
        raise EmulateError(f"capa 실패: {type(e).__name__}") from None
    found = []
    for name in caps.matches:
        rule = _rules[name]
        ns = rule.meta.get("namespace") or ""
        if rule.is_subscope_rule() or rule.meta.get("lib") or ns.startswith("internal"):
            continue
        found.append({"name": _s(name, 120), "namespace": _s(ns, 80),
                      "attack": [_s(a, 120) for a in (rule.meta.get("att&ck") or [])][:3]})
    return {"capabilities": found[:100]}


def _BytesExtractor(base, vw, buf):
    """capa의 vivisect 추출기를 파일 경로 없이 바이트로 만든다 (작업 프로세스는 사용자 파일을 못 읽음)."""
    import capa.features.extractors.common as common
    import capa.features.extractors.viv.file as vfile
    import capa.features.extractors.viv.global_ as vglobal
    from capa.features.extractors.base_extractor import SampleHashes
    ex = base.__new__(base)
    ex.vw, ex.path, ex.buf = vw, Path("sample"), buf
    super(base, ex).__init__(hashes=SampleHashes.from_bytes(buf))
    ex.global_features = []
    ex.global_features.extend(vfile.extract_file_format(buf))
    ex.global_features.extend(common.extract_os(buf, "windows"))
    ex.global_features.extend(vglobal.extract_arch(vw))
    return ex


# ───────────── 본 프로세스 ─────────────

def judge(emu, caps):
    """요약 → (등급, 근거, 약한 신호, 능력 목록 문장). emu·caps는 None일 수 있다 (실패)."""
    rank = {"정상": 0, "검토 필요": 1, "의심": 2, "악성": 3}
    grade, reasons, signals = "정상", [], []

    def up(g):
        nonlocal grade
        if rank[g] > rank[grade]:
            grade = g

    if emu:
        for cmd in emu.get("processes", []):
            for pat, label in DANGEROUS:
                if pat.search(cmd) and f"위험 명령 실행: {label}" not in reasons:
                    up("악성")
                    reasons.append(f"위험 명령 실행: {label}")
        if emu.get("injects"):
            up("악성")
            reasons.append(f"다른 프로세스에 코드 주입: {emu['injects'][0]}")
        persist = [f"시작 프로그램·서비스 등록: {r}" for r in emu.get("reg_writes", []) if PERSIST_KEYS.search(r)]
        persist += [f"시작 폴더에 파일 씀: {f}" for f in emu.get("files_written", []) if STARTUP_DIR.search(f)]
        if persist:
            up("의심")
            reasons.extend(persist[:3])
        if emu.get("processes"):
            signals.append(f"다른 프로그램 실행 {len(emu['processes'])}개")
        if emu.get("dns") or emu.get("http"):
            signals.append("외부 연결 시도: " + ", ".join((emu.get("dns") or []) + (emu.get("http") or []))[:120])
        if emu.get("dynamic_code"):
            signals.append("실행 중에 코드를 만들어 실행 (압축 풀기·난독화)")
        exe_drops = [f for f in emu.get("files_written", []) if re.search(r"\.(exe|dll|scr|sys)$", f, re.I)]
        if exe_drops:
            signals.append(f"실행 파일을 만듦: {exe_drops[0]}")
    lines = []
    if caps:
        hit = {}
        for c in caps.get("capabilities", []):
            lines.append(c["name"] + (f" ({c['attack'][0]})" if c.get("attack") else ""))
            for prefix, label in CAPA_SIGNAL.items():
                if c["namespace"].startswith(prefix):
                    hit.setdefault(label, c["name"])
        for label, name in hit.items():
            signals.append(f"capa: {label} ({name})")
    if len(signals) >= 2:
        up("의심")
        reasons.append(f"약한 행위 신호 {len(signals)}개가 겹침")
    return grade, reasons, signals, lines[:30]


def analyze(path, run=None):
    """파일 → 결과 dict. 에뮬레이션과 capa를 격리 작업 프로세스에서 돌린다. 둘 다 실패하면 EmulateError."""
    from aidr import filetype, isolate, pe_features
    path = Path(path)
    if not path.is_file():
        raise EmulateError("파일이 없음")
    if filetype.identify(path) != "pe":
        raise EmulateError("PE 실행 파일만 분석할 수 있음")
    run = run or _run_in_worker
    try:
        data = pe_features.read_checked(path)
    except pe_features.FeatureError as e:   # 64MB 넘는 파일 등 (1/2 감사 30)
        raise EmulateError(f"파일을 읽지 못함: {e}") from None
    emu = caps = None
    notes, failed = [], []
    try:
        emu = run("emulate", data, EMU_TIMEOUT)
    except (EmulateError, isolate.IsolationError) as e:
        notes.append(f"에뮬레이션: {e}")
        failed.append("에뮬레이션 실패")
    try:
        caps = run("capa", data, CAPA_TIMEOUT)
    except (EmulateError, isolate.IsolationError) as e:
        notes.append(f"capa: {e}")
        failed.append("capa 실패")
    if emu is None and caps is None:
        raise EmulateError("에뮬레이션과 capa 모두 실패 (" + "; ".join(notes) + ")")
    grade, reasons, signals, lines = judge(emu, caps)
    errors = emu.get("errors") if emu is not None and isinstance(emu.get("errors"), list) else []
    if errors:
        # 한도에 걸린 것(시간·호출 수)과 지원 안 하는 동작에서 멈춘 것을 나눠 적는다. 둘 다 끝까지 본 게 아니다
        limit = all(e in LIMIT_ERRORS for e in errors)
        notes.append("에뮬레이션이 시간·호출 한도에서 멈춤" if limit else "에뮬레이션이 도중에 멈춤 (지원 안 하는 동작일 수 있음)")
        failed.append("에뮬레이션 한도 도달" if limit else "에뮬레이션이 도중에 멈춤")
    if failed and grade == "정상":
        # 다 보지 못했으면 '아무 일 없음'이 정상이라는 뜻이 아니다 → 검토 필요 (1/2 감사 8)
        grade = "검토 필요"
        reasons = reasons + [f"다 보지 못함: {', '.join(failed)}"]
    # 해시는 분석한 바이트로 잰다. 파일을 다시 읽으면 그사이 바뀐 내용에 결과가 붙을 수 있다 (1/2 감사 30)
    return {"path": str(path), "sha256": hashlib.sha256(data).hexdigest(), "grade": grade, "reasons": reasons,
            "signals": signals, "capabilities": lines, "notes": notes,
            "api_calls": emu.get("api_calls") if emu else None}


_worker = None


def _run_in_worker(task, data, timeout):
    """분석 전용 작업 프로세스 (검사용과 따로: 오래 걸려도 검사를 막지 않게)."""
    global _worker
    from aidr import isolate
    if _worker is None:
        _worker = isolate.Worker()
    out = _worker.request(task, data, timeout)
    if out.get("ok") is not True or not isinstance(out.get("result"), dict):
        err = out.get("error") if isinstance(out.get("error"), str) else ""
        # 작업 프로세스가 보낸 문자열은 우리가 만든 실패 문장일 때만 옮긴다
        raise EmulateError(err if err.startswith(("에뮬레이션 실패:", "capa 실패:", "capa 규칙 없음")) else "분석 실패 (작업 프로세스)")
    return out["result"]


def out_dir():
    return Path(os.environ.get("AIDR_CACHE_DIR") or r"C:\airm\cache") / "emulations"


def save(result, folder=None):
    folder = Path(folder or out_dir())
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{result['sha256']}.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")


def load(sha256, folder=None):
    try:
        return json.loads((Path(folder or out_dir()) / f"{sha256}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
