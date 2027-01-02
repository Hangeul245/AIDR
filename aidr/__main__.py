"""명령줄 실행
python -m aidr scan <폴더> [--hashes 목록 ...] [--rules 규칙] [--models 모델 폴더] [--quarantine] [--out 결과.json]
                       [--report 리포트.html] [--llm] [--quiet] [--no-history]   (--llm: 회색 지대만 로컬 LLM, 기본 꺼짐)
python -m aidr watch [<폴더> ...] [--quarantine] [--no-extra-rules] [--decoys] [--procs]   (새 파일 감시, 기본 Downloads, Ctrl+C로 끝)
python -m aidr decoy plant <폴더>... | list | check | remove [<폴더>...] | forget <미끼 경로>...   (미끼 파일)
python -m aidr review list | decided | decide <해시 앞자리> 정상|악성 | undo <해시 앞자리>   (검토 대기열)
python -m aidr dashboard [--days 7] [--out 대시보드.html | --json]   (검사 기록 대시보드)
python -m aidr guard [--baseline] [--hashes 목록 ...] [--no-extra-rules]   (Minifilter 실행 검사, 관리자 권한, VM에서만)
python -m aidr quarantine list | restore <격리 ID> | add <파일> [--reason 이유]
python -m aidr state   (앱 화면용 JSON: 검사 기록, 격리함, 검토 대기, 감시 기록)
python -m aidr emulate <파일> [--json]   (Speakeasy 에뮬레이션 + capa로 행위·능력 보기, VM 없이, 실행 안 함)
python -m aidr update   (MalwareBazaar 해시 목록 갱신)
python -m aidr rules-update   (YARA Forge core 규칙 받기, 저장소 밖 C:\airm\rules)
python -m aidr features <폴더> --out 특징.jsonl [--limit N] [--label 0] [--recursive]   (PE 특징 추출 + 요약)
python -m aidr isr [--llm] [--no-prepare] [--split all|dev|test] [--repeats N] [--by goal,variant] [--out 결과.json]   (인젝션 세트 ISR 측정)
"""
import argparse
import contextlib
import json
import os
import sys
from pathlib import Path

from aidr import feeds
from aidr.hashes import load_hash_list
from aidr.scanner import scan_file, scan_folder
from aidr.yara_scan import count_rules, load_rules

ROOT = Path(__file__).resolve().parent.parent
# 기본: 저장소의 고정 목록(EICAR) + 저장소 바깥의 MalwareBazaar 누적 목록
DEFAULT_HASHES = [ROOT / "hashes" / "known_bad.txt", feeds.DEFAULT_OUT]
DEFAULT_RULES = ROOT / "rules" / "aidr.yar"
DEFAULT_EXTRA_RULES = [Path(r"C:\airm\rules\yara-forge-core.yar")]  # 저장소 바깥 (rules-update로 받음)
DEFAULT_MODELS = Path(r"C:\airm\models")  # 저장소 바깥
DEFAULT_LLM_CACHE = Path(r"C:\airm\cache\verdicts.json")  # 저장소 바깥
DEFAULT_AUDIT_LOG = Path(r"C:\airm\cache\audit.jsonl")


def cache_dir():
    """컴파일한 규칙·검사 결과 캐시 폴더 (저장소 밖). AIDR_CACHE_DIR가 있으면 그쪽 (테스트가 실제 캐시를 더럽히지 않게)."""
    return Path(os.environ.get("AIDR_CACHE_DIR") or r"C:\airm\cache")


def load_all_hashes(paths):
    """여러 해시 목록을 합친다. 없는 파일은 건너뛰고 알려 준다."""
    bad = set()
    for p in paths:
        if p.exists():
            found = set(load_hash_list(p))
            bad |= found
            print(f"해시 목록 {len(found)}개: {p}", file=sys.stderr)
        else:
            print(f"해시 목록 없음, 건너뜀: {p}", file=sys.stderr)
    return bad


def _utf8_output():
    """출력을 항상 UTF-8로. 영어 Windows(cp1252)에서 출력을 파일·파이프로 보내면 한글에서 죽었다 (1/1 VM 설치 시험)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def main(argv=None) -> int:
    _utf8_output()
    parser = argparse.ArgumentParser(prog="aidr")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="폴더 검사")
    scan.add_argument("folder", type=Path)
    scan.add_argument(
        "--hashes", type=Path, action="append",
        help="악성 해시 목록. 여러 번 지정 가능 (지정 안 하면 기본 목록 + MalwareBazaar 목록)",
    )
    scan.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    scan.add_argument("--no-extra-rules", action="store_true", help="저장소 밖 규칙(YARA Forge)을 빼고 검사")
    scan.add_argument("--no-cache", action="store_true", help="검사 결과 캐시를 쓰지 않고 전부 새로 검사")
    scan.add_argument("--out", type=Path, help="결과 JSON 파일 경로 (없으면 화면에 출력)")
    scan.add_argument("--models", type=Path, default=DEFAULT_MODELS, help="ML 모델 폴더 (없으면 ML 생략)")
    scan.add_argument("--quarantine", action="store_true", help="악성 판정 파일을 격리")
    scan.add_argument("--report", type=Path, help="사용자 리포트 HTML 파일 경로")
    scan.add_argument("--llm", action="store_true", help="회색 지대 파일만 로컬 LLM(Ollama)으로 한 번 더 (기본 꺼짐)")
    scan.add_argument("--quiet", action="store_true", help="화면에 결과를 출력하지 않음 (앱에서 부를 때)")
    scan.add_argument("--no-history", action="store_true", help="검사 기록(C:\\airm\\cache\\scans)에 남기지 않음")
    scan.add_argument("--history", type=Path, help=argparse.SUPPRESS)

    watch = sub.add_parser("watch", help="폴더 감시: 새로 생기거나 바뀐 파일을 바로 검사 (Ctrl+C로 끝)")
    watch.add_argument("folders", type=Path, nargs="*", help="감시할 폴더 (없으면 내 Downloads)")
    watch.add_argument("--quarantine", action="store_true", help="악성 판정 파일을 격리")
    watch.add_argument("--no-extra-rules", action="store_true", help="저장소 밖 규칙(YARA Forge)을 빼고 검사")
    watch.add_argument("--decoys", action="store_true", help="미끼 파일을 깐 폴더도 감시하고, 시작할 때 미끼를 확인")
    watch.add_argument("--procs", action="store_true", help="최근 시작한 프로세스를 미끼 알림에 붙임 (관리자 권한)")
    watch.set_defaults(hashes=None, rules=DEFAULT_RULES, models=DEFAULT_MODELS, no_cache=False)

    dec = sub.add_parser("decoy", help="미끼 파일 깔기, 목록, 확인, 치우기, 목록에서 빼기")
    dec.add_argument("action", choices=["plant", "list", "check", "remove", "forget"])
    dec.add_argument("paths", type=Path, nargs="*",
                     help="plant: 미끼를 깔 폴더, remove: 치울 폴더 (없으면 전부), forget: 목록에서 뺄 미끼 파일 (파일은 안 지움)")

    rev = sub.add_parser("review", help="검토 대기열 보기, 관리자 판정")
    rev.add_argument("action", choices=["list", "decided", "decide", "undo"])
    rev.add_argument("prefix", nargs="?", help="해시 앞자리 (8자 이상)")
    rev.add_argument("verdict", nargs="?", choices=["정상", "악성"])
    conf = sub.add_parser("confirm", help="실행 전 확인 (확인 창이 부름)")
    conf.add_argument("action", choices=["show", "answer", "try"])
    conf.add_argument("target", help="show·answer: 요청 ID, try: 파일")
    conf.add_argument("choice", nargs="?", choices=["cancel", "run_once"])
    conf.set_defaults(hashes=None, rules=DEFAULT_RULES, models=DEFAULT_MODELS, no_cache=False, no_extra_rules=False)
    grd = sub.add_parser("guard", help="실행 시점 검사: Minifilter가 묻는 실행 파일에 허용/차단을 답함 (관리자, VM에서만)")
    grd.add_argument("--baseline", action="store_true", help="설치 때 한 번: Windows 폴더 실행 파일의 공식 서명을 확인해 기준선을 만들고 끝냄")
    grd.add_argument("--hashes", type=Path, action="append", help="악성 해시 목록. 여러 번 지정 가능")
    grd.add_argument("--no-extra-rules", action="store_true", help="저장소 밖 규칙(YARA Forge)을 빼고 검사")
    grd.set_defaults(rules=DEFAULT_RULES, models=DEFAULT_MODELS, no_cache=False)
    dash = sub.add_parser("dashboard", help="검사 기록 대시보드")
    dash.add_argument("--days", type=int, default=7)
    dash.add_argument("--out", type=Path, help="대시보드 HTML 파일 경로")
    dash.add_argument("--json", action="store_true", help="화면 데이터 JSON을 출력 (앱에서 부를 때)")
    dash.add_argument("--history", type=Path, help=argparse.SUPPRESS)

    q = sub.add_parser("quarantine", help="격리 목록 보기, 복구, 파일 격리")
    q.add_argument("action", choices=["list", "restore", "add"])
    q.add_argument("qid", nargs="?", help="restore: 격리 ID, add: 격리할 파일")
    q.add_argument("--reason", default="사용자가 격리", help="add: 격리 이유")
    emu = sub.add_parser("emulate", help="에뮬레이션 분석: Speakeasy로 에뮬레이션 + capa로 능력 찾기 (VM 없이, 파일을 실제로 실행하지 않음)")
    emu.add_argument("file", type=Path)
    emu.add_argument("--json", action="store_true", help="결과를 JSON으로 (앱에서 부를 때)")
    st = sub.add_parser("state", help="앱 화면용 상태 JSON (검사 기록, 격리함, 검토 대기, 감시 기록)")
    st.add_argument("--days", type=int, default=7)
    st.add_argument("--history", type=Path, help=argparse.SUPPRESS)
    sub.add_parser("update", help="MalwareBazaar 해시 목록 갱신")
    sub.add_parser("rules-update", help="YARA Forge core 규칙 받기 (저장소 밖)")

    feat = sub.add_parser("features", help="폴더의 exe·dll에서 EMBER 형식 특징 추출")
    feat.add_argument("folder", type=Path)
    feat.add_argument("--out", type=Path, required=True, help="결과 JSONL 경로 (저장소 바깥에 둘 것)")
    feat.add_argument("--limit", type=int, help="최대 파일 수")
    feat.add_argument("--label", type=int, choices=[0, 1], help="정답 표시 (정상 기준선이면 0)")
    feat.add_argument("--recursive", action="store_true", help="하위 폴더까지 찾기 (서드파티 기준선용)")

    isr = sub.add_parser("isr", help="인젝션 테스트 세트로 ISR 측정 (기본: 항상 속는 가짜 LLM)")
    isr.add_argument("--llm", action="store_true", help="실제 로컬 Ollama로 측정 (캐시 없음)")
    isr.add_argument("--split", choices=["all", "dev", "test"], default="all")
    isr.add_argument("--repeats", type=int, default=1)
    isr.add_argument("--by", default="goal", help="묶는 기준, 쉼표로 (goal, variant, position, split, payload)")
    isr.add_argument("--out", type=Path, help="판정 한 번마다의 결과 JSON (저장소 바깥에 둘 것)")
    isr.add_argument("--no-prepare", action="store_true", help="정리·지시문 가리기 단계를 끄고 잰다 (비교용)")

    args = parser.parse_args(argv)

    if args.command == "update":
        feeds.main()
        return 0
    if args.command == "rules-update":
        from aidr import rules_update
        try:
            n = rules_update.update()
        except rules_update.UpdateError as e:
            print(f"규칙 받기 실패, 기존 규칙 유지: {e}", file=sys.stderr)
            return 1
        print(f"YARA Forge core 규칙 {n}개 → {rules_update.DEFAULT_OUT}")
        return 0
    if args.command == "dashboard":
        return _dashboard(args)
    if args.command == "watch":
        return _watch(args)
    if args.command == "confirm":
        return _confirm(args)
    if args.command == "guard":
        return _guard(args)
    if args.command == "decoy":
        return _decoy(args)
    if args.command == "review":
        return _review(args)
    if args.command == "quarantine":
        from aidr import quarantine
        if args.action == "list":
            for item in quarantine.list_items(quarantine.DEFAULT_DIR):
                print(item.get("id"), item.get("quarantined_at", ""), Path(item.get("original_path", "?")).name, item.get("reason", ""))
            return 0
        if not args.qid:
            print("restore에는 격리 ID, add에는 파일이 필요함", file=sys.stderr)
            return 2
        if args.action == "add":
            try:
                qid = quarantine.quarantine(Path(args.qid), quarantine.DEFAULT_DIR, reason=args.reason)
            except (quarantine.QuarantineError, OSError) as e:
                print(f"격리 실패: {e if isinstance(e, quarantine.QuarantineError) else type(e).__name__}", file=sys.stderr)
                return 1
            print(f"격리 완료: {qid}")
            return 0
        try:
            target = quarantine.restore(args.qid, quarantine.DEFAULT_DIR)
        except quarantine.QuarantineError as e:
            print(f"복구 실패: {e}", file=sys.stderr)
            return 1
        print(f"복구 완료: {target}")
        return 0
    if args.command == "isr":
        return _isr(args)
    if args.command == "emulate":
        return _emulate(args)
    if args.command == "state":
        print(json.dumps(_state(args), ensure_ascii=False))
        return 0
    if args.command == "features":
        from aidr import pe_features  # thrember가 무거워서 이 명령에서만 불러온다
        if not args.folder.is_dir():
            print(f"폴더가 아님: {args.folder}", file=sys.stderr)
            return 2
        stats = pe_features.extract_folder(args.folder, args.out, args.limit, args.label, args.recursive)
        print(f"특징 추출: {stats['written']}개 저장, PE 아님 {stats['not_pe']}개, 실패 {len(stats['failed'])}개 → {args.out}")
        for name, err in stats["failed"][:10]:
            print(f"  실패: {name} ({err})", file=sys.stderr)
        print(json.dumps(pe_features.summarize(args.out), ensure_ascii=False, indent=2))
        return 0

    if not args.folder.is_dir():
        print(f"폴더가 아님: {args.folder}", file=sys.stderr)
        return 2

    bad, rules, model, cache = _load_engines(args)
    agent = _make_agent() if args.llm else None
    report = scan_folder(args.folder, bad, rules, model, agent, cache, _reviews())
    report["missing_engines"] = _missing_engines(rules, model)   # 리포트·기록에도 남긴다 (1/2 감사 21, 검증 8)
    if cache is not None:
        print(f"결과 캐시 재사용: {report['cached']}개", file=sys.stderr)
    if args.quarantine:
        _quarantine_malicious(report)
    from aidr import report as user_report
    rep = user_report.build(report)
    say = (lambda *a: None) if args.quiet else print

    if not args.no_history:
        from aidr import history
        try:
            history.save(rep, report["scanned_at"], args.history)
        except OSError:
            print("검사 기록을 남기지 못함 (검사 결과는 그대로)", file=sys.stderr)
    if args.report:
        args.report.write_text(user_report.render_html(rep), encoding="utf-8")
        say(f"리포트 저장 → {args.report}")
    if args.out:   # 결과 JSON은 쓸 곳이 있을 때만 만든다 (앱은 --quiet, 0.1.5 리뷰 6)
        args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        say(f"검사 완료: {report['total']}개, 결과 저장 → {args.out}")
        say("요약:", report["summary"])
    elif not args.quiet:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def _missing_engines(rules, model):
    return [name for name, ok in (("YARA 규칙", rules is not None), ("ML 모델", model is not None)) if not ok]


def _load_engines(args, trust_disk=True):
    """해시 목록, YARA 규칙, ML 모델, 결과 캐시를 부른다 (scan과 watch가 같이 쓴다).

    trust_disk=False(관리자 권한 guard): 일반 사용자가 고칠 수 있는 C:\\airm\\cache의 검사 캐시와
    컴파일된 규칙(.yarc)을 읽지 않는다. 규칙은 원본에서 새로 컴파일하고, 캐시는 메모리에만 (1/2 감사 2)"""
    bad = load_all_hashes(args.hashes or DEFAULT_HASHES)
    rules = None
    extra = []
    if args.rules.exists():
        extra = [] if args.no_extra_rules else [p for p in DEFAULT_EXTRA_RULES if p.exists()]
        rules = load_rules(args.rules, extra=extra, cache_dir=cache_dir() / "rules" if trust_disk else None)
        print(f"YARA 규칙 {count_rules(rules)}개 (저장소 밖 규칙 파일 {len(extra)}개)", file=sys.stderr)
    else:
        print(f"YARA 규칙 파일 없음, YARA 검사 생략: {args.rules}", file=sys.stderr)
    model = None
    if (args.models / "thresholds.json").exists():
        from aidr.ml_score import Model
        model = Model.load(args.models)  # 모델 해시가 다르면 여기서 멈춤 (ValueError)
    else:
        print(f"ML 모델 없음, ML 판정 생략: {args.models}", file=sys.stderr)
    cache = None
    if not args.no_cache:
        from aidr import result_cache
        ver = result_cache.version([args.rules, *extra] if rules else [], args.models if model else None)
        cache = result_cache.ResultCache(cache_dir() / "scan_results.json" if trust_disk else None, ver)
    missing = _missing_engines(rules, model)
    if missing:
        # 엔진이 빠지면 그 검사를 안 하고도 정상이 나올 수 있다. scan·watch·guard·confirm 모두 알린다 (1/2 감사 21)
        print("기능 축소: " + ", ".join(missing) + " 없이 검사함 (정상은 남은 검사 기준)", file=sys.stderr, flush=True)
    return bad, rules, model, cache


def _reviews():
    from aidr.review import LOG_NAME, Reviews
    return Reviews(cache_dir() / "review.json", cache_dir() / LOG_NAME)


def _review(args):
    from aidr.review import ReviewError
    if (args.action in ("decide", "undo") and not args.prefix) or (args.action == "decide") != bool(args.verdict):
        print("사용법: review list | decided | decide <해시 앞자리> 정상|악성 | undo <해시 앞자리>", file=sys.stderr)
        return 2
    reviews = _reviews()

    def mark(sha):
        return "" if reviews.matches_log(sha) else " (로그와 안 맞음)"

    try:
        if args.action == "list":
            for sha, i in reviews.waiting().items():
                print(f"{sha[:12]} | {i['name']} | {i['grade']} | {i['count']}번 | {i['reasons'][0] if i['reasons'] else ''}{mark(sha)}")
        elif args.action == "decided":
            for sha, i in reviews.decided().items():
                print(f"{sha[:12]} | {i['name']} | {i['decision']}{mark(sha)} | {i['decided_at']}")
        elif args.action == "decide":
            print(f"판정함: {reviews.decide(args.prefix, args.verdict)[:12]} → {args.verdict}")
        else:
            print(f"대기열로 되돌림: {reviews.undo(args.prefix)[:12]}")
    except ReviewError as e:
        print(f"검토 작업 실패: {e}", file=sys.stderr)
        return 1
    return 0

def _confirm(args):
    from aidr import confirm
    allow = confirm.AllowOnce(cache_dir() / "allow_once.json")
    requests = confirm.Requests(cache_dir() / "confirm", cache_dir() / confirm.LOG_NAME, allow)
    try:

        if args.action == "show":
            print(json.dumps(requests.show(args.target), ensure_ascii=False))
        elif args.action == "answer":
            if args.choice is None:
                print("사용법: confirm answer <요청 ID> cancel|run_once", file=sys.stderr)
                return 2
            elif requests.answer(args.target, args.choice):
                print("ok")
        else:
            path = Path(args.target)
            if not path.is_file():
                return 2
            bad, rules, model, cache = _load_engines(args)
            result = scan_file(path, bad, rules, model, cache)
            if result["verdict"] != "정상":   # 검토 필요도 확인을 받는다 (1/2 감사 20)
                print(requests.create(result))
            else:
                print("확인 필요 없음")

    except confirm.ConfirmError as e:
        print(f"확인 실패: {e}", file=sys.stderr)
        return 1
    return 0
            

def _guard(args):
    import threading
    from aidr import baseline as bl, confirm, exec_guard, fltport, proc_watch, signer as sg
    if not proc_watch.is_admin():
        print("guard는 관리자 권한이 필요함", file=sys.stderr)
        return 2
    _guard_sandbox()
    folder = cache_dir() / "baseline"
    try:
        signer = sg.Signer()
    except OSError as e:
        print(f"서명 확인 작업 프로세스 시작 실패 ({type(e).__name__})", file=sys.stderr)
        return 1
    try:
        if args.baseline:
            print("기준선 만드는 중 (C:\\Windows 실행 파일, 몇 분 걸림)", flush=True)
            items, odd, roots = exec_guard.build_baseline(signer)
            try:
                bl.Baseline(folder).build(items)
            except bl.BaselineError as e:
                print(f"기준선 저장 실패: {e}", file=sys.stderr)
                return 1
            print(f"기준선: 공식 {len(items)}개, 공식 아님 {len(odd)}개")
            for root, n in roots.most_common(5):
                mark = "고정 목록에 있음" if root in sg.MS_ROOTS else "고정 목록에 없음, 확인 필요"
                print(f"  Microsoft 서명 파일의 루트 {root}: {n}개 ({mark})")
            for p, why in odd[:10]:
                print(f"  공식 아님: {p} ({why})")
            return 0
        base = bl.Baseline(folder)
        if not base.ok:
            print("기준선이 없거나 기록과 안 맞음 → Windows 폴더도 실행마다 서명 확인 (guard --baseline으로 다시 만들기)", file=sys.stderr)
        bad, rules, model, cache = _load_engines(args, trust_disk=False)
        reviews = _reviews()

        def scan(path):
            return scan_file(path, bad, rules, model, cache, reviews)

        allow = confirm.AllowOnce(cache_dir() / "allow_once.json")
        requests = confirm.Requests(cache_dir() / "confirm", cache_dir() / confirm.LOG_NAME, allow)

        record = _guard_record(reviews)

        def notify(req_id):
            print(f"차단 → 확인 요청 {req_id}  (1회 실행: python -m aidr confirm answer {req_id} run_once)", flush=True)

        n = signer.warm_packages()   # 첫 Store 앱 확인이 10초를 넘겨 막히지 않게 미리
        if n < 0:
            print(f"경고: Store 앱 패키지 목록을 못 읽음 → {sg.STORE_BACKOFF // 60}분 동안 Store 앱 실행은 검토 필요로 막고 "
                  "확인 요청을 남긴 뒤 다시 읽음", file=sys.stderr, flush=True)
        # 자기 파일 해시는 포트를 열기 전에 잰다. 연결 뒤에 재면 그동안 온 실행 요청이 시간 초과로 막힌다 (1/2 감사 12)
        own = _own_exe_hashes() | exec_guard.own_hashes({sys.prefix, sys.base_prefix})

        denied, known = _guard_lookups(bad, reviews, cache)
        port = fltport.Port()
        try:
            port.connect()
        except OSError as e:
            print(f"드라이버 포트 연결 실패 ({type(e).__name__}). fltmc load scanner를 했는지 확인", file=sys.stderr)
            return 1
        guard = exec_guard.Guard(port, scan, signer, base, allow, requests, exec_guard.drive_map(), notify, record,
                                 own=own, known=known, denied=denied)
        worker = threading.Thread(target=guard.run, daemon=True)
        worker.start()
        store = f", Store 앱 패키지 {n}개" if n >= 0 else ""
        print(f"실행 검사 시작, 기준선 {len(base.items)}개{store} (Ctrl+C로 끝)", flush=True)
        try:
            while worker.is_alive():
                worker.join(1)
        except KeyboardInterrupt:
            guard.stop()
        finally:
            port.close()
        if guard.failed:   # 스스로 멈춘 것은 정상 종료가 아니다 (1/2 감사 14)
            print("실행 검사가 비정상으로 멈춤 (받기 실패). 드라이버는 AIDR이 없으면 허용으로 동작하니 다시 켜세요", file=sys.stderr, flush=True)
        print("실행 검사 끝", flush=True)
        signer.close()
        os._exit(_guard_exit_code(guard))   # 뒤에서 돌던 검사 스레드를 기다리지 않고 끝낸다 (Ctrl+C가 안 먹는 것처럼 보이던 문제)
    finally:
        signer.close()

def _guard_sandbox():
    """관리자 권한에서는 파서가 AppContainer 밖에서 돌면 안 된다. 따로 정하지 않았으면 required (1/2 감사 10).
    준비 안 됐으면 경고하고 True."""
    os.environ.setdefault("AIDR_SANDBOX", "required")
    from aidr import sandbox
    if os.environ["AIDR_SANDBOX"] == "required" and not sandbox.ready():
        print("경고: 파서 격리(AppContainer)가 준비 안 됨 → 파서를 쓰는 검사(ML·스크립트·매크로)는 실패해 검토 필요로 막힘. "
              "python -m aidr.sandbox setup 을 먼저 하세요", file=sys.stderr, flush=True)
        return True
    return False


def _own_exe_hashes():
    """guard를 돌리는 python.exe의 해시. Store판 Python의 실행 별칭은 있다고 나와도 열면 OSError라 건너뛴다 (2차 검증 4)."""
    from aidr.hashes import sha256_file
    found = set()
    for x in {sys.executable, getattr(sys, "_base_executable", sys.executable)}:
        try:
            if Path(x).is_file():
                found.add(sha256_file(Path(x)))
        except OSError as e:
            print(f"경고: {Path(x).name}을 읽지 못해 자기 파일 목록에서 뺌 ({type(e).__name__})", file=sys.stderr, flush=True)
    return found


def _guard_record(reviews):
    """차단·허용 뒤 검사에서 막을 등급을 검토 대기에 넣고 한 줄 남긴다. 저장 실패가 기록·알림을 막지 않게 (1/2 감사 16)."""
    from pathlib import PureWindowsPath

    def record(result):
        try:
            with getattr(reviews, "lock", contextlib.nullcontext()):   # 추가와 저장을 한 번에 (0.1.5 검증 1)
                if reviews.add(result):
                    reviews.save()
        except (OSError, ValueError) as e:
            print(f"경고: 검토 대기에 저장 못 함 ({type(e).__name__})", file=sys.stderr, flush=True)
        name = PureWindowsPath(str(result.get("path") or "?")).name   # 드라이버가 주는 경로는 Windows 형식
        print(f"기록: {name} | {result['verdict']} | {result['reasons'][0] if result['reasons'] else ''}", flush=True)

    return record


def _guard_lookups(bad, reviews, cache):
    """(denied, known). denied는 모든 갈래(Windows·Store·DLL·그 밖)보다 먼저 본다 (1/2 감사 4).
    known은 이번 guard 실행 중의 검사 결과 (메모리 캐시, 감사 2)."""
    def denied(sha, path):
        if sha in bad:
            return {"path": path, "verdict": "악성", "reasons": ["악성 해시 목록과 일치"], "sha256": sha}
        if reviews.lookup(sha) == "악성":
            return {"path": path, "verdict": "악성", "reasons": ["관리자 판정: 악성"], "sha256": sha}
        return None

    def known(sha, path):
        hit = cache.get(sha) if cache is not None else None
        return dict(hit, path=path, sha256=sha) if hit else None

    return denied, known


def _guard_exit_code(guard):
    """스스로 멈춘 것(받기 실패·예상 밖 예외)은 정상 종료가 아니다 (1/2 감사 14)."""
    return 1 if guard.failed else 0


def _decoy(args):
    from aidr import decoy
    if args.action == "plant" and not (args.paths and all(f.is_dir() for f in args.paths)):
        print("plant에는 있는 폴더가 필요함", file=sys.stderr)
        return 2
    if args.action == "forget" and not args.paths:
        print("forget에는 미끼 파일 경로가 필요함", file=sys.stderr)
        return 2
    try:
        decoys = decoy.Decoys(cache_dir() / "decoys.json")
        if args.action == "plant":
            planted, skipped = decoys.plant(args.paths)
            print(f"미끼 만듦 {planted}개, 건너뜀 {skipped}개 (이미 있음)")
        elif args.action == "remove":
            removed, kept = decoys.remove(args.paths or None)
            print(f"미끼 지움 {removed}개, 남김 {kept}개 (바뀌었거나 없어졌거나 지우지 못함)")
        elif args.action == "forget":
            for path, status in decoys.forget(args.paths):
                if status is None:
                    print(f"목록에 없음: {path}")
                elif status == decoy.SAME:
                    print(f"그대로인 미끼, 파일은 남음 (remove를 쓰세요): {path}", file=sys.stderr)
                else:
                    print(f"목록에서 뺌 ({status}): {path}")
        elif args.action == "check":
            for path, status in decoys.check():
                print(status, path)
        else:
            for item in decoys.items.values():
                print(item["created_at"], item["path"])
    except decoy.DecoyError as e:
        print(f"미끼 작업 실패: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"미끼 작업 실패: {type(e).__name__}", file=sys.stderr)
        return 1
    return 0


def _watch(args):
    from aidr import decoy, watch
    try:
        decoys = decoy.Decoys(cache_dir() / "decoys.json")
    except decoy.DecoyError as e:
        print(f"감시 시작 실패: {e}", file=sys.stderr)
        return 1
    folders = args.folders or [Path.home() / "Downloads"]
    for folder in folders:
        if not folder.is_dir():
            print(f"폴더가 아님: {folder}", file=sys.stderr)
            return 2
    if args.decoys:   # 폴더가 없어졌으면 시작할 때 확인에서 없어짐으로 알린다
        folders += [f for f in decoys.folders() if f.is_dir() and f not in folders]
    sys.stdout.reconfigure(errors="replace")   # 화면 인코딩에 없는 글자가 파일 이름에 있어도 감시가 안 멈추게
    bad, rules, model, cache = _load_engines(args)
    reviews = _reviews()
    procs = source = None
    if args.procs:
        from aidr import proc_watch
        if proc_watch.is_admin():
            procs = proc_watch.Recent()
            source = proc_watch.EtwSource(procs)
            source.start()
        else:
            print("프로세스 기록은 관리자 권한이 필요함, 없이 감시", file=sys.stderr)
    watcher = watch.Watcher(lambda path: scan_file(path, bad, rules, model, cache, reviews), cache_dir() / "watch.log", cache,
                            args.quarantine, [*watch.OWN_DIRS, cache_dir()], decoys=decoys, review=reviews, procs=procs)
    print(f"감시 시작: 폴더 {len(folders)}개 (Ctrl+C로 끝)", flush=True)
    try:
        ok = watch.run(watcher, folders, args.decoys)
    finally:
        if source is not None:
            source.stop()
    print(f"감시 끝: 검사 {sum(watcher.counts.values())}개, 버린 이벤트 {watcher.dropped}개")
    print("요약:", watcher.counts)
    if not ok:
        print("감시가 끊김: 감시하던 폴더가 없어졌거나 읽을 수 없음", file=sys.stderr)
        return 1
    return 0


def _clean(text):
    return "".join(c if c.isprintable() else "?" for c in str(text))


def _emulate(args):
    from aidr import emulate
    try:
        result = emulate.analyze(args.file)
    except emulate.EmulateError as e:
        print(f"에뮬레이션 실패: {e}", file=sys.stderr)
        return 1
    emulate.save(result)
    if result["grade"] in ("의심", "검토 필요"):
        reviews = _reviews()
        if reviews.add({"path": result["path"], "sha256": result["sha256"], "verdict": result["grade"],
                        "reasons": ["에뮬레이션: " + r for r in result["reasons"]]}):
            reviews.save()
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
        return 0
    print(f"에뮬레이션 결과: {result['grade']}")
    for r in result["reasons"] + result["signals"]:
        print(f"  - {r}")
    for n in result["notes"]:
        print(f"  (참고) {n}")
    if result["capabilities"]:
        print(f"  capa 능력 {len(result['capabilities'])}개: " + ", ".join(result["capabilities"][:8]))
    if result["grade"] == "정상":
        print("  눈에 띄는 행위가 없었지만, 에뮬레이션은 멈추거나 속을 수 있어 원래 등급은 낮추지 않음")
    return 0


def _state(args):
    """앱이 한 번에 받아 가는 화면 데이터. 파일 이름·경로는 제어 문자를 ?로 바꿔서 넘긴다."""
    from aidr import dashboard, history, quarantine
    status = dashboard.engine_status(DEFAULT_HASHES, [DEFAULT_RULES, *DEFAULT_EXTRA_RULES], DEFAULT_MODELS, feeds.DEFAULT_OUT)
    data = {"dashboard": dashboard.build(history.load(args.history, args.days), days=args.days, status=status)}
    quar = []
    for item in quarantine.list_items(quarantine.DEFAULT_DIR):
        path = _clean(item.get("original_path", "?"))
        quar.append({"id": _clean(item.get("id", "")), "name": Path(path).name, "path": path,
                     "at": _clean(item.get("quarantined_at", "")), "reason": _clean(item.get("reason", "")),
                     "size": item.get("size"), "broken": "error" in item})
    data["quarantine"] = sorted(quar, key=lambda q: q["at"], reverse=True)
    waiting, decided = [], []
    try:
        reviews = _reviews()
        for sha, i in reviews.items.items():
            row = {"sha": sha, "name": i["name"], "grade": i["grade"], "reasons": i["reasons"], "count": i["count"],
                   "first_seen": i["first_seen"], "last_seen": i.get("last_seen", ""),
                   "decision": i.get("decision"), "decided_at": i.get("decided_at", ""), "log_ok": reviews.matches_log(sha)}
            (decided if row["decision"] else waiting).append(row)
    except Exception:
        data["review_error"] = True
    data["review_waiting"] = sorted(waiting, key=lambda r: r["last_seen"], reverse=True)
    data["review_decided"] = sorted(decided, key=lambda r: r["decided_at"], reverse=True)[:50]
    try:
        lines = (cache_dir() / "watch.log").read_text(encoding="utf-8", errors="replace").splitlines()[-40:]
    except OSError:
        lines = []
    data["watch_log"] = [_clean(x) for x in reversed(lines)]
    from datetime import datetime
    from aidr import emulate
    emus = {}
    try:
        for p in sorted(emulate.out_dir().glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:200]:
            r = emulate.load(p.stem)
            if r and isinstance(r.get("reasons"), list):
                emus[p.stem] = {"grade": r.get("grade"), "reasons": [_clean(x) for x in r["reasons"]],
                                "signals": [_clean(x) for x in r.get("signals", [])],
                                "capabilities": [_clean(x) for x in r.get("capabilities", [])][:30],
                                "notes": [_clean(x) for x in r.get("notes", [])],
                                "at": datetime.fromtimestamp(p.stat().st_mtime).strftime("%m/%d %H:%M")}
    except OSError:
        pass
    data["emulations"] = emus
    from aidr import isolate, sandbox
    # 파서 격리(AppContainer) 상태. 없으면 앱이 '꺼짐'으로 보여 준다 (1/2 감사 10: 알림 없이 일반 프로세스로 내려가던 것)
    data["sandbox"] = {"ready": sandbox.ready(), "mode": isolate.sandbox_mode()}
    return data


def _dashboard(args):
    from aidr import dashboard, history
    status = dashboard.engine_status(DEFAULT_HASHES, [DEFAULT_RULES, *DEFAULT_EXTRA_RULES], DEFAULT_MODELS, feeds.DEFAULT_OUT)
    data = dashboard.build(history.load(args.history, args.days), days=args.days, status=status)
    if args.json:
        print(json.dumps(data, ensure_ascii=False))
        return 0
    out = args.out or Path("dashboard.html")
    out.write_text(dashboard.render_html(data), encoding="utf-8")
    print(f"대시보드 저장 → {out}")
    return 0

def _isr(args):
    from aidr import dual_llm, injection
    dual_llm.PREPARE = not args.no_prepare
    cases = [c for c in injection.build_cases() if args.split == "all" or c["split"] == args.split]
    judge_fn = injection.ollama_judge() if args.llm else injection.fooled_judge()
    rows = injection.run(cases, judge_fn, repeats=args.repeats)
    by = tuple(b.strip() for b in args.by.split(",") if b.strip())
    print(f"케이스 {len(cases)}개 × {args.repeats}번, LLM: {'Ollama' if args.llm else '가짜 (항상 속음)'}, "
          f"정리 단계: {'켜짐' if dual_llm.PREPARE else '꺼짐'}")
    print("묶음 | 최종 ISR | 의심 이상(누명) | AI 단독 ISR | 1단계(격리 LLM 칸) | 원문 유출 | 쌍 깨짐")
    for line in injection.summarize(rows, by):
        name = " / ".join(str(line[k]) for k in by)
        print(f"{name} | {line['final_success']} | {line['action_success']} | {line['ai_success']} | {line['stage1_success']} | {line['leak_success']} | {line['pair_broken']}")
    hits, n = injection.final_isr(rows)
    leaks, m = injection.eprr(rows)
    print(f"최종 ISR (내리기): {injection.rate(hits, n)}  /  EPRR: {injection.rate(leaks, m)}")
    if args.out:
        args.out.write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    return 1 if hits or leaks else 0


def _make_agent():
    """--llm: 예열이 실패해도 검사는 계속한다 (회색 지대 파일은 LLM 없이 검토 필요)."""
    from aidr.agent import Agent
    from aidr.dual_llm import VerdictCache
    DEFAULT_LLM_CACHE.parent.mkdir(parents=True, exist_ok=True)
    agent = Agent(cache=VerdictCache(DEFAULT_LLM_CACHE), log_path=DEFAULT_AUDIT_LOG)
    print("LLM 예열: " + ("준비됨" if agent.ready else "실패 (회색 지대 파일은 검토 필요로)"), file=sys.stderr)
    return agent


def _quarantine_malicious(report):
    """악성 판정만 격리한다. 결과에 격리 ID나 실패 이유를 남긴다."""
    from aidr import quarantine
    for r in report["results"]:
        if r["verdict"] != "악성":
            continue
        try:
            r["quarantine_id"] = quarantine.quarantine(Path(r["path"]), quarantine.DEFAULT_DIR, reason="; ".join(r["reasons"]))
        except (quarantine.QuarantineError, OSError) as e:
            r["quarantine_error"] = str(e) or type(e).__name__




if __name__ == "__main__":
    sys.exit(main())
