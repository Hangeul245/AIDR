"""명령줄 실행
python -m aidr scan <폴더> [--hashes 목록 ...] [--rules 규칙] [--models 모델 폴더] [--quarantine] [--out 결과.json]
                       [--report 리포트.html] [--llm] [--quiet] [--no-history]   (--llm: 회색 지대만 로컬 LLM, 기본 꺼짐)
python -m aidr dashboard [--days 7] [--out 대시보드.html | --json | --build-ui ui/dist]   (검사 기록 대시보드)
python -m aidr quarantine list | restore <격리 ID>
python -m aidr update   (MalwareBazaar 해시 목록 갱신)
python -m aidr rules-update   (YARA Forge core 규칙 받기, 저장소 밖 C:\airm\rules)
python -m aidr features <폴더> --out 특징.jsonl [--limit N] [--label 0] [--recursive]   (PE 특징 추출 + 요약)
python -m aidr isr [--llm] [--no-prepare] [--split all|dev|test] [--repeats N] [--by goal,variant] [--out 결과.json]   (인젝션 세트 ISR 측정)
"""
import argparse
import json
import os
import sys
from pathlib import Path

from aidr import feeds
from aidr.hashes import load_hash_list
from aidr.scanner import scan_folder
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


def main(argv=None) -> int:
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

    dash = sub.add_parser("dashboard", help="검사 기록 대시보드")
    dash.add_argument("--days", type=int, default=7)
    dash.add_argument("--out", type=Path, help="대시보드 HTML 파일 경로")
    dash.add_argument("--json", action="store_true", help="화면 데이터 JSON을 출력 (앱에서 부를 때)")
    dash.add_argument("--build-ui", type=Path, help="Tauri 화면 파일(index.html, app.js)을 만들 폴더")
    dash.add_argument("--history", type=Path, help=argparse.SUPPRESS)

    q = sub.add_parser("quarantine", help="격리 목록 보기, 복구")
    q.add_argument("action", choices=["list", "restore"])
    q.add_argument("qid", nargs="?", help="restore할 격리 ID")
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
    if args.command == "quarantine":
        from aidr import quarantine
        if args.action == "list":
            for item in quarantine.list_items():
                print(item.get("id"), item.get("quarantined_at", ""), Path(item.get("original_path", "?")).name, item.get("reason", ""))
            return 0
        if not args.qid:
            print("restore에는 격리 ID가 필요함", file=sys.stderr)
            return 2
        try:
            target = quarantine.restore(args.qid)
        except quarantine.QuarantineError as e:
            print(f"복구 실패: {e}", file=sys.stderr)
            return 1
        print(f"복구 완료: {target}")
        return 0
    if args.command == "isr":
        return _isr(args)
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

    bad = load_all_hashes(args.hashes or DEFAULT_HASHES)
    rules = None
    extra = []
    if args.rules.exists():
        extra = [] if args.no_extra_rules else [p for p in DEFAULT_EXTRA_RULES if p.exists()]
        rules = load_rules(args.rules, extra=extra, cache_dir=cache_dir() / "rules")
        print(f"YARA 규칙 {count_rules(rules)}개 (저장소 밖 규칙 파일 {len(extra)}개)", file=sys.stderr)
    else:
        print(f"YARA 규칙 파일 없음, YARA 검사 생략: {args.rules}", file=sys.stderr)
    model = None
    if (args.models / "thresholds.json").exists():
        from aidr.ml_score import Model
        model = Model.load(args.models)  # 모델 해시가 다르면 여기서 멈춤 (ValueError)
    else:
        print(f"ML 모델 없음, ML 판정 생략: {args.models}", file=sys.stderr)
    agent = _make_agent() if args.llm else None
    cache = None
    if not args.no_cache:
        from aidr import result_cache
        ver = result_cache.version([args.rules, *extra] if rules else [], args.models if model else None)
        cache = result_cache.ResultCache(cache_dir() / "scan_results.json", ver)
    report = scan_folder(args.folder, bad, rules, model, agent, cache)
    if cache is not None:
        print(f"결과 캐시 재사용: {report['cached']}개", file=sys.stderr)
    if args.quarantine:
        _quarantine_malicious(report)
    text = json.dumps(report, ensure_ascii=False, indent=2)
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
    if args.out:
        args.out.write_text(text, encoding="utf-8")
        say(f"검사 완료: {report['total']}개, 결과 저장 → {args.out}")
        say("요약:", report["summary"])
    else:
        say(text)
    return 0


def _dashboard(args):
    from aidr import dashboard, history
    if args.build_ui:
        print(f"화면 파일 → {dashboard.build_ui(args.build_ui)}")
        return 0
    status = dashboard.engine_status(DEFAULT_HASHES, [DEFAULT_RULES, *DEFAULT_EXTRA_RULES], DEFAULT_MODELS, feeds.DEFAULT_OUT)
    data = dashboard.build(history.load(args.history), days=args.days, status=status)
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
