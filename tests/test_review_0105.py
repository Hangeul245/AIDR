"""0.1.5: 1/2 코드 리뷰(성능·정리)에서 고친 것."""
import json
import os
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from aidr import audit_log, dashboard, exec_guard as g, history, quarantine

ROOT = Path(__file__).resolve().parent.parent


# 버그: 앱 검사 화면의 '기능 축소'가 나오려면 latest에 missing_engines가 있어야 한다
def test_dashboard_latest_has_missing_engines():
    rec = {"scanned_at_iso": "2027-01-02T00:00:00+00:00", "scanned_at": "2027-01-02 09:00", "root": "C:\\x",
           "summary": {}, "items": [], "missing_engines": ["ML 모델"]}
    assert dashboard.build([rec], days=7)["latest"]["missing_engines"] == ["ML 모델"]
    del rec["missing_engines"]
    assert dashboard.build([rec], days=7)["latest"]["missing_engines"] == []


# 1: 격리 XOR은 결과가 같고 (이미 격리한 파일 복구), 빠르다
def test_xor_same_as_before():
    data = bytes(range(256)) * 4 + os.urandom(4096)
    assert quarantine._xor(data) == bytes(b ^ quarantine.KEY for b in data)
    assert quarantine._xor(quarantine._xor(data)) == data


def test_xor_is_fast():
    data = b"x" * (48 * 1024 * 1024)
    t = time.time()
    quarantine._xor(data)
    assert time.time() - t < 0.5   # 표로 바꾸면 수십 ms, 바이트마다 파이썬 반복이면 48MB에 몇 초


# 2: 뒤에서 도는 전체 검사가 허용권 확인을 막지 않는다
def test_allow_check_not_blocked_by_running_scan():
    from test_exec_guard import Allow, Baseline, DEVICES, Port, Requests, Signer, sha
    started, release = threading.Event(), threading.Event()

    def scan(p):
        started.set()
        release.wait(5)
        return {"path": str(p), "verdict": "정상", "reasons": [], "sha256": sha(p)}

    denied = lambda s, p: {"path": p, "verdict": "악성", "reasons": ["x"], "sha256": s} if p.endswith("bad.exe") else None
    guard = g.Guard(Port(), scan, Signer({}), Baseline(), Allow({"sha-bad.exe"}), Requests(), DEVICES,
                    print, print, sha256=sha, denied=denied)
    t = threading.Thread(target=lambda: guard.judge("C:\\Users\\u\\slow.exe"), daemon=True)
    t.start()
    assert started.wait(2)                       # 서명 없는 파일의 전체 검사가 도는 중
    t0 = time.time()
    ok, r = guard.judge("C:\\Users\\u\\bad.exe")   # 1회 실행 허용권이 있는 파일
    assert ok is True and time.time() - t0 < 1.0
    release.set()
    t.join(5)


# 4: numpy는 ML 점수를 낼 때만 불러온다 (state·격리·검토 명령이 가벼워지게)
def test_ml_score_import_does_not_load_numpy():
    code = "import sys, aidr.ml_score; print('numpy' in sys.modules)"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=ROOT)
    assert out.stdout.strip() == "False"


# 4: 규칙 수는 rules-update가 적어 둔 개수를 쓴다
def test_rule_count_from_meta(tmp_path):
    rules = tmp_path / "forge.yar"
    rules.write_text("rule a { condition: true }\n", encoding="utf-8")
    rules.with_suffix(".json").write_text(json.dumps({"rules": 4321}), encoding="utf-8")
    assert dashboard.engine_status([], [rules], tmp_path)["rules"] == 4321
    rules.with_suffix(".json").write_text("깨짐", encoding="utf-8")
    assert dashboard.engine_status([], [rules], tmp_path)["rules"] == 1   # 못 읽으면 전처럼 센다


# 5: 기간이 지난 기록은 열지 않는다 (마지막 기록은 남긴다)
def test_history_load_filters_by_name(tmp_path):
    now = datetime.now(timezone.utc)

    def put(days_ago):
        t = now - timedelta(days=days_ago)
        history.save({"items": [], "summary": {}, "root": "x", "total": 0}, t.isoformat(), tmp_path)

    put(30); put(20); put(1)
    assert len(history.load(tmp_path)) == 3
    assert len(history.load(tmp_path, days=7)) == 1
    only_old = tmp_path / "old"
    only_old.mkdir()
    history.save({"items": [], "summary": {}, "root": "x", "total": 0}, (now - timedelta(days=40)).isoformat(), only_old)
    assert len(history.load(only_old, days=7)) == 1   # 마지막 검사는 오래됐어도 화면에 필요


# 6: --quiet이고 --out이 없으면 결과 JSON을 만들지 않는다
def test_quiet_scan_skips_result_json(tmp_path, monkeypatch, capsys):
    from aidr import __main__ as m
    target = tmp_path / "t"
    target.mkdir()
    (target / "a.txt").write_text("x", encoding="utf-8")
    empty = tmp_path / "h.txt"
    empty.write_text("", encoding="utf-8")
    calls = []
    real = m.json.dumps
    monkeypatch.setattr(m.json, "dumps", lambda *a, **kw: calls.append(kw.get("indent")) or real(*a, **kw))
    assert m.main(["scan", str(target), "--hashes", str(empty), "--models", str(tmp_path / "none"),
                   "--rules", str(tmp_path / "none.yar"), "--quiet", "--no-history"]) == 0
    assert 2 not in calls and capsys.readouterr().out == ""


# 8: 특징 JSONL은 줄마다 읽는다 (JSON 안의 U+2028에서 잘리지 않게)
def test_summarize_survives_line_separator_in_json(tmp_path):
    from aidr import baseline_eval, pe_features
    p = tmp_path / "f.jsonl"
    row = {"name": "a\u2028b", "label": 0}
    p.write_text(json.dumps(row, ensure_ascii=False) + "\n", encoding="utf-8")
    rows, bad = baseline_eval.read_rows(p)
    assert bad == 0 and rows[0]["name"] == "a\u2028b"
    pe_features.summarize(p)   # 예외 없이


# 9: 감사 로그는 끝만 읽어도 체인이 이어진다
def test_audit_tail_reads_end_only(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    log = audit_log.AuditLog(path)
    for i in range(2000):
        log.write("e", {"i": i, "pad": "x" * 60})
    assert path.stat().st_size > audit_log.TAIL_BYTES
    again = audit_log.AuditLog(path)
    assert again.seq == 2000
    again.write("e", {"i": 2000})
    assert audit_log.verify(path)[0]


def test_audit_tail_long_last_line_falls_back(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_log, "TAIL_BYTES", 64)
    path = tmp_path / "audit.jsonl"
    log = audit_log.AuditLog(path)
    log.write("e", {"pad": "x" * 500})               # 마지막 줄이 끝 64바이트보다 길다
    again = audit_log.AuditLog(path)
    assert again.seq == 1
    again.write("e", {})
    assert audit_log.verify(path)[0]



# 검증 6: 서명된 파일을 뒤에서 검사하는 동안(_later)에도 허용권이 바로 확인된다
def test_allow_check_not_blocked_by_later_scan():
    from test_exec_guard import Allow, Baseline, DEVICES, Port, Requests, Signer, sha
    started, release = threading.Event(), threading.Event()
    signed = {"status": "Valid", "type": "Authenticode", "signer": "CN=Vendor", "root": "AA" * 20}

    def scan(p):
        started.set()
        release.wait(5)
        return {"path": str(p), "verdict": "정상", "reasons": [], "sha256": sha(p)}

    denied = lambda s, p: {"path": p, "verdict": "악성", "reasons": ["x"], "sha256": s} if p.endswith("bad.exe") else None
    guard = g.Guard(Port(), scan, Signer({"signed.exe": signed}), Baseline(), Allow({"sha-bad.exe"}), Requests(),
                    DEVICES, print, print, sha256=sha, denied=denied)
    assert guard.judge("C:\\Users\\u\\signed.exe") == (True, None)   # 서명 있음: 허용하고 뒤에서 검사
    assert started.wait(2)
    t0 = time.time()
    assert guard.judge("C:\\Users\\u\\bad.exe")[0] is True and time.time() - t0 < 1.0
    release.set()


# 검증 1·5: 검토 대기는 읽기와 쓰기를 한 잠금으로
def test_reviews_lookup_waits_for_writer(tmp_path):
    from aidr import review
    rv = review.Reviews(tmp_path / "r.json", tmp_path / "log.jsonl")
    done = threading.Event()
    rv.lock.acquire()                                   # 다른 스레드가 추가+저장 중
    t = threading.Thread(target=lambda: (rv.lookup("a" * 64), done.set()), daemon=True)
    t.start()
    assert not done.wait(0.2)                           # 읽기는 기다린다
    rv.lock.release()
    assert done.wait(2)


def test_guard_record_adds_and_saves_under_lock():
    from aidr import __main__ as m
    held = []

    class Rev:
        lock = threading.RLock()

        def add(self, r):
            held.append(self.lock._is_owned())
            return True

        def save(self):
            held.append(self.lock._is_owned())

    m._guard_record(Rev())({"path": "C:\\a.exe", "verdict": "의심", "reasons": ["x"], "sha256": "s"})
    assert held == [True, True]


def test_concurrent_review_writes_are_not_lost(tmp_path):
    from aidr import review
    rv = review.Reviews(tmp_path / "r.json", tmp_path / "log.jsonl")
    from aidr import __main__ as m
    record = m._guard_record(rv)

    def work(i):
        rv.lookup(f"{i:064x}")
        record({"path": f"C:\\{i}.exe", "verdict": "의심", "reasons": ["x"], "sha256": f"{i:064x}"})

    ts = [threading.Thread(target=work, args=(i,)) for i in range(40)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(10)
    again = review.Reviews(tmp_path / "r.json", tmp_path / "log.jsonl")
    assert len(again.waiting()) == 40


# 검증 3: 규칙 파일이 없으면 json이 남아 있어도 세지 않는다
def test_rule_count_needs_rule_file(tmp_path):
    rules = tmp_path / "forge.yar"
    rules.with_suffix(".json").write_text(json.dumps({"rules": 4321}), encoding="utf-8")
    assert dashboard.engine_status([], [rules], tmp_path)["rules"] is None
