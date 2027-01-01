import json
from pathlib import Path

import pytest

from aidr import hashes, result_cache, review, scanner, watch
from aidr.__main__ import cache_dir, main
from aidr.audit_log import AuditLog, verify

A, B = "a" * 64, "a" * 10 + "b" * 54


def _reviews():
    return review.Reviews(cache_dir() / "review.json", cache_dir() / review.LOG_NAME)


def _result(sha=A, verdict="검토 필요", path=str(Path("secret_folder") / "big.exe")):
    return {"path": path, "sha256": sha, "verdict": verdict, "reasons": ["하나", "둘", "셋", "넷"]}


def _log_rows():
    return [json.loads(l) for l in (cache_dir() / review.LOG_NAME).read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def review_file(tmp_path, monkeypatch):
    """YARA 시간 초과로 검토 필요가 되는 파일. (경로, 엔진이 불린 기록)"""
    f = tmp_path / "t" / "a.txt"
    f.parent.mkdir()
    f.write_text("hello", encoding="utf-8")
    calls = []

    def partial(rules, path, timeout=10, info=None, body_end=None, data=None):
        calls.append(path)
        info["partial"] = True
        return []

    monkeypatch.setattr(scanner, "match_file", partial)
    return f, calls


def test_only_review_and_suspicious_are_queued():
    r = _reviews()
    r.remember([_result(c * 64, v) for c, v in zip("1234", ("정상", "검토 필요", "의심", "악성"))])
    r.remember([{**_result(), "sha256": None}])
    assert set(_reviews().waiting()) == {"2" * 64, "3" * 64}


def test_nothing_queued_writes_nothing():
    _reviews().remember([_result(verdict="정상")])
    assert not (cache_dir() / "review.json").exists()


def test_count_and_saved_fields():
    r = _reviews()
    r.remember([_result()])
    r.remember([_result(verdict="의심")])
    item = _reviews().waiting()[A]
    assert item["count"] == 2 and item["grade"] == "의심" and item["reasons"] == ["하나", "둘", "셋"]
    text = (cache_dir() / "review.json").read_text(encoding="utf-8")
    assert "big.exe" in text and "secret_folder" not in text
    assert set(item) == {"name", "grade", "reasons", "first_seen", "last_seen", "count"}


def test_prefix_must_match_exactly_one():
    r = _reviews()
    r.remember([_result(A), _result(B)])
    for bad in ("a" * 7, "a" * 8, "c" * 8, ""):
        with pytest.raises(review.ReviewError):
            r.decide(bad, "정상")
    with pytest.raises(review.ReviewError):
        r.decide(A, "의심")
    assert r.decided() == {} and not (cache_dir() / review.LOG_NAME).exists()
    assert r.decide(B[:11].upper(), "악성") == B
    with pytest.raises(review.ReviewError):   # 이미 판정된 것은 대기 항목이 아님
        r.decide(B, "정상")


def test_decided_hash_is_not_queued_again():
    r = _reviews()
    r.remember([_result()])
    r.decide(A, "정상")
    r.remember([_result()])
    assert r.waiting() == {} and r.lookup(A) == "정상"


def test_malicious_decision_ends_scan_without_engines_or_cache(tmp_path, review_file):
    f, calls = review_file
    r = _reviews()
    cache = result_cache.ResultCache(tmp_path / "c.json", "v")
    assert scanner.scan_folder(f.parent, set(), object(), cache=cache, review=r)["results"][0]["verdict"] == "검토 필요"
    assert len(calls) == 1
    sha = hashes.sha256_file(f)
    r.decide(sha[:12], "악성")
    before = json.dumps(cache.data)
    out = scanner.scan_file(f, set(), object(), cache=cache, review=r)
    assert out["verdict"] == "악성" and out["reasons"] == ["관리자 판정: 악성"]
    assert "관리자 판정: 악성" in out["checks"]
    assert len(calls) == 1 and json.dumps(cache.data) == before and "cached" not in out

    r.undo(sha[:12])
    assert scanner.scan_file(f, set(), object(), review=r)["verdict"] == "검토 필요"
    assert len(calls) == 2


def test_bad_hash_beats_admin_normal(review_file):
    f, _ = review_file
    r = _reviews()
    sha = hashes.sha256_file(f)
    r.remember([_result(sha)])
    r.decide(sha, "정상")
    out = scanner.scan_file(f, {sha}, object(), review=r)
    assert out["verdict"] == "악성"
    assert "관리자 판정(정상)과 다름" in out["reasons"]


def _decided(f, verdict="정상"):
    r = _reviews()
    sha = hashes.sha256_file(f)
    r.remember([_result(sha)])
    r.decide(sha, verdict)
    return r, sha


def test_normal_decision_still_runs_engines_and_covers_review(tmp_path, review_file):
    f, calls = review_file
    r, sha = _decided(f)
    cache = result_cache.ResultCache(tmp_path / "c.json", "v")
    first = scanner.scan_file(f, set(), object(), cache=cache, review=r)
    again = scanner.scan_file(f, set(), object(), cache=cache, review=r)
    assert len(calls) == 1 and again["cached"]   # 검사는 하고, 결과 캐시는 쓴다
    for out in (first, again):
        assert out["verdict"] == "정상"
        assert out["reasons"] == ["관리자 판정: 정상", "YARA 부분 검사: 앞뒤만 검사 (크기 초과)"]
        assert "YARA: 일치 0개 (앞뒤만 검사)" in out["checks"]
    assert cache.data[sha]["verdict"] == "검토 필요"   # 캐시에는 덮기 전 결과
    assert cache.data[sha]["reasons"] == ["YARA 부분 검사: 앞뒤만 검사 (크기 초과)"]


def test_normal_decision_covers_suspicious_and_ai_is_not_asked(review_file, monkeypatch):
    from aidr.agent import is_gray
    f, _ = review_file
    monkeypatch.setattr(scanner, "match_file", lambda *a, **kw: [("r1", "low"), ("r2", "low")])
    assert scanner.scan_file(f, set(), object())["verdict"] == "의심"
    r, _ = _decided(f)
    out = scanner.scan_file(f, set(), object(), review=r)
    assert out["verdict"] == "정상" and out["reasons"][0] == "관리자 판정: 정상" and len(out["signals"]) == 2
    assert is_gray({**out, "file_type": "script", "reviewed": False})
    assert not is_gray({**out, "file_type": "script"})


def test_new_yara_high_rule_beats_old_normal_decision(tmp_path, review_file, monkeypatch):
    f, _ = review_file
    r, _ = _decided(f)
    old = result_cache.ResultCache(tmp_path / "c.json", "old rules")
    assert scanner.scan_file(f, set(), object(), cache=old, review=r)["verdict"] == "정상"
    old.save()
    monkeypatch.setattr(scanner, "match_file", lambda *a, **kw: [("new_rule", "high")])
    new = result_cache.ResultCache(tmp_path / "c.json", "new rules")
    for _ in range(2):   # 두 번째는 결과 캐시에서
        out = scanner.scan_file(f, set(), object(), cache=new, review=r)
        assert out["verdict"] == "악성"
        assert out["reasons"] == ["YARA 규칙 일치: new_rule (high)", "관리자 판정(정상)과 다름"]


# 판정과 해시 체인 로그 대조


def _forge(sha, verdict):
    """review.json에만 판정을 적는다 (같은 계정의 악성코드처럼)."""
    r = _reviews()
    r.remember([_result(sha)])
    r.items[sha].update(decision=verdict, decided_at="2026-12-20T00:00:00+00:00")
    r.save()


def test_normal_without_log_is_ignored(review_file):
    f, calls = review_file
    sha = hashes.sha256_file(f)
    _forge(sha, "정상")
    r = _reviews()
    assert r.lookup(sha) == review.UNCONFIRMED
    out = scanner.scan_file(f, set(), object(), review=r)
    assert out["verdict"] == "검토 필요" and out["reasons"][-1] == "관리자 판정 확인 실패" and len(calls) == 1


def test_malicious_without_log_is_kept():
    _forge(A, "악성")
    r = _reviews()
    assert r.lookup(A) == "악성" and not r.matches_log(A)


def test_edited_log_drops_normal_but_not_malicious():
    r = _reviews()
    r.remember([_result(A), _result("c" * 64)])
    r.decide(A, "정상")
    r.decide("c" * 64, "악성")
    assert (r.lookup(A), r.lookup("c" * 64)) == ("정상", "악성")
    log = cache_dir() / review.LOG_NAME
    log.write_text(log.read_text(encoding="utf-8").replace("악성", "정상 "), encoding="utf-8")   # 다른 줄을 고쳐도
    assert (r.lookup(A), r.lookup("c" * 64)) == (review.UNCONFIRMED, "악성")
    log.write_bytes(b"\xff\xfe")
    assert (r.lookup(A), r.lookup("c" * 64)) == (review.UNCONFIRMED, "악성")


def test_last_log_record_counts():
    r = _reviews()
    r.remember([_result()])
    r.decide(A, "정상")
    old = r.path.read_bytes()
    r.undo(A)
    r.path.write_bytes(old)   # 되돌린 정상 판정을 파일로 되살림
    assert _reviews().lookup(A) == review.UNCONFIRMED
    r.undo(A)
    r.decide(A, "악성")
    r.undo(A)
    r.decide(A, "정상")
    assert _reviews().lookup(A) == "정상"


def test_log_is_verified_only_when_it_changes(monkeypatch):
    calls = []
    monkeypatch.setattr(review, "verify", lambda path: calls.append(path) or verify(path))
    r = _reviews()
    r.remember([_result(A), _result(B)])
    r.decide(A, "정상")
    for _ in range(5):
        r.lookup(A)
    assert len(calls) == 1
    r.decide(B[:11], "정상")
    for _ in range(5):
        r.lookup(A)
    assert len(calls) == 2


def test_cli_marks_decisions_not_in_log(capsys):
    _forge(A, "정상")
    _forge("c" * 64, "악성")
    r = _reviews()
    r.remember([_result("d" * 64), _result("e" * 64)])
    r.decide("d" * 64, "정상")
    assert main(["review", "decided"]) == 0
    lines = {l[0]: l for l in capsys.readouterr().out.splitlines()}
    assert "정상 (로그와 안 맞음)" in lines["a"] and "악성 (로그와 안 맞음)" in lines["c"]
    assert "안 맞음" not in lines["d"]
    data = json.loads(r.path.read_text(encoding="utf-8"))
    del data["d" * 64]["decision"]   # 판정을 파일에서 지워 대기열로 돌려놓은 경우
    r.path.write_text(json.dumps(data), encoding="utf-8")
    assert main(["review", "list"]) == 0
    lines = {l[0]: l for l in capsys.readouterr().out.splitlines()}
    assert "로그와 안 맞음" in lines["d"] and "안 맞음" not in lines["e"]


def test_decide_and_undo_are_logged_without_name():
    r = _reviews()
    r.remember([_result()])
    r.decide(A, "정상")
    r.undo(A)
    assert [(x["event"], x["data"]) for x in _log_rows()] == [
        ("review_decide", {"sha256": A[:12], "verdict": "정상"}), ("review_undo", {"sha256": A[:12], "verdict": "정상"})]
    assert verify(cache_dir() / review.LOG_NAME) == (True, None)
    assert list(r.waiting()) == [A]


def test_no_log_means_no_decision():
    r = _reviews()
    r.remember([_result()])
    (cache_dir() / review.LOG_NAME).write_text("깨짐\n", encoding="utf-8")
    with pytest.raises(review.ReviewError):
        r.decide(A, "정상")
    assert _reviews().lookup(A) is None


@pytest.mark.parametrize("text", ["{깨짐", "[]", '{"x": {"decision": "정상"}}',
                                  '{"x": {"name": "a", "grade": "의심", "reasons": [], "count": 1}}'])
def test_broken_file_is_kept_aside(text, capsys):
    cache_dir().mkdir()
    (cache_dir() / "review.json").write_text(text, encoding="utf-8")
    r = _reviews()
    assert r.items == {} and not (cache_dir() / "review.json").exists()
    kept = list(cache_dir().glob("review.broken-*.json"))
    assert [k.read_text(encoding="utf-8") for k in kept] == [text]
    r.remember([_result()])
    assert list(_reviews().waiting()) == [A]


def test_unreadable_file_is_not_overwritten(monkeypatch):
    r = _reviews()
    r.remember([_result()])
    r.decide(A, "악성")
    before = r.path.read_bytes()

    def boom(self, *a, **kw):
        raise PermissionError

    with monkeypatch.context() as m:
        m.setattr(type(r.path), "read_text", boom)
        fresh = _reviews()
        fresh.remember([_result(B)])
        r.lookup(A)
        r.path.touch()
        assert r.lookup(A) == "악성"   # 잠깐 못 읽어도 알던 판정은 유지
    assert r.path.read_bytes() == before
    r.undo(A)   # 다시 읽히면 저장도 다시 된다
    assert list(_reviews().waiting()) == [A]


def test_decision_from_other_window_is_seen_and_kept():
    """watch가 켜진 채로 다른 창에서 review decide를 한 경우."""
    running = _reviews()
    running.remember([_result()])
    _reviews().decide(A, "정상")
    running.remember([_result(B)])
    assert running.lookup(A) == "정상"
    assert _reviews().lookup(A) == "정상" and list(_reviews().waiting()) == [B]


def test_watch_queues_review_files(tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"x")
    r = _reviews()
    w = watch.Watcher(lambda path: _result(path=str(path)), cache_dir() / "watch.log", own_dirs=[], review=r)
    w._check(f)
    assert _reviews().waiting()[A]["name"] == "a.bin"


def test_cli_review(tmp_path, review_file, monkeypatch, capsys):
    from aidr import __main__ as cli
    monkeypatch.setattr(cli, "DEFAULT_HASHES", [])
    f, _ = review_file
    sha = hashes.sha256_file(f)
    scan = ["scan", str(f.parent), "--models", str(tmp_path / "none"), "--no-extra-rules"]
    assert main(scan) == 0
    capsys.readouterr()
    assert main(["review", "list"]) == 0
    assert capsys.readouterr().out.startswith(f"{sha[:12]} | a.txt | 검토 필요 | 1번 | YARA 부분 검사")
    assert main(["review", "decide", sha[:12]]) == 2
    assert main(["review", "decide", sha[:7], "정상"]) == 1
    assert main(["review", "decide", sha[:12], "정상"]) == 0
    capsys.readouterr()
    assert main(scan) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["정상"] == 1
    assert main(["review", "decided"]) == 0
    assert f"{sha[:12]} | a.txt | 정상" in capsys.readouterr().out
    assert main(["review", "undo", sha[:12]]) == 0
    assert list(_reviews().waiting()) == [sha]


def test_agent_log_does_not_break_decisions(review_file):
    f, _ = review_file
    agent_log = AuditLog(cache_dir() / "audit.jsonl")   # scan --llm이 판정보다 먼저 열어 둔 로그 (다른 프로세스)
    r, sha = _decided(f)
    for _ in range(3):   # 같은 파일이면 판정 줄을 모른 채 옛 끝에 이어 써서 체인이 깨진다
        agent_log.write("before_llm", {"messages": 2, "chars": 100})
    assert r.lookup(sha) == "정상"
    assert verify(cache_dir() / review.LOG_NAME) == (True, None)
