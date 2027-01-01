import json

from aidr import hashes, scanner
from aidr.__main__ import main


def test_hash_match_is_malicious(tmp_path):
    bad = tmp_path / "bad.txt"
    bad.write_text("pretend malicious", encoding="utf-8")
    good = tmp_path / "good.txt"
    good.write_text("hello", encoding="utf-8")

    bad_set = {hashes.sha256_file(bad)}
    report = scanner.scan_folder(tmp_path, bad_set)

    by_name = {r["path"].split("/")[-1].split("\\")[-1]: r for r in report["results"]}
    assert by_name["bad.txt"]["verdict"] == "악성"
    assert by_name["good.txt"]["verdict"] == "정상"
    assert report["summary"]["악성"] == 1
    assert report["total"] == 2


def test_unreadable_file_is_never_normal(tmp_path, monkeypatch):
    f = tmp_path / "locked.bin"
    f.write_bytes(b"data")

    def boom(path, *a, **kw):
        raise PermissionError("locked")

    monkeypatch.setattr(hashes, "sha256_file", boom)
    monkeypatch.setattr(hashes, "read_and_hash", boom)
    report = scanner.scan_folder(tmp_path, set())
    assert report["results"][0]["verdict"] == "검토 필요"


def test_load_hash_list_ignores_comments_and_garbage(tmp_path):
    good = "a" * 64
    p = tmp_path / "list.txt"
    p.write_text(f"# 설명\n{good.upper()}  # 대문자도 OK\nnot-a-hash\n\n", encoding="utf-8")
    assert hashes.load_hash_list(p) == {good}


def test_cli_writes_json(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "a.txt").write_text("x", encoding="utf-8")
    out = tmp_path / "result.json"
    empty_list = tmp_path / "empty.txt"
    empty_list.write_text("", encoding="utf-8")

    assert main(["scan", str(target), "--hashes", str(empty_list), "--models", str(tmp_path / "no_models"),
                 "--out", str(out)]) == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["total"] == 1
    assert set(report["summary"]) == {"정상", "검토 필요", "의심", "악성"}

class FakeModel:
    def __init__(self, result):
        self.result = result

    def level_of(self, path, info=None, data=None):
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def _pe(tmp_path, name="a.exe"):
    # filetype.identify가 pe로 보는 최소 구조: MZ + e_lfanew(0x40) + PE 서명
    f = tmp_path / name
    data = bytearray(0x80)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x40).to_bytes(4, "little")
    data[0x40:0x44] = b"PE\x00\x00"
    f.write_bytes(bytes(data))
    return f


def test_ml_service_level_is_malicious(tmp_path):
    r = scanner.scan_file(_pe(tmp_path), set(), model=FakeModel("service"))
    assert r["verdict"] == "악성"


def test_ml_failure_is_review(tmp_path):
    from aidr.ml_score import MLError
    r = scanner.scan_file(_pe(tmp_path), set(), model=FakeModel(MLError("크기 초과")))
    assert r["verdict"] == "검토 필요"


def test_ml_skip_is_note_not_signal(tmp_path):
    r = scanner.scan_file(_pe(tmp_path), set(), model=FakeModel("skip"))
    assert r["verdict"] == "정상"
    assert r["signals"] == []
    assert r["notes"] == ["ML 대상 아님 (32비트 아님)"]


def test_mz_only_broken_file_is_review_not_normal(tmp_path):
    f = tmp_path / "broken.exe"
    f.write_bytes(b"MZ" + b"\x00" * 200)
    r = scanner.scan_file(f, set(), model=FakeModel(RuntimeError("불리면 안 됨")))
    assert r["file_type"] == "mz"
    assert r["verdict"] == "검토 필요"
    assert "실행 파일 구조 깨짐: MZ로 시작하지만 PE 서명 없음" in r["reasons"]
    assert "ML: 안 함 (PE 구조 깨짐)" in r["checks"]


def test_ml_not_called_for_non_pe(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("hello", encoding="utf-8")
    r = scanner.scan_file(f, set(), model=FakeModel(RuntimeError("불리면 안 됨")))
    assert r["verdict"] == "정상"


def test_yara_read_failure_is_review(tmp_path, monkeypatch):
    f = tmp_path / "a.txt"
    f.write_text("x", encoding="utf-8")

    def boom(rules, path, timeout=10, info=None, body_end=None, data=None):
        raise PermissionError("locked")

    monkeypatch.setattr(scanner, "match_file", boom)
    r = scanner.scan_file(f, set(), rules=object())
    assert r["verdict"] == "검토 필요"

def test_cli_quarantine_only_malicious(tmp_path, monkeypatch):
    from aidr import quarantine
    monkeypatch.setattr(quarantine, "DEFAULT_DIR", tmp_path / "quar")
    target = tmp_path / "target"
    target.mkdir()
    bad = target / "bad.bin"
    bad.write_bytes(b"pretend malicious")
    good = target / "good.txt"
    good.write_text("hello", encoding="utf-8")
    hl = tmp_path / "bad.txt"
    hl.write_text(hashes.sha256_file(bad) + "\n", encoding="utf-8")
    out = tmp_path / "r.json"

    assert main(["scan", str(target), "--hashes", str(hl), "--models", str(tmp_path / "no_models"),
                 "--quarantine", "--out", str(out)]) == 0
    assert not bad.exists() and good.exists()
    report = json.loads(out.read_text(encoding="utf-8"))
    assert sum("quarantine_id" in r for r in report["results"]) == 1

def _one(tmp_path, name, data, **kw):
    (tmp_path / name).write_bytes(data)
    return scanner.scan_folder(tmp_path, set(), **kw)["results"][0]


def test_normal_text_has_checks(tmp_path):
    r = _one(tmp_path, "a.txt", b"hello")
    assert r["verdict"] == "정상"
    assert r["checks"][0] == "악성 해시 목록: 불일치"
    assert "ML: 안 함 (PE 아님)" in r["checks"]


def test_script_signals_raise_to_suspicious(tmp_path, monkeypatch):
    from aidr import isolate
    monkeypatch.setattr(isolate, "run_task", lambda task, path, data=None: {"signals": ["스크립트: 다운로드", "스크립트: 코드 실행"], "decoded": 0})
    r = _one(tmp_path, "a.ps1", b"whatever")
    assert r["verdict"] == "의심"
    assert "스크립트 검사: 신호 2개" in r["checks"]


def test_unknown_signal_from_worker_is_rejected(tmp_path, monkeypatch):
    from aidr import isolate
    monkeypatch.setattr(isolate, "run_task", lambda task, path, data=None: {"signals": ["<공격자 문자열>"]})
    r = _one(tmp_path, "a.ps1", b"whatever")
    assert r["verdict"] == "검토 필요"
    assert "<공격자 문자열>" not in json.dumps(r, ensure_ascii=False)


def test_extract_failure_is_review(tmp_path, monkeypatch):
    from aidr import isolate

    def boom(task, path, data=None):
        raise isolate.IsolationError("검사 실패 (작업 프로세스)")

    monkeypatch.setattr(isolate, "run_task", boom)
    r = _one(tmp_path, "a.ps1", b"whatever")
    assert r["verdict"] == "검토 필요"
    assert "스크립트·매크로 검사: 실패" in r["checks"]


def test_script_goes_through_real_worker(tmp_path):
    src = "Net." + "WebClient; Invoke-" + "Expression $x"
    r = _one(tmp_path, "a.ps1", src.encode())
    assert r["verdict"] == "의심"
    assert set(r["signals"]) == {"스크립트: 다운로드", "스크립트: 코드 실행"}


def test_partial_yara_is_review(tmp_path, monkeypatch):
    f = tmp_path / "big.bin"
    f.write_bytes(b"x")

    def partial(rules, path, timeout=10, info=None, body_end=None, data=None):
        info["partial"] = True
        return []

    monkeypatch.setattr(scanner, "match_file", partial)
    r = scanner.scan_file(f, set(), rules=object())
    assert r["verdict"] == "검토 필요"
    assert any("YARA 부분 검사" in x for x in r["reasons"])
    assert "YARA: 일치 0개 (앞뒤만 검사)" in r["checks"]


def test_yara_memory_error_is_review_not_crash(tmp_path, monkeypatch):
    f = tmp_path / "a.bin"
    f.write_bytes(b"x")

    def oom(rules, path, timeout=10, info=None, body_end=None, data=None):
        raise MemoryError()

    monkeypatch.setattr(scanner, "match_file", oom)
    assert scanner.scan_file(f, set(), rules=object())["verdict"] == "검토 필요"
