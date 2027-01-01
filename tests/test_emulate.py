import pytest

from aidr import emulate as e


def _pe(tmp_path):
    f = tmp_path / "a.exe"
    data = bytearray(0x80)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x40).to_bytes(4, "little")
    data[0x40:0x44] = b"PE\x00\x00"
    f.write_bytes(bytes(data))
    return f


def test_nothing_seen_is_normal():
    assert e.judge({"processes": [], "reg_writes": []}, {"capabilities": []})[0] == "정상"


def test_run_key_write_is_suspicious():
    g, reasons, _, _ = e.judge({"reg_writes": ["HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\upd"]}, None)
    assert g == "의심" and reasons[0].startswith("시작 프로그램·서비스 등록")


def test_injection_and_shadow_delete_are_malicious():
    g, reasons, _, _ = e.judge({"injects": ["C:\\Windows\\explorer.exe"],
                                "processes": ["cmd.exe /c vssadmin delete shadows /all /quiet"]}, None)
    assert g == "악성"
    assert "위험 명령 실행: 섀도 복사본 삭제 명령" in reasons and any(r.startswith("다른 프로세스에 코드 주입") for r in reasons)


def test_capa_alone_never_malicious_but_two_signals_suspicious():
    caps = {"capabilities": [{"name": "persist via Run registry key", "namespace": "persistence/registry/run", "attack": []},
                             {"name": "inject thread", "namespace": "host-interaction/process/inject", "attack": []}]}
    g, _, signals, lines = e.judge(None, caps)
    assert g == "의심" and len(signals) == 2 and lines[0] == "persist via Run registry key"
    one = {"capabilities": caps["capabilities"][:1]}
    assert e.judge(None, one)[0] == "정상"


def test_ordinary_capabilities_are_not_signals():
    caps = {"capabilities": [{"name": "create process on Windows", "namespace": "host-interaction/process/create", "attack": []},
                             {"name": "reference analysis tools strings", "namespace": "anti-analysis", "attack": []}]}
    g, _, signals, lines = e.judge(None, caps)
    assert g == "정상" and signals == [] and len(lines) == 2


def test_analyze_keeps_going_when_capa_fails(tmp_path):
    def run(task, data, timeout):
        if task == "capa":
            raise e.EmulateError("capa 실패: MemoryError")
        return {"reg_writes": ["HKLM\\SYSTEM\\CurrentControlSet\\Services\\evil\\ImagePath"], "api_calls": 5}
    r = e.analyze(_pe(tmp_path), run=run)
    assert r["grade"] == "의심" and r["notes"] == ["capa: capa 실패: MemoryError"]


def test_analyze_both_fail_raises(tmp_path):
    def run(task, data, timeout):
        raise e.EmulateError("에뮬레이션 실패: UcError")
    with pytest.raises(e.EmulateError):
        e.analyze(_pe(tmp_path), run=run)


def test_non_pe_is_refused(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("hi", encoding="utf-8")
    with pytest.raises(e.EmulateError):
        e.analyze(f, run=lambda *a: {})


def test_worker_error_strings_are_not_passed_through(monkeypatch):
    class W:
        def request(self, task, data, timeout):
            return {"ok": False, "error": "<script>공격자 문자열"}
    monkeypatch.setattr(e, "_worker", W())
    with pytest.raises(e.EmulateError) as info:
        e._run_in_worker("emulate", b"MZ", 10)
    assert "공격자" not in str(info.value)


def test_capa_rules_never_use_default_cache_folder(monkeypatch, tmp_path):
    """격리 작업 프로세스는 사용자 폴더에 못 쓴다. capa가 기본 캐시 폴더를 만들려고 하면 안 된다 (1/1 PermissionError)."""
    capa_rules = pytest.importorskip("capa.rules")
    pytest.importorskip("vivisect")
    seen = {}

    def fake_get_rules(paths, cache_dir=None, enable_cache=True, **kw):
        seen.update(cache_dir=cache_dir, enable_cache=enable_cache)
        raise RuntimeError("여기까지만")

    monkeypatch.setattr(capa_rules, "get_rules", fake_get_rules)
    monkeypatch.setattr(e, "CAPA_RULES", tmp_path)
    monkeypatch.setattr(e, "_rules", None)
    with pytest.raises(e.EmulateError):
        e.capa_bytes(b"MZ")
    assert seen["cache_dir"] is not None and seen["enable_cache"] is False
