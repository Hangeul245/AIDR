import os
import struct

import pytest

from aidr import bigfile, pe_features, result_cache, scanner, verdict
from aidr.pe_features import FeatureError


def make_pe(sections, tail=b""):
    """섹션 (raw 크기, 채울 바이트) 목록으로 작은 PE를 만든다. 반환: (바이트, 본체 끝)."""
    e_lfanew, opt = 0x40, 0xE0
    table = e_lfanew + 24 + opt
    head = bytearray(b"MZ" + b"\0" * 0x3A + struct.pack("<I", e_lfanew))
    head += b"PE\0\0" + struct.pack("<HHIIIHH", 0x14C, len(sections), 0, 0, 0, opt, 0x102) + b"\0" * opt
    ptr, body, rows = table + 40 * len(sections), b"", b""
    for size, fill in sections:
        rows += b".s".ljust(8, b"\0") + struct.pack("<IIIIIIHHI", size, 0, size, ptr, 0, 0, 0, 0, 0)
        body += fill * size if isinstance(fill, bytes) and len(fill) == 1 else fill
        ptr += size
    data = bytes(head) + rows + body
    return data + tail, len(data)


def test_layout_splits_body_and_overlay(tmp_path):
    data, end = make_pe([(100, b"A"), (50, b"B")], tail=b"Z" * 30)
    p = tmp_path / "a.exe"
    p.write_bytes(data)
    with open(p, "rb") as f:
        lay = bigfile.layout(f, len(data))
    assert lay["body_end"] == end and lay["overlay"] == (end, 30) and len(lay["sections"]) == 2


@pytest.mark.parametrize("data", [b"", b"MZ" + b"\0" * 10, b"MZ" + b"\0" * 0x3A + struct.pack("<I", 10 ** 9) + b"\0" * 64,
                                  b"not a pe" * 20])
def test_layout_rejects_broken(tmp_path, data):
    p = tmp_path / "b.bin"
    p.write_bytes(data)
    with open(p, "rb") as f:
        assert bigfile.layout(f, len(data)) is None


def test_looks_empty(tmp_path):
    p = tmp_path / "c.bin"
    p.write_bytes(b"\0" * 300_000 + os.urandom(300_000))
    with open(p, "rb") as f:
        assert bigfile.looks_empty(f, 0, 300_000, block=4096)
        assert not bigfile.looks_empty(f, 300_000, 300_000, block=4096)


def test_ml_reads_only_body_of_big_pe(tmp_path, monkeypatch):
    data, end = make_pe([(100, b"A")], tail=b"Z" * 5000)
    p = tmp_path / "big.exe"
    p.write_bytes(data)
    monkeypatch.setattr(pe_features, "MAX_BYTES", 1000)
    info = {}
    assert pe_features.read_for_ml(p, info) == data[:end]
    assert info == {"overlay_bytes": 5000}


def test_ml_still_refuses_when_body_is_too_big(tmp_path, monkeypatch):
    data, _ = make_pe([(3000, b"A")])
    p = tmp_path / "big.exe"
    p.write_bytes(data)
    monkeypatch.setattr(pe_features, "MAX_BYTES", 1000)
    with pytest.raises(FeatureError, match="크기 초과"):
        pe_features.read_for_ml(p)


def test_small_pe_is_read_whole(tmp_path):
    data, _ = make_pe([(100, b"A")], tail=b"Z" * 10)
    p = tmp_path / "s.exe"
    p.write_bytes(data)
    info = {}
    assert pe_features.read_for_ml(p, info) == data and info == {}


def _inflated_pe(tmp_path, monkeypatch, in_section):
    monkeypatch.setattr(bigfile, "BIG_REGION", 100_000)
    monkeypatch.setattr(bigfile, "BLOCK", 4096)
    if in_section:
        data, _ = make_pe([(100, b"A"), (400_000, b"\0")])
    else:
        data, _ = make_pe([(100, b"A")], tail=b"\0" * 400_000)
    p = tmp_path / "inflated.exe"
    p.write_bytes(data)
    return p


@pytest.mark.parametrize("in_section", [False, True])
def test_inspect_finds_padding(tmp_path, monkeypatch, in_section):
    p = _inflated_pe(tmp_path, monkeypatch, in_section)
    assert bigfile.inspect(p)["inflated"] == 400_000


def test_compressed_overlay_is_not_inflated(tmp_path, monkeypatch):
    monkeypatch.setattr(bigfile, "BIG_REGION", 100_000)
    monkeypatch.setattr(bigfile, "BLOCK", 4096)
    data, _ = make_pe([(100, b"A")], tail=os.urandom(400_000))
    p = tmp_path / "installer.exe"
    p.write_bytes(data)
    assert bigfile.inspect(p)["inflated"] == 0


def test_inflated_is_weak_signal_when_ml_ran():
    grade, reasons, signals = verdict.decide({"inflated": 300 * 1024 * 1024, "ml_level": None})
    assert grade == "정상" and any("크기 부풀리기" in s for s in signals)


def test_inflated_and_ml_blind_is_suspicious():
    grade, reasons, _ = verdict.decide({"inflated": 300 * 1024 * 1024, "ml_error": "크기 초과 (1바이트)"})
    assert grade == "의심" and any("크기 부풀리기" in r for r in reasons)


def test_body_only_shows_in_checks():
    out = verdict.checks({"hash_match": False, "ml_level": None, "ml_body_only": 200 * 1024 * 1024})
    assert "ML: 1% 선 이하 (본체만, 덧붙은 데이터 200MB 제외)" in out


def test_scanner_marks_inflated_big_pe(tmp_path, monkeypatch):
    p = _inflated_pe(tmp_path, monkeypatch, in_section=False)
    monkeypatch.setattr(scanner, "MAX_BYTES", 1000)
    r = scanner.scan_file(p, set())
    assert any("크기 부풀리기" in s for s in r["signals"])


# ---------- 검사 결과 캐시 ----------
def test_result_cache_skips_engines_on_second_scan(tmp_path, monkeypatch):
    f = tmp_path / "a.txt"
    f.write_text("hello", encoding="utf-8")
    calls = []
    monkeypatch.setattr(scanner, "match_file", lambda rules, path, timeout=10, info=None, body_end=None, data=None: calls.append(1) or [])
    cache = result_cache.ResultCache(tmp_path / "c.json", "v1")
    first = scanner.scan_file(f, set(), rules=object(), cache=cache)
    cache.save()
    again = scanner.scan_file(f, set(), rules=object(), cache=result_cache.ResultCache(tmp_path / "c.json", "v1"))
    assert calls == [1] and again["cached"] and again["verdict"] == first["verdict"] == "정상"
    assert scanner.scan_file(f, set(), rules=object(), cache=result_cache.ResultCache(tmp_path / "c.json", "v2")).get("cached") is None


def test_hash_list_is_checked_before_cache(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("hello", encoding="utf-8")
    cache = result_cache.ResultCache(None, "v1")
    clean = scanner.scan_file(f, set(), cache=cache)
    bad = scanner.scan_file(f, {clean["sha256"]}, cache=cache)
    assert bad["verdict"] == "악성" and not bad.get("cached")


def test_failures_are_not_cached_but_size_limit_is():
    c = result_cache.ResultCache(None, "v")
    c.put("a", {"verdict": "검토 필요", "reasons": ["YARA 검사 실패: TimeoutError"]})
    c.put("b", {"verdict": "검토 필요", "reasons": ["ML 판정 실패: 크기 초과 (1바이트)"]})
    c.put("c", {"verdict": "검토 필요", "reasons": ["YARA 부분 검사: 앞뒤만 검사 (크기 초과)"]})
    assert c.get("a") is None and c.get("b") and c.get("c")


def test_cache_keeps_no_path_and_survives_broken_file(tmp_path):
    p = tmp_path / "c.json"
    c = result_cache.ResultCache(p, "v")
    c.put("a", {"path": "C:/secret/a.txt", "verdict": "정상", "reasons": [], "signals": [], "checks": []})
    c.save()
    assert "secret" not in p.read_text(encoding="utf-8")
    p.write_text("{broken", encoding="utf-8")
    assert result_cache.ResultCache(p, "v").get("a") is None


def test_tampered_cache_entry_is_ignored(tmp_path):
    c = result_cache.ResultCache(None, "v")
    c.data["a"] = {"verdict": "안전"}
    assert c.get("a") is None


def test_version_changes_with_rules_and_model(tmp_path):
    r = tmp_path / "r.yar"
    r.write_text("rule A { condition: false }", encoding="utf-8")
    m = tmp_path / "m"
    m.mkdir()
    v1 = result_cache.version([r], m)
    r.write_text("rule B { condition: false }", encoding="utf-8")
    v2 = result_cache.version([r], m)
    (m / "thresholds.json").write_text("{}", encoding="utf-8")
    assert len({v1, v2, result_cache.version([r], m)}) == 3


def test_cache_size_is_bounded(monkeypatch):
    monkeypatch.setattr(result_cache, "MAX_ITEMS", 3)
    c = result_cache.ResultCache(None, "v")
    for k in "abcde":
        c.put(k, {"verdict": "정상", "reasons": []})
    assert list(c.data) == ["c", "d", "e"]


# ---------- 12/19 실측 반영: 본체만 ML은 약한 신호까지, 압축된 덧붙은 데이터는 부분 검사로 안 침 ----------
@pytest.mark.parametrize("level", ["service", "suspicious"])
def test_body_only_ml_is_weak_signal_only(level):
    grade, reasons, signals = verdict.decide({"ml_level": level, "ml_body_only": 300 * 1024 * 1024})
    assert grade == "정상" and reasons == [] and any("(본체만)" in s for s in signals)


def test_whole_file_ml_still_decides():
    assert verdict.decide({"ml_level": "service"})[0] == "악성"


def test_looks_packed(tmp_path):
    p = tmp_path / "d.bin"
    p.write_bytes(os.urandom(200_000) + b"\0" * 200_000 + b"hello world " * 20_000)
    with open(p, "rb") as f:
        assert bigfile.looks_packed(f, 0, 200_000, block=4096)
        assert not bigfile.looks_packed(f, 200_000, 200_000, block=4096)
        assert not bigfile.looks_packed(f, 400_000, 240_000, block=4096)


def test_yara_sees_whole_body_of_big_pe(tmp_path, monkeypatch):
    from aidr import yara_scan
    monkeypatch.setattr(yara_scan, "FULL_SCAN_MAX", 5000)
    monkeypatch.setattr(yara_scan, "WINDOW", 100)
    rule = tmp_path / "r.yar"
    rule.write_text('rule Mid { meta: severity = "high" strings: $s = "BODY_MIDDLE" condition: $s }', encoding="utf-8")
    rules = yara_scan.load_rules(rule)
    t = tmp_path / "big.exe"
    t.write_bytes(b"A" * 1000 + b"BODY_MIDDLE" + b"A" * 1000 + os.urandom(20_000))
    info = {}
    assert yara_scan.match_file(rules, t, info=info, body_end=2011) == [("Mid", "high")]
    assert info == {"partial": True, "body_full": True}
    info = {}
    assert yara_scan.match_file(rules, t, info=info) == []   # 본체 끝을 모르면 앞뒤만 (가운데를 못 봄)


def _big_pe(tmp_path, monkeypatch, tail):
    from aidr import yara_scan
    monkeypatch.setattr(scanner, "MAX_BYTES", 1000)
    monkeypatch.setattr(yara_scan, "FULL_SCAN_MAX", 1000)
    monkeypatch.setattr(yara_scan, "WINDOW", 100)
    monkeypatch.setattr(bigfile, "BLOCK", 4096)
    monkeypatch.setattr(bigfile, "BIG_REGION", 100_000)
    data, _ = make_pe([(200, b"A")], tail=tail)
    p = tmp_path / "setup.exe"
    p.write_bytes(data)
    rule = tmp_path / "r.yar"
    rule.write_text("rule Never { condition: false }", encoding="utf-8")
    from aidr.yara_scan import load_rules
    return scanner.scan_file(p, set(), rules=load_rules(rule))


def test_installer_with_packed_overlay_is_not_partial(tmp_path, monkeypatch):
    r = _big_pe(tmp_path, monkeypatch, os.urandom(300_000))
    assert r["verdict"] == "정상"
    assert "YARA: 일치 0개 (본체 전체, 덧붙은 압축 데이터는 앞뒤만)" in r["checks"]


def test_big_pe_with_empty_overlay_stays_partial(tmp_path, monkeypatch):
    r = _big_pe(tmp_path, monkeypatch, b"\0" * 300_000)
    assert r["verdict"] == "검토 필요" and any("YARA 부분 검사" in x for x in r["reasons"])
