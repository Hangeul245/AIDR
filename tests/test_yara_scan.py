import pytest
import yara

from aidr import yara_scan
from aidr.yara_scan import count_rules, load_rules, match_file, severity_of

RULES = '''
rule Strong_Marker
{
    meta:
        severity = "high"
    strings:
        $s = "AIDR_STRONG_MARKER"
    condition:
        $s
}

rule No_Severity
{
    strings:
        $s = "AIDR_PLAIN_MARKER"
    condition:
        $s
}
'''


def make_rules(tmp_path):
    rule_file = tmp_path / "test.yar"
    rule_file.write_text(RULES, encoding="utf-8")
    return load_rules(rule_file)


def test_high_rule_matches(tmp_path):
    rules = make_rules(tmp_path)
    target = tmp_path / "a.bin"
    target.write_bytes(b"xx AIDR_STRONG_MARKER xx")
    assert match_file(rules, target) == [("Strong_Marker", "high")]


def test_clean_file_has_no_match(tmp_path):
    rules = make_rules(tmp_path)
    target = tmp_path / "clean.bin"
    target.write_bytes(b"nothing here")
    assert match_file(rules, target) == []


def test_missing_severity_is_low(tmp_path):
    rules = make_rules(tmp_path)
    target = tmp_path / "b.bin"
    target.write_bytes(b"AIDR_PLAIN_MARKER")
    assert match_file(rules, target) == [("No_Severity", "low")]

def test_korean_path_matches(tmp_path):
    rules = make_rules(tmp_path)
    target = tmp_path / "한글문서.bin"
    target.write_bytes(b"AIDR_STRONG_MARKER")
    assert match_file(rules, target) == [("Strong_Marker", "high")]

@pytest.mark.parametrize("meta,sev", [
    ({"severity": "high"}, "high"), ({"severity": "low", "score": 100}, "low"),
    ({"score": 80}, "high"), ({"score": 75}, "low"), ({"score": "90"}, "low"), ({}, "low"),
])
def test_severity_from_meta_or_score(meta, sev):
    assert severity_of(meta) == sev


FORGE = '''
rule Strong_Marker
{
    meta:
        score = 85
    strings:
        $s = "FORGE_HIGH"
    condition:
        $s
}
rule Forge_Low
{
    meta:
        score = 75
    strings:
        $s = "FORGE_LOW"
    condition:
        $s
}
'''


def two_files(tmp_path):
    a = tmp_path / "a.yar"
    a.write_text(RULES, encoding="utf-8")
    b = tmp_path / "forge.yar"
    b.write_text(FORGE, encoding="utf-8")
    return a, b


def test_extra_rules_with_same_name_compile_in_own_namespace(tmp_path):
    a, b = two_files(tmp_path)
    rules = load_rules(a, extra=[b])
    assert count_rules(rules) == 4
    t = tmp_path / "t.bin"
    t.write_bytes(b"FORGE_HIGH FORGE_LOW")
    assert sorted(match_file(rules, t)) == [("Forge_Low", "low"), ("Strong_Marker", "high")]


def test_missing_extra_rules_are_skipped(tmp_path):
    a, _ = two_files(tmp_path)
    assert count_rules(load_rules(a, extra=[tmp_path / "none.yar"])) == 2


def test_compiled_rules_are_cached(tmp_path, monkeypatch):
    a, b = two_files(tmp_path)
    load_rules(a, extra=[b], cache_dir=tmp_path / "cache")
    calls = []
    real = yara.compile
    monkeypatch.setattr(yara, "compile", lambda *x, **k: calls.append(1) or real(*x, **k))
    rules = load_rules(a, extra=[b], cache_dir=tmp_path / "cache")
    assert calls == [] and count_rules(rules) == 4
    b.write_text(FORGE.replace("FORGE_LOW", "FORGE_LOW2"), encoding="utf-8")
    load_rules(a, extra=[b], cache_dir=tmp_path / "cache")
    assert calls == [1]


def test_broken_cache_is_recompiled(tmp_path):
    a, b = two_files(tmp_path)
    load_rules(a, extra=[b], cache_dir=tmp_path / "cache")
    for f in (tmp_path / "cache").glob("*.yarc"):
        f.write_bytes(b"broken")
    assert count_rules(load_rules(a, extra=[b], cache_dir=tmp_path / "cache")) == 4


def test_big_file_scans_head_and_tail_only(tmp_path, monkeypatch):
    monkeypatch.setattr(yara_scan, "FULL_SCAN_MAX", 1000)
    monkeypatch.setattr(yara_scan, "WINDOW", 100)
    a, b = two_files(tmp_path)
    rules = load_rules(a, extra=[b])
    t = tmp_path / "big.bin"
    t.write_bytes(b"FORGE_LOW" + b"\0" * 2000 + b"AIDR_PLAIN_MARKER" + b"\0" * 2000 + b"FORGE_HIGH")
    info = {}
    found = match_file(rules, t, info=info)
    assert info == {"partial": True}
    assert sorted(found) == [("Forge_Low", "low"), ("Strong_Marker", "high")]   # 가운데 표시는 못 봄


def test_small_file_is_not_partial(tmp_path):
    rules = make_rules(tmp_path)
    t = tmp_path / "s.bin"
    t.write_bytes(b"AIDR_PLAIN_MARKER")
    info = {}
    match_file(rules, t, info=info)
    assert info == {}


def test_empty_file(tmp_path):
    t = tmp_path / "empty.bin"
    t.write_bytes(b"")
    assert match_file(make_rules(tmp_path), t) == []
