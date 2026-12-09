import zipfile

import pytest

from aidr import macro_scan

pytest.importorskip("oletools")

# olevba는 VBA 소스 텍스트도 읽는다. 진짜 문서 대신 이걸로 시험한다
AUTO = b"Sub AutoOpen()\r\n  MsgBox \"hi\"\r\nEnd Sub\r\n"
SHELLY = b"Sub Document_Open()\r\n  x = " + b"Sh" + b"ell(\"cmd /c echo hi\")\r\nEnd Sub\r\n"


@pytest.fixture
def allow_text(monkeypatch):
    monkeypatch.setattr(macro_scan, "OFFICE_TYPES", macro_scan.OFFICE_TYPES | {"Text"})


def test_not_office_is_no_macro():
    assert macro_scan.scan_macro(b"just some bytes") == {"has_macro": False, "signals": []}


def test_plain_zip_is_no_macro(tmp_path):
    p = tmp_path / "a.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("readme.txt", "hello")
    assert macro_scan.scan_macro(p.read_bytes())["has_macro"] is False


def test_auto_exec_signal(allow_text):
    out = macro_scan.scan_macro(AUTO)
    assert out["has_macro"] is True
    assert "매크로: 자동 실행" in out["signals"]


def test_suspicious_signal_and_no_raw_text(allow_text):
    out = macro_scan.scan_macro(SHELLY)
    assert "매크로: 자동 실행" in out["signals"]
    assert "매크로: 의심 키워드" in out["signals"]
    assert all(s in macro_scan.SIGNALS for s in out["signals"])
    assert "cmd" not in repr(out)          # 매크로 원문은 결과에 안 나간다


def test_vba_text_alone_is_not_office():
    assert macro_scan.scan_macro(AUTO)["has_macro"] is False   # 오피스 파일이 아니면 매크로로 안 본다


def test_parser_crash_becomes_macro_error(monkeypatch):
    import oletools.olevba as olevba

    def boom(*a, **k):
        raise RuntimeError("공격자 문자열")

    monkeypatch.setattr(olevba, "VBA_Parser", boom)
    with pytest.raises(macro_scan.MacroError) as e:
        macro_scan.scan_macro(AUTO)
    assert "공격자" not in str(e.value)
