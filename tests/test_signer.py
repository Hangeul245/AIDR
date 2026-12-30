from aidr.signer import MS_ROOTS, MS_SIGNER, _clean, official, problem

ROOT = sorted(MS_ROOTS)[0]
MS = {"status": "Valid", "type": "Catalog", "signer": "CN=Microsoft Windows, " + MS_SIGNER, "root": ROOT}


def test_microsoft_signature_is_official():
    assert official(MS) and problem(MS) is None


def test_problems_are_named():
    assert problem(dict(MS, status="NotSigned")) == "서명 없음"
    assert "HashMismatch" in problem(dict(MS, status="HashMismatch"))
    assert problem(dict(MS, signer="CN=Evil, O=Evil")) == "Microsoft가 아닌 서명자"
    assert problem(dict(MS, root="AB" * 20)) == "Microsoft 루트 인증서가 아님"


def test_clean_keeps_only_safe_characters():
    sig = _clean({"status": "Valid<script>", "root": ROOT.lower() + "zz", "signer": None})
    assert sig["status"] == "Validscript" and sig["root"] == ROOT and sig["signer"] == ""
