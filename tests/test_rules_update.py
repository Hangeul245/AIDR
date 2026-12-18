import io
import json
import zipfile

import pytest

from aidr import rules_update
from aidr.rules_update import MEMBER, UpdateError

GOOD = (b"/*\n * YARA-Forge YARA Rule Package\n */\n"
        b'rule A { strings: $a = "x1y2z3" condition: $a }\n'
        b"rule B { condition: false }\n")


def make_zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def test_update_installs_and_counts(tmp_path):
    out = tmp_path / "rules" / "forge.yar"
    n = rules_update.update(out, fetch=lambda: make_zip({MEMBER: GOOD}))
    assert n == 2 and out.read_bytes() == GOOD
    assert json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))["rules"] == 2


def test_only_the_named_member_is_used(tmp_path):
    out = tmp_path / "forge.yar"
    with pytest.raises(UpdateError):
        rules_update.update(out, fetch=lambda: make_zip({"../evil.yar": GOOD, "packages/other.yar": GOOD}))
    assert not out.exists() and not (tmp_path.parent / "evil.yar").exists()


@pytest.mark.parametrize("payload", [b"not a zip", make_zip({MEMBER: b"rule A { condition: true }"})])
def test_bad_download_keeps_old_rules(tmp_path, payload):
    out = tmp_path / "forge.yar"
    out.write_bytes(GOOD)
    with pytest.raises(UpdateError):
        rules_update.update(out, fetch=lambda: payload)
    assert out.read_bytes() == GOOD


def test_rules_that_do_not_compile_keep_old_rules(tmp_path):
    out = tmp_path / "forge.yar"
    out.write_bytes(GOOD)
    broken = GOOD + b"rule C { condition: nope( }"
    with pytest.raises(UpdateError):
        rules_update.update(out, fetch=lambda: make_zip({MEMBER: broken}))
    assert out.read_bytes() == GOOD and not out.with_suffix(".tmp").exists()


def test_download_error_does_not_show_url(monkeypatch):
    import urllib.request

    def fail(*a, **k):
        raise OSError("boom")

    monkeypatch.setattr(urllib.request, "urlopen", fail)
    with pytest.raises(UpdateError) as e:
        rules_update.download()
    assert "http" not in str(e.value)
