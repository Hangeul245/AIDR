import base64
import hashlib

from aidr import appx
from aidr.signer import MS_ROOTS

ROOT = sorted(MS_ROOTS)[0]

ROOT_WIN = "C:\\Program Files\\WindowsApps\\Microsoft.WindowsStore_1_x64__8wekyb3d8bbwe"


def blockmap(files, method=appx.SHA256):
    rows = []
    for name, data in files.items():
        blocks = "".join(
            f'<Block Hash="{base64.b64encode(hashlib.sha256(data[i:i + appx.BLOCK]).digest()).decode()}"/>'
            for i in range(0, len(data), appx.BLOCK))
        rows.append(f'<File Name="{name}" Size="{len(data)}" LfhSize="30">{blocks}</File>')
    return ('<?xml version="1.0" encoding="UTF-8"?>'
            f'<BlockMap xmlns="http://schemas.microsoft.com/appx/2010/blockmap" HashMethod="{method}">'
            + "".join(rows) + "</BlockMap>")


def make(tmp_path, data=b"x" * 70000, listed=None, method=appx.SHA256):
    root = tmp_path / "pkg"
    (root / "lib").mkdir(parents=True)
    (root / "lib" / "WinStore.App.dll").write_bytes(data)
    (root / "AppxBlockMap.xml").write_text(blockmap(listed if listed is not None else {"lib\\WinStore.App.dll": data}, method), encoding="utf-8")
    return str(root), str(root / "lib" / "WinStore.App.dll")


class Signer:
    def __init__(self, status="Ok", kind="Developer", bm="yes", root=ROOT):
        self.pkg = {"status": status, "kind": kind, "bm": bm, "root": root, "signer": "CN=Microsoft Corporation"}
        self.calls = 0

    def package(self, root):
        self.calls += 1
        return self.pkg


def test_package_root():
    assert appx.package_root(ROOT_WIN + "\\WinStore.App.dll") == ROOT_WIN
    assert appx.package_root("C:\\Program Files\\App\\a.dll") is None
    assert appx.package_root("C:\\Program Files\\WindowsApps\\a.dll") is None


def test_blockmap_match(tmp_path):
    root, f = make(tmp_path)
    assert appx.blockmap_problem(f, root) is None


def test_blockmap_changed_file(tmp_path):
    root, f = make(tmp_path)
    with open(f, "r+b") as h:
        h.seek(65536)
        h.write(b"y")
    assert appx.blockmap_problem(f, root) == "파일이 블록 해시 목록과 다름"


def test_blockmap_appended_data(tmp_path):
    root, f = make(tmp_path)
    with open(f, "ab") as h:
        h.write(b"z" * 10)
    assert appx.blockmap_problem(f, root) == "파일이 블록 해시 목록과 다름"


def test_blockmap_unlisted_file(tmp_path):
    root, f = make(tmp_path, listed={"other.dll": b"a"})
    assert appx.blockmap_problem(f, root) == "블록 해시 목록에 없는 파일"


def test_blockmap_unknown_hash_method(tmp_path):
    root, f = make(tmp_path, method="md5")
    assert appx.blockmap_problem(f, root) == "모르는 해시 방식"


def test_problem_needs_ok_microsoft_package(tmp_path, monkeypatch):
    root, f = make(tmp_path)
    monkeypatch.setattr(appx, "package_root", lambda p: root)
    assert appx.problem(f, Signer(), {}) is None   # Developer로 설치돼도 Microsoft 루트면 통과
    assert appx.problem(f, Signer(status="Tampered"), {}) == "패키지 상태 Tampered"
    assert appx.problem(f, Signer(bm="no"), {}) == "블록 해시 목록이 패키지 서명과 맞지 않음"
    assert appx.problem(f, Signer(root="AB" * 20), {}) == "패키지 서명이 Microsoft 루트로 이어지지 않음"


def test_problem_caches_package_status(tmp_path, monkeypatch):
    root, f = make(tmp_path)
    monkeypatch.setattr(appx, "package_root", lambda p: root)
    s, cache = Signer(), {}
    appx.problem(f, s, cache)
    appx.problem(f, s, cache)
    assert s.calls == 1


def test_problem_reads_blockmap_once_per_package(tmp_path, monkeypatch):
    root, f = make(tmp_path)
    monkeypatch.setattr(appx, "package_root", lambda p: root)
    reads = []
    real = appx.read_blockmap
    monkeypatch.setattr(appx, "read_blockmap", lambda r: reads.append(r) or real(r))
    cache = {}
    assert appx.problem(f, Signer(), cache) is None
    assert appx.problem(f, Signer(), cache) is None
    assert reads == [root]
