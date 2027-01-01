"""Store 앱(C:\\Program Files\\WindowsApps) 파일 확인 (1/1 통합 테스트에서 추가).

Store 앱 DLL은 파일마다 서명하지 않고 패키지 전체에 서명한다. 그래서 파일 하나만 보면 "서명 없음"이다.
폴더를 믿지 않고, 파일에서 Microsoft 루트까지 끊김 없이 확인된 것만 통과시킨다.
- 파일 ↔ AppxBlockMap.xml: 64KB 블록마다 SHA-256
- AppxBlockMap.xml ↔ AppxSignature.p7x: 서명 안의 블록 해시 목록 해시(AXBM)와 실제 목록 파일
- AppxSignature.p7x: 서명 검증 + 인증서 체인 루트가 고정한 Microsoft 루트 (Store 앱은 Microsoft Store가, 런타임 패키지는 Microsoft가 서명)
- 패키지 상태 Ok (Windows가 손상·변조로 보지 않음)
서명 종류(SignatureKind)는 설치 경로(Store/직접 설치)라 기준으로 쓰지 않는다 (1/1: Microsoft가 서명한 Windows App SDK가 Developer로 나옴)
하나라도 어긋나면 이유를 돌려준다 (부르는 쪽이 차단 + 확인).
"""
import base64
import hashlib
import xml.etree.ElementTree as ET
from pathlib import Path

from aidr.signer import MS_ROOTS

WINDOWSAPPS = "c:\\program files\\windowsapps\\"
SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
BLOCK = 64 * 1024


def package_root(p: str) -> str | None:
    """WindowsApps 아래 파일이면 패키지 폴더 경로, 아니면 None"""
    if not p.lower().startswith(WINDOWSAPPS):
        return None
    rest = p[len(WINDOWSAPPS):]
    if "\\" not in rest or not rest.split("\\", 1)[0]:
        return None
    return p[:len(WINDOWSAPPS)] + rest.split("\\", 1)[0]


def blockmap_problem(path: str, root: str) -> str | None:
    """파일이 패키지 블록 해시 목록과 같으면 None, 아니면 이유"""
    rel = path[len(root) + 1:].replace("/", "\\").lower()
    try:
        bm = ET.parse(Path(root) / "AppxBlockMap.xml").getroot()
    except (OSError, ET.ParseError):
        return "블록 해시 목록을 못 읽음"
    if bm.get("HashMethod") != SHA256:
        return "모르는 해시 방식"
    ns = bm.tag.split("}")[0] + "}" if bm.tag.startswith("{") else ""
    entry = next((f for f in bm.iter(ns + "File") if f.get("Name", "").lower() == rel), None)
    if entry is None:
        return "블록 해시 목록에 없는 파일"
    blocks = [b.get("Hash", "") for b in entry.iter(ns + "Block")]
    try:
        size = int(entry.get("Size", "-1"))
        total = n = 0
        with open(path, "rb") as f:
            while chunk := f.read(BLOCK):
                if n >= len(blocks) or base64.b64encode(hashlib.sha256(chunk).digest()).decode() != blocks[n]:
                    return "파일이 블록 해시 목록과 다름"
                total += len(chunk)
                n += 1
    except (OSError, ValueError):
        return "파일을 못 읽음"
    if n != len(blocks) or total != size:
        return "파일이 블록 해시 목록과 다름"
    return None


def problem(path: str, signer, packages: dict) -> str | None:
    """Store 앱 파일을 공식 확인으로 통과시킬 수 있으면 None, 아니면 이유. packages는 패키지 상태 캐시"""
    root = package_root(path)
    if root is None:
        return "Store 앱 폴더가 아님"
    why = blockmap_problem(path, root)
    if why:
        return why
    if root not in packages:
        packages[root] = signer.package(root)
    pkg = packages[root]
    if pkg["status"] != "Ok":
        return f"패키지 상태 {pkg['status'] or '확인 실패'}"
    if pkg["bm"] != "yes":
        return "블록 해시 목록이 패키지 서명과 맞지 않음"
    if pkg["root"] not in MS_ROOTS:
        return "패키지 서명이 Microsoft 루트로 이어지지 않음"
    return None
