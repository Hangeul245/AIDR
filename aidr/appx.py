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
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from aidr import deadline
from aidr.signer import MIN_ASK, MS_ROOTS, REPLY_WAIT, TURN_WAIT, SignerBusy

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


def read_blockmap(root: str):
    """{소문자 상대 경로: (크기, [블록 해시])}, 못 읽으면 이유 문자열"""
    try:
        bm = ET.parse(Path(root) / "AppxBlockMap.xml").getroot()
    except (OSError, ET.ParseError):
        return "블록 해시 목록을 못 읽음"
    if bm.get("HashMethod") != SHA256:
        return "모르는 해시 방식"
    ns = bm.tag.split("}")[0] + "}" if bm.tag.startswith("{") else ""
    files = {}
    for f in bm.iter(ns + "File"):
        try:
            files[f.get("Name", "").lower()] = (int(f.get("Size", "-1")), [b.get("Hash", "") for b in f.iter(ns + "Block")])
        except ValueError:
            continue
    return files


def blockmap_problem(path: str, root: str, blockmap=None) -> str | None:
    """파일이 패키지 블록 해시 목록과 같으면 None, 아니면 이유. blockmap은 read_blockmap 결과(없으면 읽음)"""
    files = read_blockmap(root) if blockmap is None else blockmap
    if isinstance(files, str):
        return files
    entry = files.get(path[len(root) + 1:].replace("/", "\\").lower())
    if entry is None:
        return "블록 해시 목록에 없는 파일"
    size, blocks = entry
    total = n = 0
    try:
        with open(path, "rb") as f:
            while chunk := f.read(BLOCK):
                if n >= len(blocks) or base64.b64encode(hashlib.sha256(chunk).digest()).decode() != blocks[n]:
                    return "파일이 블록 해시 목록과 다름"
                total += len(chunk)
                n += 1
    except OSError:
        return "파일을 못 읽음"
    if n != len(blocks) or total != size:
        return "파일이 블록 해시 목록과 다름"
    return None


RETRY_SECONDS = 5   # 통과 못 한 패키지 결과를 다시 묻기까지 (설치가 끝나면 곧 풀리고, 한꺼번에 몰려도 한 번만 묻게)
# 같은 패키지를 먼저 묻는 요청의 답을 기다리는 최대 초. 먼저 묻는 쪽이 서명 확인(차례+답)을 다 쓰는 만큼 기다리고,
# 기다린 쪽은 직접 묻지 않는다 → 어느 쪽이든 드라이버 10초 안 (0.1.4 2차 검증 1: 1.5초라 바쁠 때 정상 앱이 막히던 것)
ASK_WAIT = TURN_WAIT + REPLY_WAIT + 0.5
_locks_guard = threading.Lock()


def problem(path: str, signer, packages: dict, clock=time.monotonic) -> str | None:
    """Store 앱 파일을 공식 확인으로 통과시킬 수 있으면 None, 아니면 이유. packages는 패키지 상태 캐시"""
    root = package_root(path)
    if root is None:
        return "Store 앱 폴더가 아님"
    key = ("blockmap", root)
    bm = packages.get(key)
    if bm is None:
        bm = read_blockmap(root)
        if not isinstance(bm, str):
            packages[key] = bm   # 읽기에 성공한 것만 기억한다. 설치 중이라 못 읽은 것까지 남기면 계속 막혔다 (10차 검증 1)
    why = blockmap_problem(path, root, bm)
    if why:
        return why
    pkg = packages.get(root) or _held(packages, root, clock)
    if pkg is None:
        # 같은 패키지는 한 번에 하나만 묻는다. 동시에 온 파일(guard는 요청마다 스레드)이 기억되기 전에 각자 물으러 가서
        # 서명 확인 차례가 밀리고 다른 실행까지 막혔다 (0.1.4 검증 1). 누구든 남은 시간 안에서 잠금을 기다리고,
        # 얻으면 기억된 결과를 먼저 보고 없을 때만 묻는다. 앞 요청이 답 없이 끝나도 기다리던 요청들이 차례로 물을 수 있다
        # (0.1.4 5차 검증 2). 서명 확인도 남은 시간 안에서만 기다리므로 드라이버 10초를 넘지 않는다
        lock = _lock_for(packages, root)
        wait = min(ASK_WAIT, deadline.left() - MIN_ASK)   # 물을 시간(MIN_ASK)은 남긴다
        if wait <= 0 or not lock.acquire(timeout=wait):
            raise SignerBusy("같은 Store 앱 패키지 확인이 끝나지 않음")
        try:
            pkg = packages.get(root) or _held(packages, root, clock) or _ask(packages, root, signer, clock)
        finally:
            lock.release()   # 예외가 나도 푼다
    return package_problem(pkg)


def _ask(packages, root, signer, clock):
    """PowerShell에 묻고 기억한다 (잠금을 쥔 채로 부른다)"""
    pkg = signer.package(root)
    if package_problem(pkg) is None:
        packages[root] = pkg   # 세 가지 확인을 다 통과한 것만 오래 기억한다. 상태만 Ok이고 서명 파일을 못 읽은
        packages.pop(("retry", root), None)   # 결과까지 남기면 계속 막혔다 (11차 검증 2, 9·10차 검증 1)
    else:
        packages[("retry", root)] = (clock(), pkg)
    return pkg


def _held(packages, root, clock):
    """통과 못 한 결과는 잠깐만 쓴다 (11차 검증 1). 지났으면 None"""
    held = packages.get(("retry", root))
    if held is not None and clock() - held[0] < RETRY_SECONDS:
        return held[1]
    return None


def _lock_for(packages, root):
    with _locks_guard:
        return packages.setdefault(("lock", root), threading.Lock())


def package_problem(pkg) -> str | None:
    """패키지 확인 결과 → 통과 못 하는 이유, 통과면 None"""
    if pkg["status"] != "Ok":
        return f"패키지 상태 {pkg['status'] or '확인 실패'}"
    if pkg["bm"] != "yes":
        return "블록 해시 목록이 패키지 서명과 맞지 않음"
    if pkg["root"] not in MS_ROOTS:
        return "패키지 서명이 Microsoft 루트로 이어지지 않음"
    return None
