"""Authenticode 서명 확인 (7주차). 상주 PowerShell 작업 프로세스 하나에 경로를 넘겨 서명 상태·서명자·루트 지문을 받는다.

- 카탈로그 서명(CatRoot의 .cat = Microsoft가 서명한 해시 목록)도 Get-AuthenticodeSignature가 같이 본다
- Windows가 "유효"라고 해도 믿지 않고 체인의 루트 지문을 직접 비교한다 (가짜 루트를 저장소에 넣는 공격)
- 파일마다 PowerShell을 새로 띄우면 1초씩 걸려서, 하나를 띄워 두고 한 줄씩 주고받는다
"""
import base64
import json
import math
import os
import queue
import re
import subprocess
import threading
import time

from aidr import deadline

# Microsoft 루트 인증서 지문. guard --baseline이 찍는 루트 분포로 확인한다
MS_ROOTS = frozenset({
    "3B1EFD3A66EA28B16697394703A72CA340A05BD5",   # Microsoft Root Certificate Authority 2010
    "8F43288AD272F3103B6FB1428485EA3014C0BCFE",   # Microsoft Root Certificate Authority 2011
    "CDD4EEAE6000AC7F40C3802C171E30148030C072",   # Microsoft Root Certificate Authority
})
MS_SIGNER = "O=Microsoft Corporation"

PS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$pk = $null
Add-Type -AssemblyName System.Security
$enc = New-Object System.Text.UTF8Encoding $false
$in = New-Object System.IO.StreamReader([Console]::OpenStandardInput(), $enc)
$out = New-Object System.IO.StreamWriter([Console]::OpenStandardOutput(), $enc)
$out.AutoFlush = $true
while ($null -ne ($line = $in.ReadLine())) {
  if ($line -eq 'APPXLOAD') {
    $c = -1
    try { $t = @{}; foreach ($x in (Get-AppxPackage -AllUsers)) { if ($x.InstallLocation) { $t[$x.InstallLocation.ToLower()] = $x } }; $pk = $t; $c = $pk.Count } catch { $pk = $null }
    $out.WriteLine((@{count = $c} | ConvertTo-Json -Compress))
    continue
  }
  if ($line.StartsWith('APPX|')) {
    $a = @{status = 'Error'; kind = ''; signer = ''; root = ''; bm = 'no'}
    try {
      $root = $line.Substring(5)
      if ($null -eq $pk) {
        try { $t = @{}; foreach ($x in (Get-AppxPackage -AllUsers)) { if ($x.InstallLocation) { $t[$x.InstallLocation.ToLower()] = $x } }; $pk = $t }
        catch { $a.status = 'NoList'; $out.WriteLine(($a | ConvertTo-Json -Compress)); continue }
      }
      $p = $pk[$root.ToLower()]
      if (-not $p -or [string]$p.Status -ne 'Ok') {
        # 시작 뒤 설치·업데이트된 패키지(버전이 붙은 새 폴더)는 목록에 없다. 그 패키지 이름만 다시 조회 (9차 검증 1)
        # 목록에 있어도 Ok가 아니면(설치·업데이트 처리 중 등) 지금 상태를 다시 본다 (10차 검증 1)
        try {
          $name = (Split-Path $root -Leaf).Split('_')[0]
          foreach ($x in (Get-AppxPackage -AllUsers -Name $name)) { if ($x.InstallLocation) { $pk[$x.InstallLocation.ToLower()] = $x } }
          $p = $pk[$root.ToLower()]
        } catch { }
      }
      if ($p) { $a.status = [string]$p.Status; $a.kind = [string]$p.SignatureKind } else { $a.status = 'NotFound' }
      $sig = [IO.File]::ReadAllBytes((Join-Path $root 'AppxSignature.p7x'))
      if ($sig.Length -gt 4 -and [Text.Encoding]::ASCII.GetString($sig, 0, 4) -eq 'PKCX') {
        $cms = New-Object System.Security.Cryptography.Pkcs.SignedCms
        $cms.Decode($sig[4..($sig.Length - 1)])
        $cms.CheckSignature($true)
        $cert = $cms.SignerInfos[0].Certificate
        $a.signer = $cert.Subject
        $ch = New-Object System.Security.Cryptography.X509Certificates.X509Chain
        $ch.ChainPolicy.RevocationMode = 'NoCheck'
        [void]$ch.ChainPolicy.ExtraStore.AddRange($cms.Certificates)
        [void]$ch.Build($cert)
        $n = $ch.ChainElements.Count
        if ($n -gt 0) { $a.root = $ch.ChainElements[$n - 1].Certificate.Thumbprint }
        $want = (Get-FileHash -LiteralPath (Join-Path $root 'AppxBlockMap.xml') -Algorithm SHA256).Hash
        $hex = [BitConverter]::ToString($cms.ContentInfo.Content).Replace('-', '')
        $i = $hex.IndexOf('4158424D')
        if ($i -ge 0 -and ($i % 2) -eq 0 -and $hex.Length -ge $i + 72 -and $hex.Substring($i + 8, 64) -eq $want) { $a.bm = 'yes' }
      }
    } catch { }
    $out.WriteLine(($a | ConvertTo-Json -Compress))
    continue
  }
  $r = @{status = 'Error'; type = ''; signer = ''; root = ''}
  try {
    $s = Get-AuthenticodeSignature -LiteralPath $line
    $r.status = [string]$s.Status
    $r.type = [string]$s.SignatureType
    if ($s.SignerCertificate) {
      $r.signer = $s.SignerCertificate.Subject
      $ch = New-Object System.Security.Cryptography.X509Certificates.X509Chain
      $ch.ChainPolicy.RevocationMode = 'NoCheck'
      [void]$ch.Build($s.SignerCertificate)
      $n = $ch.ChainElements.Count
      if ($n -gt 0) { $r.root = $ch.ChainElements[$n - 1].Certificate.Thumbprint }
    }
  } catch { }
  $out.WriteLine(($r | ConvertTo-Json -Compress))
}
"""


class SignerError(Exception):
    pass


def _clean(sig: dict) -> dict:
    out = {k: str(sig.get(k) or "") for k in ("status", "type", "signer", "root")}
    out["status"] = re.sub(r"[^A-Za-z]", "", out["status"])[:30]
    out["root"] = re.sub(r"[^0-9A-Fa-f]", "", out["root"]).upper()
    return out


def official(sig: dict) -> bool:
    return problem(sig) is None


def problem(sig: dict) -> str | None:
    """Microsoft 공식 파일이 아니면 이유, 맞으면 None"""
    if sig["status"] == "NotSigned":
        return "서명 없음"
    if sig["status"] != "Valid":
        return f"서명 상태 이상({sig['status'] or '확인 실패'})"
    if MS_SIGNER not in sig["signer"]:
        return "Microsoft가 아닌 서명자"
    if sig["root"] not in MS_ROOTS:
        return "Microsoft 루트 인증서가 아님"
    return None


TURN_WAIT = 4    # 서명 확인 차례를 기다리는 최대 초
MIN_ASK = 1.0    # 실행 검사 요청에 이만큼도 안 남았으면 묻지 않는다 (작은 파일은 보통 0.1초 안에 답이 온다)
BIG_FILE = 200 * 1024 * 1024   # 이보다 큰 파일만 답을 요청의 남은 시간까지 기다린다 (msedge.dll 386MB는 한가해도 3.9초)
REPLY_WAIT = 4   # 차례를 얻은 뒤 PowerShell 답을 기다리는 최대 초. 둘을 합쳐도 드라이버가 스스로 막는 10초보다 짧게
LOAD_WAIT = 120  # guard 시작 때 Store 앱 패키지 목록 읽기 (포트 연결 전이라 길어도 됨)
STORE_BACKOFF = 600   # 목록 읽기가 실패하면 이만큼(초) Store 앱 확인은 바로 막고 목록을 다시 읽지 않는다 (7차 검증 3)


class SignerBusy(SignerError):
    pass


class SignerTimeout(SignerBusy):
    """답을 기다리다 시간이 다 됨 (바로 실패와 구분: 시작 때 다시 시도할지 정하려고)"""


def _launch(script=None):
    enc = base64.b64encode((script or PS_SCRIPT).encode("utf-16-le")).decode("ascii")
    return subprocess.Popen(
        ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-EncodedCommand", enc],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, encoding="utf-8", bufsize=1)


class Signer:
    """상주 PowerShell 하나와 한 줄씩 주고받는다. 한 번에 하나만.

    guard는 파일을 잡은 채 부르므로 어디서도 끝없이 기다리지 않는다 (3·4차 검증):
    차례는 TURN_WAIT, 답은 REPLY_WAIT까지. 답이 안 오면 작업 프로세스를 끝내고 새로 띄운 뒤 SignerBusy.
    """

    def __init__(self, launch=_launch):
        self._launch = launch
        self._lock = threading.Lock()
        self._warm = False      # warm_packages를 한 번 했으면 다시 띄운 뒤에도 Store 앱 목록을 다시 읽는다
        self._loading = False   # 뒤에서 목록을 다시 읽는 중. 그동안 온 요청은 바로 SignerBusy (6차 검증 1)
        self.load_failed = False
        self._no_store_until = 0.0   # 이 시각(monotonic)까지 Store 앱 확인은 바로 SignerBusy
        self.restarts = 0
        self._start()

    def _start(self):
        self._proc = self._launch()
        self._replies = queue.Queue()
        threading.Thread(target=self._read, args=(self._proc, self._replies), daemon=True).start()

    @staticmethod
    def _read(proc, replies):
        """작업 프로세스의 답을 줄마다 큐에 넣는다 (readline이 멈춰도 부르는 쪽은 기다리는 시간을 정할 수 있게)."""
        try:
            for line in iter(proc.stdout.readline, ""):
                replies.put(line)
        except (OSError, ValueError):
            pass
        replies.put(None)   # 끝남

    def _restart(self, rewarm=True):
        """멈췄거나 죽은 작업 프로세스를 새로 띄운다 (차례를 가진 채 부른다). 띄우기에 실패하면 다음 요청에서 다시 해 본다."""
        self.restarts += 1
        try:
            self._proc.kill()
        except OSError:
            pass
        try:
            self._start()
        except OSError:
            return
        if rewarm and self._warm and not self._loading and time.monotonic() >= self._no_store_until:
            # 새 프로세스는 Store 앱 목록이 비어 있다. 뒤에서 LOAD_WAIT까지 다시 읽고, 그동안 온 요청은
            # 바로 SignerBusy(검토 필요로 막고 기록)가 된다 (5차 검증 2: 4초 안에 못 읽으면 영영 못 채우던 것).
            # 목록 읽기는 하나만 예약한다. 그 사이 끼어든 요청이 4초 제한으로 또 다시 띄우던 것 (6차 검증 1)
            self._loading = True
            try:
                threading.Thread(target=self._load, daemon=True).start()
            except RuntimeError:
                self._loading = False   # 스레드를 못 띄우면 표시가 남아 영영 막히던 것 (7차 검증 2)

    def _load(self):
        """목록 읽기에 실패하면 다시 띄우되 또 읽지는 않는다 (rewarm=False: 늘 죽는 프로세스에서 끝없이 반복하지 않게)."""
        try:
            self._loaded(self._ask("APPXLOAD", LOAD_WAIT, turn=LOAD_WAIT, rewarm=False, loading=True))
        except SignerError:
            self._store_failed()
        finally:
            self._loading = False

    def _loaded(self, reply):
        """APPXLOAD 답 → 개수. PowerShell이 못 읽었다고(-1) 답한 것도 실패로 친다 (8차 검증 1). 성공하면 막기를 푼다."""
        try:
            count = int(json.loads(reply).get("count", -1))
        except (ValueError, AttributeError, TypeError):
            count = -1
        if count < 0:
            self._store_failed()
        else:
            self._no_store_until = 0.0
        return count

    def _store_failed(self):
        """목록을 못 읽었다: 한동안 Store 앱 확인은 바로 막는다. 그때마다 목록을 다시 읽느라 (최대 2분)
        서명 확인이 필요한 다른 실행까지 막던 것 (7차 검증 3)."""
        self.load_failed = True
        self._no_store_until = time.monotonic() + STORE_BACKOFF

    def _ask(self, line, wait=None, turn=None, rewarm=True, loading=False, long_reply=False):
        store = line.startswith("APPX|")
        if store and time.monotonic() < self._no_store_until:
            raise SignerBusy("Store 앱 목록을 읽지 못해 잠시 Store 앱 확인을 막음")
        if self._loading and not loading:
            raise SignerBusy("Store 앱 목록을 다시 읽는 중")
        # 실행 검사 요청 안이면 그 요청의 남은 시간에 맞춘다 (0.1.4 3·4차 검증):
        # MIN_ASK도 안 남았으면 묻지 않고, 차례는 MIN_ASK를 남기고 기다리고, 답은 남은 시간까지 기다린다.
        # 답을 4초로 자르면 큰 서명 파일(msedge.dll 386MB는 한가해도 3.9초)이 막히고,
        # 답 시간 4초를 통째로 남기려 하면 해시가 5.5초를 넘은 정상 프로그램이 묻지도 못했다
        left = deadline.left()
        if left < MIN_ASK:
            raise SignerBusy("실행 검사 시간이 모자라 서명 확인을 못 함")
        if not self._lock.acquire(timeout=min(turn or TURN_WAIT, left - MIN_ASK)):
            raise SignerBusy("서명 확인 차례를 기다리다 시간 초과")
        if store and self._loading and not loading:
            # 표시가 켜지기 전부터 기다리던 Store 앱 요청이 목록 읽기보다 먼저 차례를 얻은 경우 (7차 검증 1).
            # 목록 없이 물으면 4초를 넘겨 또 다시 띄운다. 일반 확인은 목록이 필요 없어 그대로 보낸다
            self._lock.release()
            raise SignerBusy("Store 앱 목록을 다시 읽는 중")
        try:
            try:
                if self._proc.poll() is not None:
                    raise OSError("끝남")
                self._proc.stdin.write(line + "\n")
                self._proc.stdin.flush()
            except (OSError, ValueError):
                # 스스로 죽었거나 쓰기가 실패함 → 다시 띄운다. 오류만 내면 guard를 다시 켤 때까지 계속 막혔다 (5차 검증 1·3)
                self._restart(rewarm)
                raise SignerBusy("서명 확인 작업 프로세스가 끝나 다시 띄움") from None
            left = deadline.left()   # 차례를 기다린 시간은 이미 빠져 있다
            if left == math.inf:
                reply_wait = wait or REPLY_WAIT
            elif long_reply:
                reply_wait = max(left, MIN_ASK / 10)   # 큰 파일: 남은 시간까지
            else:
                # 작은 파일은 4초를 넘기면 멈춘 것으로 본다. 남은 시간까지 기다리면 멈춘 확인 하나가 차례를 9.5초 쥐어
                # 뒤의 정상 요청까지 막혔다 (0.1.4 5차 검증 1)
                reply_wait = max(min(wait or REPLY_WAIT, left), MIN_ASK / 10)
            try:
                reply = self._replies.get(timeout=reply_wait)
            except queue.Empty:
                self._restart(rewarm)   # 멈춘 작업 프로세스를 그대로 두면 다음 확인도 모두 막힌다
                raise SignerTimeout("서명 확인 응답 시간 초과 (작업 프로세스를 다시 띄움)") from None
            if reply is None:
                self._restart(rewarm)
                raise SignerBusy("서명 확인 작업 프로세스가 끝나 다시 띄움")
            return reply
        finally:
            self._lock.release()

    def check(self, path) -> dict:
        try:
            big = os.path.getsize(path) > BIG_FILE
        except (OSError, ValueError, TypeError):
            big = False
        reply = self._ask(str(path).replace("\r", "").replace("\n", ""), long_reply=big)
        try:
            return _clean(json.loads(reply))
        except (ValueError, AttributeError):
            raise SignerError("서명 확인 응답을 읽지 못함") from None

    def warm_packages(self) -> int:
        """설치된 Store 앱 패키지 목록을 한 번 읽어 둔다 (guard 시작 때, 포트 연결 전). 읽은 개수, 실패면 -1"""
        self._warm = True
        for _ in range(2):   # 시작 때 한 번 실패로 10분 막지 않게 한 번 더 (8차 검증 2). 처음 것이 죽었으면 새로 띄운 것으로
            try:
                count = self._loaded(self._ask("APPXLOAD", LOAD_WAIT, rewarm=False))
            except SignerTimeout:
                self._store_failed()
                return -1   # 시간 초과는 다시 해도 또 LOAD_WAIT를 다 기다린다 → 한 번으로 끝 (9차 검증 2: 시작이 4분 늦던 것)
            except (SignerError, OSError):
                self._store_failed()
                count = -1
            if count >= 0:
                return count
        return -1

    def package(self, root) -> dict:
        """Store 앱 패키지: 상태(Status), 서명 종류, 패키지 서명(p7x) 서명자·루트 지문, 블록 해시 목록이 서명과 맞는지(bm)"""
        reply = self._ask("APPX|" + str(root).replace("\r", "").replace("\n", ""))
        try:
            data = json.loads(reply)
            if data.get("status") == "NoList":
                # 목록을 못 읽어 판정할 수 없음. 결과로 돌려주면 appx가 그 앱을 '의심'으로 기억해 계속 막는다 (8차 검증 1)
                self._store_failed()
                raise SignerBusy("Store 앱 목록을 읽지 못해 잠시 Store 앱 확인을 막음")
            out = {k: re.sub(r"[^A-Za-z]", "", str(data.get(k) or ""))[:30] for k in ("status", "kind", "bm")}
            out["signer"] = str(data.get("signer") or "")[:300]
            out["root"] = re.sub(r"[^0-9A-Fa-f]", "", str(data.get("root") or "")).upper()
            return out
        except (ValueError, AttributeError):
            raise SignerError("패키지 확인 응답을 읽지 못함") from None

    def close(self) -> None:
        if self._proc.poll() is None:
            try:
                self._proc.stdin.close()
            except OSError:
                pass
            try:
                self._proc.wait(3)
            except subprocess.TimeoutExpired:
                self._proc.kill()
