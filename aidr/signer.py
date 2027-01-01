"""Authenticode 서명 확인 (7주차). 상주 PowerShell 작업 프로세스 하나에 경로를 넘겨 서명 상태·서명자·루트 지문을 받는다.

- 카탈로그 서명(CatRoot의 .cat = Microsoft가 서명한 해시 목록)도 Get-AuthenticodeSignature가 같이 본다
- Windows가 "유효"라고 해도 믿지 않고 체인의 루트 지문을 직접 비교한다 (가짜 루트를 저장소에 넣는 공격)
- 파일마다 PowerShell을 새로 띄우면 1초씩 걸려서, 하나를 띄워 두고 한 줄씩 주고받는다
"""
import base64
import json
import re
import subprocess
import threading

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
    try { $pk = @{}; foreach ($x in (Get-AppxPackage -AllUsers)) { if ($x.InstallLocation) { $pk[$x.InstallLocation.ToLower()] = $x } }; $c = $pk.Count } catch { }
    $out.WriteLine((@{count = $c} | ConvertTo-Json -Compress))
    continue
  }
  if ($line.StartsWith('APPX|')) {
    $a = @{status = 'Error'; kind = ''; signer = ''; root = ''; bm = 'no'}
    try {
      $root = $line.Substring(5)
      if ($null -eq $pk) { $pk = @{}; foreach ($x in (Get-AppxPackage -AllUsers)) { if ($x.InstallLocation) { $pk[$x.InstallLocation.ToLower()] = $x } } }
      $p = $pk[$root.ToLower()]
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


class Signer:
    def __init__(self):
        enc = base64.b64encode(PS_SCRIPT.encode("utf-16-le")).decode("ascii")
        self._proc = subprocess.Popen(
            ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-EncodedCommand", enc],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, encoding="utf-8", bufsize=1)
        self._lock = threading.Lock()

    def check(self, path) -> dict:
        line = str(path).replace("\r", "").replace("\n", "")
        with self._lock:
            if self._proc.poll() is not None:
                raise SignerError("서명 확인 작업 프로세스가 끝남")
            self._proc.stdin.write(line + "\n")
            self._proc.stdin.flush()
            reply = self._proc.stdout.readline()
        try:
            return _clean(json.loads(reply))
        except (ValueError, AttributeError):
            raise SignerError("서명 확인 응답을 읽지 못함") from None

    def warm_packages(self) -> int:
        """설치된 Store 앱 패키지 목록을 한 번 읽어 둔다 (guard 시작 때, 포트 연결 전). 읽은 개수, 실패면 -1"""
        with self._lock:
            if self._proc.poll() is not None:
                raise SignerError("서명 확인 작업 프로세스가 끝남")
            self._proc.stdin.write("APPXLOAD\n")
            self._proc.stdin.flush()
            reply = self._proc.stdout.readline()
        try:
            return int(json.loads(reply).get("count", -1))
        except (ValueError, AttributeError, TypeError):
            return -1

    def package(self, root) -> dict:
        """Store 앱 패키지: 상태(Status), 서명 종류, 패키지 서명(p7x) 서명자·루트 지문, 블록 해시 목록이 서명과 맞는지(bm)"""
        line = "APPX|" + str(root).replace("\r", "").replace("\n", "")
        with self._lock:
            if self._proc.poll() is not None:
                raise SignerError("서명 확인 작업 프로세스가 끝남")
            self._proc.stdin.write(line + "\n")
            self._proc.stdin.flush()
            reply = self._proc.stdout.readline()
        try:
            data = json.loads(reply)
            out = {k: re.sub(r"[^A-Za-z]", "", str(data.get(k) or ""))[:30] for k in ("status", "kind", "bm")}
            out["signer"] = str(data.get("signer") or "")[:300]
            out["root"] = re.sub(r"[^0-9A-Fa-f]", "", str(data.get("root") or "")).upper()
            return out
        except (ValueError, AttributeError):
            raise SignerError("패키지 확인 응답을 읽지 못함") from None

    def close(self) -> None:
        if self._proc.poll() is None:
            self._proc.stdin.close()
            try:
                self._proc.wait(3)
            except subprocess.TimeoutExpired:
                self._proc.kill()
