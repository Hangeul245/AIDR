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
$enc = New-Object System.Text.UTF8Encoding $false
$in = New-Object System.IO.StreamReader([Console]::OpenStandardInput(), $enc)
$out = New-Object System.IO.StreamWriter([Console]::OpenStandardOutput(), $enc)
$out.AutoFlush = $true
while ($null -ne ($line = $in.ReadLine())) {
  if ($line.StartsWith('APPX|')) {
    $a = @{status = 'Error'; kind = ''}
    try {
      $root = $line.Substring(5)
      $p = Get-AppxPackage -AllUsers | Where-Object { $_.InstallLocation -eq $root } | Select-Object -First 1
      if ($p) { $a.status = [string]$p.Status; $a.kind = [string]$p.SignatureKind } else { $a.status = 'NotFound' }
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

    def package(self, root) -> dict:
        """Store 앱 패키지의 무결성 상태(Status)와 서명 종류(SignatureKind). 영문자만 남긴다"""
        line = "APPX|" + str(root).replace("\r", "").replace("\n", "")
        with self._lock:
            if self._proc.poll() is not None:
                raise SignerError("서명 확인 작업 프로세스가 끝남")
            self._proc.stdin.write(line + "\n")
            self._proc.stdin.flush()
            reply = self._proc.stdout.readline()
        try:
            data = json.loads(reply)
            return {k: re.sub(r"[^A-Za-z]", "", str(data.get(k) or ""))[:30] for k in ("status", "kind")}
        except (ValueError, AttributeError):
            raise SignerError("패키지 확인 응답을 읽지 못함") from None

    def close(self) -> None:
        if self._proc.poll() is None:
            self._proc.stdin.close()
            try:
                self._proc.wait(3)
            except subprocess.TimeoutExpired:
                self._proc.kill()
