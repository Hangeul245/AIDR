# AIDR 실행 환경 확인·설치 (설치 프로그램이 부름, 따로 다시 실행해도 됨)
# 1. VC++ 런타임  2. Python 3.13  3. venv + 패키지 (설치 파일에 든 wheel만, 인터넷·git 필요 없음)
# 4. 모델 복사 (C:\airm\models, 이미 있는 파일은 안 덮음)  5. 결과 폴더  6. 실제로 한 번 실행해 확인
# 없는 것만 설치한다. 실패하면 0이 아닌 코드로 끝나고 C:\airm\cache\setup.log에 남긴다
param([Parameter(Mandatory = $true)][string]$App)

$ErrorActionPreference = "Continue"   # pip 경고(stderr)에 멈추지 않게. 실패는 종료 코드로 본다
$env:PYTHONIOENCODING = "utf-8"       # 영어 Windows에서도 파이썬 출력이 UTF-8
$Airm = "C:\airm"
New-Item -ItemType Directory -Force -Path "$Airm\cache", "$Airm\quarantine", "$Airm\models", "$Airm\rules", "$Airm\feeds" | Out-Null
$Log = "$Airm\cache\setup.log"
# 설치 화면(NSIS)은 명령 출력의 한글을 못 읽어서(?로 깨짐) 진행 내용을 UTF-16 파일에 따로 쓰고, 끝난 뒤 설치 화면이 읽어 보여 준다
$Progress = "$Airm\cache\setup_progress.txt"
$Utf16 = New-Object System.Text.UnicodeEncoding($false, $false)
[IO.File]::WriteAllText($Progress, "", $Utf16)

function Say($text) {
    $line = "{0} {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $text
    Write-Output $text
    Add-Content -Path $Log -Value $line -Encoding UTF8
    [IO.File]::AppendAllText($Progress, $text + "`r`n", $Utf16)
}

# 외부 명령의 출력을 로그(UTF-8)에 붙인다. PowerShell 5.1의 >> 는 UTF-16으로 써서 UTF-8 로그가 섞이므로 쓰지 않는다
function Run-Logged([string]$exe, [string[]]$argv) {
    $out = & $exe @argv 2>&1 | Out-String
    $code = $LASTEXITCODE
    if ($out.Trim()) { Add-Content -Path $Log -Value $out.TrimEnd() -Encoding UTF8 }
    return $code
}

function Fail($code, $text) {
    Say "실패: $text"
    exit $code
}

function Has-Winget { [bool](Get-Command winget -ErrorAction SilentlyContinue) }

function Winget-Install($id, $extra) {
    if (-not (Has-Winget)) { return $false }
    $wargs = @("install", "-e", "--id", $id, "--silent", "--accept-package-agreements", "--accept-source-agreements") + $extra
    $p = Start-Process -FilePath "winget" -ArgumentList $wargs -Wait -PassThru -WindowStyle Hidden
    Say "  winget $id 끝 (코드 $($p.ExitCode))"
    return $true
}

Say "AIDR 실행 환경 확인 시작: $App"
if (-not (Test-Path "$App\aidr\__main__.py")) { Fail 10 "AIDR 파일이 없음 ($App)" }

# 1. VC++ 런타임 (lightgbm이 씀)
function Has-VCRedist {
    foreach ($k in "HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\x64") {
        $v = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
        if ($v -and $v.Installed -eq 1) { return $true }
    }
    return $false
}
if (Has-VCRedist) { Say "1/6 VC++ 런타임: 있음" }
else {
    Say "1/6 VC++ 런타임: 없음, 설치 (관리자 확인 창이 뜰 수 있음)"
    if (-not (Winget-Install "Microsoft.VCRedist.2015+.x64" @())) { Fail 11 "winget이 없음. https://aka.ms/vs/17/release/vc_redist.x64.exe 를 받아 설치한 뒤 다시 실행" }
    if (-not (Has-VCRedist)) { Fail 11 "VC++ 런타임 설치가 확인되지 않음" }
    Say "  설치됨"
}

# 2. Python 3.13
function Find-Python {
    $cands = @("$env:LOCALAPPDATA\Programs\Python\Python313\python.exe", "$env:ProgramFiles\Python313\python.exe")
    $py = Get-Command py -ErrorAction SilentlyContinue
    if ($py) {
        try { $exe = (& py -3.13 -c "import sys; print(sys.executable)" 2>$null); if ($LASTEXITCODE -eq 0 -and $exe) { $cands = @($exe.Trim()) + $cands } } catch { }
    }
    foreach ($c in $cands) { if ($c -and (Test-Path $c)) { return $c } }
    return $null
}
$Python = Find-Python
if ($Python) { Say "2/6 Python 3.13: 있음" }
else {
    Say "2/6 Python 3.13: 없음, 설치"
    if (-not (Winget-Install "Python.Python.3.13" @("--scope", "user"))) { Fail 12 "winget이 없음. python.org에서 Python 3.13를 설치한 뒤 다시 실행" }
    $Python = Find-Python
    if (-not $Python) { Fail 12 "Python 3.13 설치가 확인되지 않음" }
    Say "  설치됨"
}

# 3. venv + 패키지
$Venv = "$App\.venv"
$VPy = "$Venv\Scripts\python.exe"
if (-not (Test-Path $VPy)) {
    Say "3/6 가상 환경 만들기"
    if ((Run-Logged $Python @("-m", "venv", $Venv)) -ne 0) { Fail 13 "가상 환경을 만들지 못함" }
} else { Say "3/6 가상 환경: 있음" }
Say "  패키지 설치 (설치 파일에 든 것만 씀)"
$pipArgs = @("-m", "pip", "install", "--disable-pip-version-check", "--no-input")
$wheels = @(Get-ChildItem -Path "$App\wheels" -Filter *.whl -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
if ($wheels.Count -gt 0) {
    # requirements.txt의 git 주소 패키지(thrember 등)는 pip가 wheel 폴더를 무시하고 git에서 빌드하려 한다.
    # 그래서 설치 파일에 든 wheel 파일을 직접 설치한다 (인터넷·git·빌드 도구 필요 없음)
    $pipArgs += @("--no-index", "--find-links", "$App\wheels") + $wheels
} else {
    $pipArgs += @("-r", "$App\requirements.txt")
}
if ((Run-Logged $VPy $pipArgs) -ne 0) { Fail 14 "패키지 설치 실패 (자세한 내용은 로그)" }

# 4. 모델
if (Test-Path "$App\models") {
    $n = 0
    Get-ChildItem -Path "$App\models" -File | ForEach-Object {
        $dst = Join-Path "$Airm\models" $_.Name
        if (-not (Test-Path $dst)) { Copy-Item $_.FullName $dst; $n++ }
    }
    Say "4/6 모델: 새로 복사 $n개 (이미 있는 건 그대로)"
} else { Say "4/6 모델: 설치 파일에 없음, ML 판정 없이 동작" }
if ((Test-Path "$App\capa-rules") -and -not (Test-Path "$Airm\rules\capa")) {
    Copy-Item "$App\capa-rules" "$Airm\rules\capa" -Recurse
    Say "  capa 규칙 복사 (에뮬레이션 분석용)"
}

# 4-2. 파서 격리(AppContainer): 의심 파일을 뜯어보는 코드를 권한 0개·네트워크 없음 상태로 돌린다 (1/2 감사 10)
# 설치 파일에 든 임베디드 Python이 이 설치본의 패키지를 쓰게 ._pth를 고치고, 격리 프로필과 폴더 권한을 만든다
# capa 규칙을 복사한 뒤에 해야 그 폴더에도 권한이 들어간다
$Embed = "$App\embed-python"
$Pth = Get-ChildItem -Path $Embed -Filter "python3*._pth" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($Pth -and (Test-Path "$Embed\python.exe")) {
    $lines = @(Get-Content $Pth.FullName | Where-Object { $_ -notmatch "site-packages" })
    $lines += "$Venv\Lib\site-packages"
    [IO.File]::WriteAllText($Pth.FullName, ($lines -join "`r`n") + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
    Push-Location $App
    # setup이 권한을 준 뒤 점검(status)까지 하고, 통과했을 때만 준비됨 표시를 남긴다 (앱·guard가 그 표시를 본다)
    $sb = Run-Logged $VPy @("-m", "aidr.sandbox", "setup")
    Pop-Location
    if ($sb -eq 0) { Say "  파서 격리(AppContainer): 준비됨" }
    else { Say "  파서 격리(AppContainer): 준비 실패, 격리 없이 동작 (앱에 '꺼짐'으로 보임, 자세한 내용은 로그)" }
} else { Say "  파서 격리(AppContainer): 설치 파일에 임베디드 Python 없음, 격리 없이 동작" }

# 5. 결과 폴더
Say "5/6 결과 폴더: $Airm (검사 기록, 격리함, 캐시)"

# 6. 실제로 한 번 실행
Push-Location $App
$out = & $VPy -m aidr state 2>&1 | Out-String   # 성공하면 화면 JSON, 실패하면 파이썬 오류
$code = $LASTEXITCODE
Pop-Location
if ($code -ne 0) { Add-Content -Path $Log -Value $out.TrimEnd() -Encoding UTF8 }
if ($code -ne 0) { Fail 16 "AIDR 실행 확인 실패" }
Say "6/6 실행 확인: 됨. 준비 끝"
exit 0
