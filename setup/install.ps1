# AIDR 실행 환경 확인·설치 (설치 프로그램이 부름, 따로 다시 실행해도 됨)
# 1. VC++ 런타임  2. Python 3.13  3. venv + 패키지 (설치 파일에 든 wheel만, 인터넷·git 필요 없음)
# 4. 모델 복사 (C:\airm\models, 이미 있는 파일은 안 덮음)  5. 결과 폴더  6. 실제로 한 번 실행해 확인
# 없는 것만 설치한다. 실패하면 0이 아닌 코드로 끝나고 C:\airm\cache\setup.log에 남긴다
param([Parameter(Mandatory = $true)][string]$App)

$ErrorActionPreference = "Continue"   # pip 경고(stderr)에 멈추지 않게. 실패는 종료 코드로 본다
$Airm = "C:\airm"
New-Item -ItemType Directory -Force -Path "$Airm\cache", "$Airm\quarantine", "$Airm\models", "$Airm\rules", "$Airm\feeds" | Out-Null
$Log = "$Airm\cache\setup.log"

function Say($text) {
    $line = "{0} {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $text
    Write-Output $text
    Add-Content -Path $Log -Value $line -Encoding UTF8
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
    & $Python -m venv $Venv
    if ($LASTEXITCODE -ne 0) { Fail 13 "가상 환경을 만들지 못함" }
} else { Say "3/6 가상 환경: 있음" }
Say "  패키지 설치 (설치 파일에 든 것만 씀)"
$pipArgs = @("-m", "pip", "install", "--disable-pip-version-check", "--no-input")
if (Test-Path "$App\wheels") { $pipArgs += @("--no-index", "--find-links", "$App\wheels") }
$pipArgs += @("-r", "$App\requirements.txt")
& $VPy @pipArgs *>> $Log
if ($LASTEXITCODE -ne 0) { Fail 14 "패키지 설치 실패 (자세한 내용은 로그)" }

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

# 5. 결과 폴더
Say "5/6 결과 폴더: $Airm (검사 기록, 격리함, 캐시)"

# 6. 실제로 한 번 실행
Push-Location $App
& $VPy -m aidr state *> $null
$code = $LASTEXITCODE
Pop-Location
if ($code -ne 0) { Fail 16 "AIDR 실행 확인 실패" }
Say "6/6 실행 확인: 됨. 준비 끝"
exit 0
