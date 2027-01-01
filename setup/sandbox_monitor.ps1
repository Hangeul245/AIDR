# AIDR 샌드박스 관찰 스크립트 (VM 안에서만 실행). 파일을 실행하고 정해진 시간 동안 변화를 모아 JSON으로 출력한다.
# 호스트에서 실행하지 말 것. aidr.detonate가 VM으로 복사해서 부른다.
param([Parameter(Mandatory = $true)][string]$Sample, [int]$Seconds = 60)
$ErrorActionPreference = "SilentlyContinue"

$watchDirs = @($env:USERPROFILE, $env:TEMP, "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique
$startupDirs = @("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")
$runKeys = @("HKCU:\Software\Microsoft\Windows\CurrentVersion\Run", "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
             "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run", "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
             "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")

function Snap-Files {
    $h = @{}
    foreach ($d in $watchDirs) {
        Get-ChildItem -Path $d -Recurse -File -Force | ForEach-Object { $h[$_.FullName] = "$($_.Length)|$($_.LastWriteTimeUtc.Ticks)" }
    }
    return $h
}
function Snap-Run {
    $h = @{}
    foreach ($k in $runKeys) {
        $item = Get-ItemProperty -Path $k
        if ($item) { $item.PSObject.Properties | Where-Object { $_.Name -notlike "PS*" } | ForEach-Object { $h["$k\$($_.Name)"] = [string]$_.Value } }
    }
    return $h
}

# 미끼 파일 20개 (문서 폴더)
$decoyDir = Join-Path ([Environment]::GetFolderPath("MyDocuments")) "aidr_decoy"
New-Item -ItemType Directory -Force -Path $decoyDir | Out-Null
$decoys = @{}
1..20 | ForEach-Object {
    $f = Join-Path $decoyDir ("report_{0:D2}.docx" -f $_)
    Set-Content -Path $f -Value ("AIDR decoy $_ " + ("x" * 200)) -Encoding ASCII
    $decoys[$f] = (Get-FileHash $f -Algorithm SHA256).Hash
}

$files0 = Snap-Files
$run0 = Snap-Run
$svc0 = @{}; Get-Service | ForEach-Object { $svc0[$_.Name] = 1 }
$task0 = @{}; Get-ScheduledTask | ForEach-Object { $task0["$($_.TaskPath)$($_.TaskName)"] = 1 }
$pid0 = @{}; Get-CimInstance Win32_Process | ForEach-Object { $pid0[[int]$_.ProcessId] = 1 }

$ext = [IO.Path]::GetExtension($Sample).ToLower()
$started = $true
try {
    switch ($ext) {
        { $_ -in ".bat", ".cmd" } { $p = Start-Process -FilePath "cmd.exe" -ArgumentList "/c `"$Sample`"" -PassThru; break }
        ".ps1" { $p = Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$Sample`"" -PassThru; break }
        { $_ -in ".vbs", ".js" } { $p = Start-Process -FilePath "wscript.exe" -ArgumentList "`"$Sample`"" -PassThru; break }
        ".msi" { $p = Start-Process -FilePath "msiexec.exe" -ArgumentList "/i `"$Sample`" /qn" -PassThru; break }
        default { $p = Start-Process -FilePath $Sample -PassThru -ErrorAction Stop }
    }
} catch { $started = $false }

$procs = @{}
$conns = @{}
$end = (Get-Date).AddSeconds($Seconds)
while ((Get-Date) -lt $end) {
    Get-CimInstance Win32_Process | Where-Object { -not $pid0.ContainsKey([int]$_.ProcessId) } | ForEach-Object {
        $procs[[int]$_.ProcessId] = @{ name = $_.Name; cmd = [string]$_.CommandLine; parent = [int]$_.ParentProcessId }
    }
    Get-NetTCPConnection -State SynSent | ForEach-Object { $conns["$($_.RemoteAddress):$($_.RemotePort)"] = 1 }
    Start-Sleep -Seconds 1
}

$files1 = Snap-Files
$changed = @()
foreach ($k in $files0.Keys) {
    if ($decoys.ContainsKey($k)) { continue }
    if (-not $files1.ContainsKey($k) -or $files1[$k] -ne $files0[$k]) { $changed += $k }
}
$newFiles = @($files1.Keys | Where-Object { -not $files0.ContainsKey($_) -and -not $decoys.ContainsKey($_) })
$decoyChanged = 0
foreach ($f in $decoys.Keys) {
    if (-not (Test-Path $f) -or (Get-FileHash $f -Algorithm SHA256).Hash -ne $decoys[$f]) { $decoyChanged++ }
}
$run1 = Snap-Run
$runAdded = @($run1.Keys | Where-Object { -not $run0.ContainsKey($_) -or $run0[$_] -ne $run1[$_] } | ForEach-Object { "$_ = $($run1[$_])" })
$startup = @($newFiles | Where-Object { $nf = $_; $startupDirs | Where-Object { $nf.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) } })
$svcAdded = @(Get-Service | Where-Object { -not $svc0.ContainsKey($_.Name) } | ForEach-Object { $_.Name })
$taskAdded = @(Get-ScheduledTask | Where-Object { -not $task0.ContainsKey("$($_.TaskPath)$($_.TaskName)") } | ForEach-Object { "$($_.TaskPath)$($_.TaskName)" })

$report = [ordered]@{
    started         = $started
    seconds         = $Seconds
    processes       = @($procs.Values | Select-Object -First 100)
    files_changed   = @($changed | Select-Object -First 500)
    files_new       = $newFiles.Count
    decoys_changed  = $decoyChanged
    run_keys_added  = $runAdded
    startup_files   = $startup
    services_added  = $svcAdded
    tasks_added     = $taskAdded
    connections     = @($conns.Keys)
}
Write-Output "AIDR-REPORT-BEGIN"
Write-Output ($report | ConvertTo-Json -Depth 4 -Compress)
Write-Output "AIDR-REPORT-END"
