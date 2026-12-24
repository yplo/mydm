# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# MyDM first boot on Windows 7, 8 or 8.1 (PLAN.md "Windows 7, 8 and 8.1 agent"): install what the
# agent needs (servicing stack and SHA-2 updates, .NET Framework 4.8, WMF 5.1), restarting twice,
# then enroll and delete this script (it holds a single-use token). Written for PowerShell 2.0:
# that is all these Windows have until WMF 5.1 is in. Runs as SYSTEM, first from SetupComplete.cmd,
# then from a startup task until it is done.
$ErrorActionPreference = 'Continue'
$dir = Join-Path $env:ProgramData 'MyDM-firstboot'
$me = Join-Path $dir 'firstboot.ps1'
$stageFile = Join-Path $dir 'stage.txt'
$files = Join-Path $dir 'files'
$base = '@SESSION@'
$prereqs = @(@PREREQS@)

function ev($k, $m) {
    try {
        $m = ($m -replace '\\', '\\') -replace '"', '\"'
        $wc = New-Object Net.WebClient
        $wc.Headers.Add('Content-Type', 'application/json')
        $wc.UploadString("$base/events", '{"kind":"' + $k + '","message":"' + $m + '"}') | Out-Null
    } catch { }
}
function Stage { if (Test-Path $stageFile) { [int](Get-Content $stageFile) } else { 0 } }
function SetStage([int]$s) { Set-Content -Path $stageFile -Value $s }
function Restart([string]$why) {
    ev 'progress' $why
    shutdown.exe /r /t 10 /f
    exit
}
# An .msu can hold several packages in order (PkgInstallOrder.txt); DISM adds each.
function Install-Msu([string]$file) {
    $out = Join-Path $dir ('x-' + [IO.Path]::GetFileNameWithoutExtension($file))
    New-Item -ItemType Directory -Force -Path $out | Out-Null
    & expand.exe -F:* $file $out | Out-Null
    $order = Join-Path $out 'PkgInstallOrder.txt'
    $cabs = if (Test-Path $order) {
        Get-Content $order | Where-Object { $_ -match '=(.+\.cab)$' } | ForEach-Object { Join-Path $out $matches[1] }
    } else {
        Get-ChildItem $out -Filter '*.cab' | Where-Object { $_.Name -notmatch 'WSUSSCAN' } | ForEach-Object { $_.FullName }
    }
    foreach ($cab in $cabs) {
        & dism.exe /online /add-package "/packagepath:$cab" /quiet /norestart | Out-Null
        ev 'progress' ("$(Split-Path $file -Leaf): $(Split-Path $cab -Leaf) DISM exit $LASTEXITCODE")
    }
}
function Prereq([string]$pattern) { $prereqs | Where-Object { $_.n -match $pattern } }

# First run (from SetupComplete.cmd): move into a folder only SYSTEM and administrators can read,
# and keep running at every start until enrolled.
if ($MyInvocation.MyCommand.Path -ne $me) {
    New-Item -ItemType Directory -Force -Path $files | Out-Null
    & icacls.exe $dir /inheritance:r /grant 'SYSTEM:(OI)(CI)F' /grant '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    Copy-Item $MyInvocation.MyCommand.Path $me -Force
    Remove-Item -Force $MyInvocation.MyCommand.Path -ErrorAction SilentlyContinue
    & schtasks.exe /create /f /tn MyDMFirstBoot /sc onstart /ru SYSTEM /rl HIGHEST /tr "powershell -NoProfile -ExecutionPolicy Bypass -File $me" | Out-Null
    ev 'first_boot' 'first boot: installing the updates the agent needs on this Windows'
}
# Windows PE ran with MyDM's one-processor boot configuration (onecpu, wimboot's Windows PE 3.0
# crashes on several processors); make sure the installed Windows starts on all of them.
& bcdedit.exe /deletevalue '{current}' onecpu 2>&1 | Out-Null
# Internet Explorer (8 on Windows 7, 10/11 on 8 and 8.1) opens its first-run setup over the first
# page it shows; the machine policy Microsoft documents for this turns it off for every user.
& reg.exe add 'HKLM\SOFTWARE\Policies\Microsoft\Internet Explorer\Main' /v DisableFirstRunCustomize /t REG_DWORD /d 1 /f | Out-Null
# Windows 7 asks "Select a location for the network" over the desktop for every new network (it
# stayed open through the lab run); the documented switch NewNetworkWindowOff turns the question
# off (the network stays Public until someone changes it).
& reg.exe add 'HKLM\SYSTEM\CurrentControlSet\Control\Network\NewNetworkWindowOff' /f | Out-Null
# The network comes up a little after the start task: wait for the session's first-boot ping.
for ($i = 0; $i -lt 30; $i++) {
    try { (New-Object Net.WebClient).DownloadString("$base/ping") | Out-Null; break } catch { Start-Sleep -Seconds 5 }
}

if ((Stage) -lt 1) {
    foreach ($p in $prereqs) {
        $to = Join-Path $files $p.n
        if (-not (Test-Path $to)) {
            try { (New-Object Net.WebClient).DownloadFile("$base/prereq/$($p.s)", $to) } catch { ev 'failed' "download of $($p.n): $_"; exit 1 }
        }
    }
    ev 'progress' "downloaded $($prereqs.Count) update files"
    foreach ($p in (Prereq 'kb4490628')) { Install-Msu (Join-Path $files $p.n) }
    foreach ($p in (Prereq 'kb4474419')) { Install-Msu (Join-Path $files $p.n) }
    SetStage 1
    Restart 'restarting after the servicing stack and SHA-2 updates'
}
if ((Stage) -lt 2) {
    foreach ($p in ($prereqs | Where-Object { $_.n -match '\.exe$' })) {
        $proc = Start-Process (Join-Path $files $p.n) -ArgumentList '/q', '/norestart' -Wait -PassThru
        ev 'progress' ("$($p.n) exit $($proc.ExitCode)")
    }
    foreach ($p in ($prereqs | Where-Object { $_.n -match '\.msu$' -and $_.n -notmatch 'kb4490628|kb4474419' })) {
        Install-Msu (Join-Path $files $p.n)
    }
    SetStage 2
    Restart 'restarting after .NET Framework and WMF 5.1'
}

if ($PSVersionTable.PSVersion.Major -lt 3) {
    ev 'failed' "PowerShell is still $($PSVersionTable.PSVersion) after the updates: the agent needs WMF 5.1 (add its .msu and .NET Framework 4.5.2 or later to the boot profile's windows_prereqs)"
    exit 1
}
# Windows 7 turns Aero on only after the Windows Experience Index has rated the graphics; Setup
# skips the assessment on network installs, so run it once (the agent repeats it when a WDDM
# display driver arrives later, e.g. VMware Tools or a vendor driver from MyDM).
if ([Environment]::OSVersion.Version.Build -eq 7601 -and (Stage) -lt 3) {
    ev 'progress' 'rating the graphics (winsat) so Aero can turn on'
    & winsat.exe formal -restart clean 2>&1 | Out-Null
    SetStage 3
}
ev 'progress' "PowerShell $($PSVersionTable.PSVersion): enrolling"
@CERTS@
foreach ($a in @(@ACCOUNTS@)) { net user $a /logonpasswordchg:yes | Out-Null }
@NOTE@
$ok = $false
for ($n = 0; $n -lt 30 -and -not $ok; $n++) {
    $global:LASTEXITCODE = 1
    @ENROLL@
    if ($LASTEXITCODE -eq 0) { $ok = $true } else { Start-Sleep -Seconds 20 }
}
if ($ok) { ev 'enrolled' 'agent installed and enrolled' } else { ev 'failed' 'enrollment failed 30 times; see the enroll.log under ProgramData' }
& schtasks.exe /delete /f /tn MyDMFirstBoot | Out-Null
Remove-Item -Force "$env:WINDIR\Setup\Scripts\SetupComplete.cmd" -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
