# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: boot-time setup of a Windows 7 SP1 or 8.1 lab VM (lab-win7-vm.sh), run by a SYSTEM scheduled
# task at every start. Written for PowerShell 2.0 (what Windows 7 ships with).
#
# Windows 7 has no OpenSSH and current VMware Tools no longer support it, so the host reaches the
# VM through a lab shell instead: this script polls server/deploy/lab-win7-shell.py on the VMware
# NAT host address (port 8098) for commands, runs them as SYSTEM and posts the output back. Both
# sides need the random token from the config ISO (shell.token).
#
# Stages (C:\mdm-lab-stage.txt), one reboot after the updates and one after .NET and WMF:
#   1. trust the lab code-signing certificate; install KB4490628 (servicing stack) and KB4474419
#      (SHA-2 code signing) with DISM; restart
#   2. .NET Framework 4.8 and WMF 5.1 (Windows PowerShell 5.1); restart
#   3. lab shell
param([string]$Config = 'D:\')
$ErrorActionPreference = 'Continue'
$log = 'C:\mdm-lab-setup.log'
$stageFile = 'C:\mdm-lab-stage.txt'

function HostBase {
    $gw = Get-WmiObject Win32_NetworkAdapterConfiguration | Where-Object { $_.DefaultIPGateway } | Select-Object -First 1
    if (-not $gw) { return $null }
    $h = $gw.DefaultIPGateway[0] -replace '\.\d+$', '.1'
    return "http://${h}:8098"
}

function Report([string]$m) {
    Add-Content -Path $log -Value "$(Get-Date -Format s) $m"
    try {
        $b = HostBase
        if ($b) {
            $wc = New-Object Net.WebClient
            $wc.UploadString("$b/log?t=$token", "$env:COMPUTERNAME $m") | Out-Null
        }
    } catch { }
}

function Stage { if (Test-Path $stageFile) { [int](Get-Content $stageFile) } else { 0 } }
function SetStage([int]$s) { Set-Content -Path $stageFile -Value $s }

# The network comes up a little after the task starts.
for ($i = 0; $i -lt 30 -and -not (HostBase); $i++) { Start-Sleep -Seconds 2 }
$token = (Get-Content (Join-Path $Config 'shell.token')).Trim()
$pre = Join-Path $Config 'prereq'
Report "setup start: stage $(Stage), PowerShell $($PSVersionTable.PSVersion)"

function Msu([string]$name) {
    $dir = "C:\mdm-lab-msu\$name"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    & expand.exe -F:* (Join-Path $pre "$name.msu") $dir | Out-Null
    # An .msu can hold several packages (WMF 5.1 holds five); PkgInstallOrder.txt lists the order.
    # A package that doesn't apply (0x800f081e) is skipped.
    $order = Join-Path $dir 'PkgInstallOrder.txt'
    $cabs = if (Test-Path $order) {
        Get-Content $order | Where-Object { $_ -match '=(.+\.cab)$' } | ForEach-Object { Join-Path $dir $matches[1] }
    } else {
        Get-ChildItem $dir -Filter '*.cab' | Where-Object { $_.Name -notmatch 'WSUSSCAN' } | ForEach-Object { $_.FullName }
    }
    foreach ($cab in $cabs) {
        & dism.exe /online /add-package "/packagepath:$cab" /quiet /norestart | Out-Null
        Report "${name} $(Split-Path $cab -Leaf): dism exit $LASTEXITCODE"
    }
}

# Windows 8.1 (lab-win7-vm.sh with WIN=8.1): the servicing stack, the 8.1 Update, then WMF 5.1;
# .NET Framework 4.5.1 comes with it, so there is no .NET step.
if ([Environment]::OSVersion.Version.Minor -eq 3) {
    if ((Stage) -lt 1) {
        certutil -f -addstore Root (Join-Path $Config 'codesign.cer') | Out-Null
        certutil -f -addstore TrustedPublisher (Join-Path $Config 'codesign.cer') | Out-Null
        Msu 'Windows8.1-KB2919442-x64'
        SetStage 1
        Report 'restarting after the servicing stack update'
        shutdown.exe /r /t 5 /f
        exit
    }
    if ((Stage) -lt 2) {
        Msu 'Windows8.1-KB2919355-x64'
        SetStage 2
        Report 'restarting after the Windows 8.1 Update'
        shutdown.exe /r /t 5 /f
        exit
    }
    if ((Stage) -lt 3) {
        Msu 'Win8.1AndW2K12R2-KB3191564-x64'
        SetStage 3
        Report 'restarting after WMF 5.1'
        shutdown.exe /r /t 5 /f
        exit
    }
}
if ((Stage) -lt 1) {
    certutil -f -addstore Root (Join-Path $Config 'codesign.cer') | Out-Null
    certutil -f -addstore TrustedPublisher (Join-Path $Config 'codesign.cer') | Out-Null
    Report 'code-signing certificate trusted'
    Msu 'windows6.1-kb4490628-x64'
    Msu 'windows6.1-kb4474419-v3-x64'
    SetStage 1
    Report 'restarting after the SHA-2 updates'
    shutdown.exe /r /t 5 /f
    exit
}
if ((Stage) -lt 2) {
    $p = Start-Process (Join-Path $pre 'ndp48-x86-x64-allos-enu.exe') -ArgumentList '/q', '/norestart' -Wait -PassThru
    Report ".NET 4.8 exit $($p.ExitCode)"
    Msu 'Win7AndW2K8R2-KB3191566-x64'
    SetStage 2
    Report 'restarting after .NET 4.8 and WMF 5.1'
    shutdown.exe /r /t 5 /f
    exit
}

Report "ready: lab shell polling (PowerShell $($PSVersionTable.PSVersion))"
while ($true) {
    try {
        $b = HostBase
        $wc = New-Object Net.WebClient
        $job = $wc.DownloadString("$b/next?t=$token")
        if (-not $job) { Start-Sleep -Seconds 2; continue }
        $id, $cmd = $job -split "`n", 2
        $out = try {
            $global:LASTEXITCODE = 0
            $o = & ([scriptblock]::Create($cmd)) 2>&1 | Out-String -Width 400
            "$o`nexit=$LASTEXITCODE"
        } catch { "ERROR: $_`nexit=-1" }
        $wc2 = New-Object Net.WebClient
        $wc2.UploadString("$b/result?t=$token&id=$id", $out) | Out-Null
    } catch {
        Start-Sleep -Seconds 5
    }
}
