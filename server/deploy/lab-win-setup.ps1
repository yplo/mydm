# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Boot-time setup (scheduled task, SYSTEM; idempotent) for a lab Windows VM (lab-win-vm.sh):
# VMware Tools, OpenSSH server reachable only with the lab key, PowerShell as its shell, and the lab
# code-signing certificate trusted so signed lab MSIs pass Authenticode. Logs to
# C:\mdm-lab-setup.log and reports each step to the lab host (server/deploy/lab-log-listener.py on
# the VMware NAT gateway, port 8099) so a VM without SSH can still be diagnosed.
param([string]$Config = 'D:\')
$ErrorActionPreference = 'Continue'
Start-Transcript -Path C:\mdm-lab-setup.log -Append | Out-Null

function Report([string]$m) {
    Write-Output $m
    try {
        $gw = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Select-Object -First 1).NextHop
        $hostIp = ($gw -replace '\.\d+$', '.1')
        Invoke-WebRequest -UseBasicParsing -Method Post -TimeoutSec 5 -Uri "http://${hostIp}:8099/" -Body "$env:COMPUTERNAME $(Get-Date -Format s) $m" | Out-Null
    } catch { }
}

Report "setup start (config $Config, user $env:USERNAME)"

# VMware Tools (lets vmrun run programs in the guest and report its IP).
try {
    if (-not (Get-Service VMTools -ErrorAction SilentlyContinue)) {
        $tools = Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=5' | ForEach-Object { "$($_.DeviceID)" + [char]92 + 'setup64.exe' } | Where-Object { Test-Path $_ } | Select-Object -First 1
        Report "tools installer: $tools"
        if ($tools) {
            $p = Start-Process $tools -ArgumentList '/S', '/v', '"/qn REBOOT=R"' -Wait -PassThru
            Report "tools installer exit $($p.ExitCode)"
        }
    }
    Report "VMTools service: $((Get-Service VMTools -ErrorAction SilentlyContinue).Status)"
} catch { Report "tools failed: $_" }

# Code-signing certificate for lab MSIs.
try {
    $cer = Join-Path $Config 'codesign.cer'
    certutil -f -addstore Root $cer | Out-Null
    certutil -f -addstore TrustedPublisher $cer | Out-Null
    Report "code-signing certificate trusted"
} catch { Report "certificate failed: $_" }

# OpenSSH server (a Feature on Demand; downloaded from Windows Update through the VM's NAT).
try {
    for ($i = 0; $i -lt 10; $i++) {
        $cap = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' | Select-Object -First 1
        Report "OpenSSH capability: $($cap.Name) $($cap.State)"
        if ($cap.State -eq 'Installed') { break }
        try { Add-WindowsCapability -Online -Name $cap.Name -ErrorAction Stop | Out-Null } catch { Report "Add-WindowsCapability: $_" }
        Start-Sleep -Seconds 30
    }
    Set-Service sshd -StartupType Automatic
    Start-Service sshd
    New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -PropertyType String -Force | Out-Null
    $keys = 'C:\ProgramData\ssh\administrators_authorized_keys'
    Copy-Item (Join-Path $Config 'lab_key.pub') $keys -Force
    icacls $keys /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F' | Out-Null
    $cfg = 'C:\ProgramData\ssh\sshd_config'
    (Get-Content $cfg) -replace '^#?PasswordAuthentication .*', 'PasswordAuthentication no' | Set-Content $cfg
    Restart-Service sshd
    # The lab network: private, and SSH allowed on every profile.
    Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue
    if (Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue) {
        Set-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -Enabled True -Profile Any -Action Allow
    } else {
        New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' -Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow -Profile Any | Out-Null
    }
    Report "firewall rule: $((Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP').Enabled) $((Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP').Profile)" 
    Report "sshd: $((Get-Service sshd -ErrorAction SilentlyContinue).Status)"
} catch { Report "ssh failed: $_" }

# Ping, so the host can see the VM is up.
Enable-NetFirewallRule -Name 'FPS-ICMP4-ERQ-In' -ErrorAction SilentlyContinue
Report "setup done"
Stop-Transcript | Out-Null
