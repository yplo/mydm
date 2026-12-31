# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: the Windows twin of tray-fake-agent.py. Answers agent_local@1 on a named pipe with a
# fixed, enrolled status, so mdm-tray can be shown and screenshotted on a Windows desktop without an
# enrolled agent. Start the tray with MDM_AGENT_SOCKET set to the same pipe name (the client then
# skips its server check). install_app (or -AutoInstallSecs) runs the app through the phases the real
# agent reports: queued, downloading 48.6 MB over -DownloadSecs, checking, installing, installed.
#
# The drivers are those of VMware Tools 13.1.5, by the names, versions and classes in their INF files.
# GIMP is an app the policy installs whose update waits for the person (`policy_update`, counted in
# `policy_updates`): install_updates asks for it once (`asked` 1, then 0) and it installs in 10 s.
# With -IconPack (a file of ui/assets/icon-packs) it also answers store_icon.
#
#   powershell -ExecutionPolicy Bypass -File tray-fake-agent.ps1 [-Pipe MyDM.Fake] [-DownloadSecs 40] [-AutoInstallSecs 0] [-IconPack windows11.mdmicons] [-RoundError unreachable] [-Changes 3]
#   set MDM_AGENT_SOCKET=\\.\pipe\MyDM.Fake & mdm-tray.exe
param(
    [string]$Pipe = 'MyDM.Fake',
    [int]$DownloadSecs = 40,
    [int]$AutoInstallSecs = 0,
    [string]$IconPack = '',
    [string]$RoundError = '',
    [int]$Changes = 0
)
$ErrorActionPreference = 'Stop'
$started = Get-Date
$installAt = $null
$asked = $false
$updatesAt = $null
$total = 48600000

function Now { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }

function App-State {
    $a = [ordered]@{ id = 'mydm-lab-app'; name = 'MyDM Lab App'; version = '1.0.0'; installed_version = $null; state = 'available'; detail = $null }
    if ($null -eq $script:installAt) { return $a }
    $t = ((Get-Date) - $script:installAt).TotalSeconds
    if ($t -lt 2) { $a.state = 'installing'; $a.progress = [ordered]@{ phase = 'queued'; done_bytes = 0 } }
    elseif ($t -lt 2 + $DownloadSecs) {
        $a.state = 'installing'
        $a.progress = [ordered]@{ phase = 'downloading'; done_bytes = [int64]($total * ($t - 2) / $DownloadSecs); total_bytes = $total }
    }
    elseif ($t -lt 4 + $DownloadSecs) { $a.state = 'installing'; $a.progress = [ordered]@{ phase = 'verifying'; done_bytes = $total; total_bytes = $total } }
    elseif ($t -lt 8 + $DownloadSecs) { $a.state = 'installing'; $a.progress = [ordered]@{ phase = 'installing'; done_bytes = $total; total_bytes = $total } }
    else { $a.state = 'installed'; $a.installed_version = '1.0.0' }
    return $a
}

# The policy's app whose update waits for the person, until install_updates asked for it.
function Policy-App {
    $a = [ordered]@{ id = 'gimp'; name = 'GIMP'; publisher = 'The GIMP Team'; category = 'Graphics'; version = '3.0.8'; installed_version = '3.0.6'; state = 'update_available'; policy_update = $true }
    if ($null -eq $script:updatesAt) { return $a }
    $a.Remove('policy_update')
    $a.required = $true
    if (((Get-Date) - $script:updatesAt).TotalSeconds -lt 10) {
        $a.state = 'installing'; $a.progress = [ordered]@{ phase = 'installing' }
    } else { $a.state = 'installed'; $a.installed_version = '3.0.8' }
    return $a
}

# A round of three seconds; -RoundError unreachable lets it fail (contract section 19, `round`).
$round = 1
$roundAt = (Get-Date).AddMinutes(-5)
function Round {
    $t = ((Get-Date) - $script:roundAt).TotalSeconds
    $r = [ordered]@{ number = $script:round; step = 'contacting'; started_at = $script:roundAt.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    if ($t -lt 1.5) { return $r }
    $ended = $script:roundAt.AddSeconds(3).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    if ($RoundError -and $script:round -gt 1) { $r.error = $RoundError; $r.finished_at = $ended; return $r }
    $r.step = 'policy'
    if ($t -lt 3) { return $r }
    $r.step = 'apps'; $r.checked_at = $ended; $r.changes = $Changes; $r.finished_at = $ended
    return $r
}
function Ask-Round {
    if ($null -eq (Round).finished_at) { return [ordered]@{ started = $false; detail = 'a sync is already running'; refused = 'running'; round = $script:round } }
    $script:round++
    $script:roundAt = Get-Date
    return [ordered]@{ started = $true; round = $script:round }
}

function Status {
    $round = Round
    if ($AutoInstallSecs -gt 0 -and $null -eq $script:installAt -and ((Get-Date) - $started).TotalSeconds -ge $AutoInstallSecs) {
        $script:installAt = Get-Date
    }
    $settings = @('desktop.firewall@1', 'desktop.password@1', 'desktop.screen_lock@1', 'desktop.ca_certificates@1',
        'desktop.credential_rotation@1', 'windows.registry@1') | ForEach-Object {
        [ordered]@{ type = $_; id = 'default'; state = 'compliant'; detail = $null }
    }
    [ordered]@{
        agent_version = '0.3.2'; enrolled = $true; server = 'https://mdm.lab:8443'
        device_id = '01a21df1-0000-7000-8000-00000000a11c'; groups = 1; policy_revision = 'bcc2dd10fb99'
        last_sync = (Now); last_error = $null; syncing = ($null -eq $round.finished_at); round = $round; compliance = 'compliant'; checked_at = (Now)
        settings = @($settings)
        ui = [ordered]@{ show_sync_button = $true; show_settings = 'basic'; support_contact = 'IT help desk, ext. 4357'; show_app_store = $true }
        apps = @((App-State), [ordered]@{ id = '7zip'; name = '7-Zip'; version = '26.6.0'; installed_version = '26.6.0'; state = 'installed'; detail = $null })
        helpdesk = [ordered]@{ name = 'IT Service Desk'; phone = '+65 6123 4357'; email = 'help@example.com'; website = 'https://help.example.com'; hours = 'Mon-Fri 8:00-18:00' }
    }
}

# Changes of the last year, newest first (contract section 72).
function Change([int]$Ago, [string]$Action, [string]$Id, [string]$Name, [hashtable]$More = @{}) {
    $e = [ordered]@{ at = (Get-Date).ToUniversalTime().AddMinutes(-$Ago).ToString('yyyy-MM-ddTHH:mm:ssZ'); action = $Action; id = $Id; name = $Name }
    foreach ($k in $More.Keys) { $e[$k] = $More[$k] }
    return $e
}

function Store-History {
    $day = 24 * 60
    Change 12 'updated' '7zip' '7-Zip' @{ version = '26.6.0'; from_version = '25.1.0'; required = $true }
    Change 55 'installed' 'npp' 'Notepad++' @{ version = '8.8' }
    Change ($day + 30) 'failed' 'mydm-lab-app' 'MyDM Lab App' @{ version = '1.0.0'; detail = 'the download was interrupted' }
    Change ($day + 200) 'updated' 'driver:svga' 'VMware SVGA 3D' @{ version = '9.17.11.4'; from_version = '9.17.9.7'; kind = 'driver'; icon = 'graphics_card'; required = $true }
    Change ($day + 203) 'updated' 'driver:pvscsi' 'VMware PVSCSI Controller' @{ version = '1.3.29.0'; from_version = '1.3.26.0'; kind = 'driver'; icon = 'storage'; required = $true }
    Change ($day + 206) 'updated' 'driver:pointer' 'VMware Pointing Device' @{ version = '12.5.15.0'; from_version = '12.5.12.0'; kind = 'driver'; icon = 'mouse' }
    Change (3 * $day) 'installed' 'update:kb890830' 'Windows Malicious Software Removal Tool x64' @{ version = 'KB890830'; kind = 'windows_update'; icon = 'antivirus' }
    Change (6 * $day) 'removed' 'gimp' 'GIMP' @{ version = '3.0.6' }
    Change (40 * $day) 'updated' 'driver:efi' 'EFI Firmware From Host' @{ version = '1.0.0.3'; kind = 'driver'; icon = 'firmware'; required = $true }
    Change (120 * $day) 'installed' 'gimp' 'GIMP' @{ version = '3.0.6' }
    Change (300 * $day) 'installed' '7zip' '7-Zip' @{ version = '25.1.0' }
}

$icons = @{ '7zip' = 'utilities'; 'npp' = 'development'; 'gimp' = 'graphics'; 'mydm-lab-app' = 'apps'; 'driver:vmxnet3' = 'network' }
Store-History | Where-Object { $_.icon } | ForEach-Object { $icons[$_.id] = $_.icon }

# A picture of the icon package, base64 (docs/design/icon-styles.md, "Packages").
function Icon([string]$Id) {
    if (-not $IconPack) { return $null }
    $kind = if ($Id.StartsWith('kind:')) { $Id.Substring(5) } else { $icons[$Id] }
    if (-not $kind) { return $null }
    $b = [IO.File]::ReadAllBytes($IconPack)
    $n = [BitConverter]::ToInt32($b, 11)
    $at = ([Text.Encoding]::UTF8.GetString($b, 15, $n) | ConvertFrom-Json).icons.$kind
    if (-not $at) { return $null }
    $first = 15 + $n + $at[0]
    return [ordered]@{ media_type = 'image/png'; data = [Convert]::ToBase64String($b, $first, $at[1]) }
}

# Titles as Microsoft writes them (crate::store_updates).
function Windows-Updates {
    @(
        @('kb5072033', '2026-12 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems', 'available', 'security_update'),
        @('kb5066128', '2026-12 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11', 'failed', 'development'),
        @('kb2267602', 'Security Intelligence Update for Microsoft Defender Antivirus', 'installed', 'antivirus'),
        @('kb890830', 'Windows Malicious Software Removal Tool x64', 'installed', 'antivirus'),
        @('kb5054156', 'Feature Update to Windows 11, version 25H2 via Enablement Package', 'installed', 'feature_update'),
        @('kb5070311', '2026-11 Cumulative Update Preview for Windows 11 Version 24H2', 'installed', 'windows_update')
    ) | ForEach-Object {
        $icons["update:$($_[0])"] = $_[3]
        $u = [ordered]@{ id = "update:$($_[0])"; name = $_[1]; version = $_[0].ToUpper(); state = $_[2]; kind = 'windows_update'; category = 'Windows updates'; has_icon = $true; required = $true }
        if ($_[2] -eq 'failed') { $u.detail = 'Windows Update error 0x80070643' }
        $u
    }
}

function Answer($line) {
    $r = [ordered]@{ v = 1 }
    try { $req = $line | ConvertFrom-Json } catch { $req = $null }
    switch ($req.op) {
        'hello' { $r.hello = [ordered]@{ versions = @(1); agent_version = '0.3.2' } }
        'status' { $r.status = Status }
        'sync_now' { $r.sync = Ask-Round }
        'install_app' {
            if ($req.id -eq 'mydm-lab-app' -and $null -eq $script:installAt) { $script:installAt = Get-Date; $r.install = [ordered]@{ queued = $true } }
            else { $r.error = [ordered]@{ code = 'not_offered'; message = "this app isn't offered on this device" } }
        }
        'install_updates' {
            $n = 0
            if ($null -eq $script:updatesAt) { $script:updatesAt = Get-Date; $n = 1 }
            $r.asked = $n
        }
        'store_list' {
            $apps = @((App-State), (Policy-App), [ordered]@{ id = '7zip'; name = '7-Zip'; publisher = 'Igor Pavlov'; category = 'Tools'; version = '26.6.0'; installed_version = '26.6.0'; state = 'installed' },
                [ordered]@{ id = 'npp'; name = 'Notepad++'; category = 'Editors'; version = '8.9'; installed_version = '8.8'; state = 'update_available' },
                [ordered]@{ id = 'driver:vmxnet3'; name = 'vmxnet3 Ethernet Adapter'; publisher = 'Broadcom Inc.'; kind = 'driver'; has_icon = $true; version = '1.9.21.0'; installed_version = '1.9.14.0'; state = 'update_available' })
            # As the real agent: below the apps, in this order.
            $updates = @(Windows-Updates)
            $apps += $updates
            $waiting = if ($null -eq $script:updatesAt) { 1 } else { 0 }
            $r.store = [ordered]@{ apps = $apps; total = $apps.Count; offset = 0; counts = [ordered]@{ all = $apps.Count; installed = 6; available = 3; updates = 4 + $waiting }; categories = @([ordered]@{ name = 'Windows updates'; count = $updates.Count }); unapproved_allowed = $true; policy_updates = $waiting }
        }
        'store_history' {
            $all = @(Store-History | Where-Object { -not $req.query -or $_.name -like "*$($req.query)*" })
            $from = [int]$req.offset
            $n = if ($req.limit) { [int]$req.limit } else { 50 }
            $r.history = [ordered]@{ total = $all.Count; offset = $from; items = @($all | Select-Object -Skip $from -First $n); days = 365 }
        }
        'store_catalog' {
            $item = [ordered]@{ feed_id = 'lab'; package_id = 'WinMerge'; name = 'WinMerge'; publisher = 'Thingamahoochie Software'; version = '2.16.44'; source = 'winget'; description = 'Compares files and folders.' }
            if ($script:asked) { $item.request = [ordered]@{ state = 'pending' } }
            $r.catalog = [ordered]@{ items = @($item); total = 1 }
        }
        'store_request' { $script:asked = $true; $r.request = [ordered]@{ state = 'pending' } }
        'store_icon' {
            $icon = Icon $req.id
            if ($icon) { $r.icon = $icon } else { $r.error = [ordered]@{ code = 'not_found'; message = 'no icon' } }
        }
        'admin_status' { $r.admin = [ordered]@{ available = $false; unavailable_reason = 'not offered in this lab run' } }
        default { $r.error = [ordered]@{ code = 'unsupported'; message = 'unknown operation' } }
    }
    return ($r | ConvertTo-Json -Compress -Depth 10)
}

function Listen { New-Object System.IO.Pipes.NamedPipeServerStream($Pipe, [System.IO.Pipes.PipeDirection]::InOut, 4) }
$next = Listen
while ($true) {
    $server = $next
    $server.WaitForConnection()
    # As the agent does: the next instance exists before this one ends, or a client that calls again
    # at once finds no pipe.
    $next = Listen
    $reader = New-Object System.IO.StreamReader($server)
    $writer = New-Object System.IO.StreamWriter($server)
    $writer.AutoFlush = $true
    try {
        while ($server.IsConnected) {
            $line = $reader.ReadLine()
            if ($null -eq $line) { break }
            $writer.WriteLine((Answer $line))
        }
    } catch { } finally { $server.Dispose() }
}
