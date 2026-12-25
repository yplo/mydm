# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: the Windows twin of tray-fake-agent.py. Answers agent_local@1 on a named pipe with a
# fixed, enrolled status, so mdm-tray can be shown and screenshotted on a Windows desktop without an
# enrolled agent. Start the tray with MDM_AGENT_SOCKET set to the same pipe name (the client then
# skips its server check). install_app (or -AutoInstallSecs) runs the app through the phases the real
# agent reports: queued, downloading 48.6 MB over -DownloadSecs, checking, installing, installed.
#
#   powershell -ExecutionPolicy Bypass -File tray-fake-agent.ps1 [-Pipe MyDM.Fake] [-DownloadSecs 40] [-AutoInstallSecs 0]
#   set MDM_AGENT_SOCKET=\\.\pipe\MyDM.Fake & mdm-tray.exe
param(
    [string]$Pipe = 'MyDM.Fake',
    [int]$DownloadSecs = 40,
    [int]$AutoInstallSecs = 0
)
$ErrorActionPreference = 'Stop'
$started = Get-Date
$installAt = $null
$asked = $false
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

function Status {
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
        last_sync = (Now); last_error = $null; syncing = $false; compliance = 'compliant'; checked_at = (Now)
        settings = @($settings)
        ui = [ordered]@{ show_sync_button = $true; show_settings = 'basic'; support_contact = 'IT help desk, ext. 4357'; show_app_store = $true }
        apps = @((App-State), [ordered]@{ id = '7zip'; name = '7-Zip'; version = '26.6.0'; installed_version = '26.6.0'; state = 'installed'; detail = $null })
        helpdesk = [ordered]@{ name = 'IT Service Desk'; phone = '+65 6123 4357'; email = 'help@example.com'; website = 'https://help.example.com'; hours = 'Mon-Fri 8:00-18:00' }
    }
}

function Answer($line) {
    $r = [ordered]@{ v = 1 }
    try { $req = $line | ConvertFrom-Json } catch { $req = $null }
    switch ($req.op) {
        'hello' { $r.hello = [ordered]@{ versions = @(1); agent_version = '0.3.2' } }
        'status' { $r.status = Status }
        'sync_now' { $r.sync = [ordered]@{ started = $true } }
        'install_app' {
            if ($req.id -eq 'mydm-lab-app' -and $null -eq $script:installAt) { $script:installAt = Get-Date; $r.install = [ordered]@{ queued = $true } }
            else { $r.error = [ordered]@{ code = 'not_offered'; message = "this app isn't offered on this device" } }
        }
        'store_list' {
            $apps = @((App-State), [ordered]@{ id = '7zip'; name = '7-Zip'; publisher = 'Igor Pavlov'; category = 'Tools'; version = '26.6.0'; installed_version = '26.6.0'; state = 'installed' },
                [ordered]@{ id = 'npp'; name = 'Notepad++'; category = 'Editors'; version = '8.9'; installed_version = '8.8'; state = 'update_available' })
            $r.store = [ordered]@{ apps = $apps; total = 3; counts = [ordered]@{ all = 3; installed = 1; available = 1; updates = 1 }; categories = @(); unapproved_allowed = $true }
        }
        'store_catalog' {
            $item = [ordered]@{ feed_id = 'lab'; package_id = 'WinMerge'; name = 'WinMerge'; publisher = 'Thingamahoochie Software'; version = '2.16.44'; source = 'winget'; description = 'Compares files and folders.' }
            if ($script:asked) { $item.request = [ordered]@{ state = 'pending' } }
            $r.catalog = [ordered]@{ items = @($item); total = 1 }
        }
        'store_request' { $script:asked = $true; $r.request = [ordered]@{ state = 'pending' } }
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
