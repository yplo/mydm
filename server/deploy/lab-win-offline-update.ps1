# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab: prove that approved Windows updates come from the MDM server, not from Microsoft.
# Copy it to the Windows lab VM and run it there as an administrator over SSH, one step at a time
# (cut, check, remove, restart the VM, wait for the agent to scan and install, restart, history).
#   cut <mdm subnet>   block all outbound traffic except to the MDM subnet, log dropped packets
#   check              show that Microsoft is unreachable and the MDM is reachable
#   remove <kb>        remove the update's package, its cached files (agent cache and Windows
#                      Update download folder) and make the agent scan again at its next round
#   history            Windows Update history: date, client that installed, title
#   restore            remove the block
param([Parameter(Mandatory)][string]$Step, [string]$Arg)
$ErrorActionPreference = 'Stop'
$rule = 'MyDM lab: MDM only'

switch ($Step) {
  'cut' {
    if (-not (Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue)) {
      New-NetFirewallRule -DisplayName $rule -Direction Outbound -Action Allow -RemoteAddress $Arg | Out-Null
    }
    Set-NetFirewallProfile -All -DefaultOutboundAction Block -LogBlocked True -LogMaxSizeKilobytes 16384 `
      -LogFileName '%systemroot%\system32\LogFiles\Firewall\pfirewall.log'
    Remove-Item "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log" -ErrorAction SilentlyContinue
    'outbound blocked except ' + $Arg
  }
  'check' {
    foreach ($h in 'www.microsoft.com', 'download.windowsupdate.com', 'fe2.update.microsoft.com') {
      $ok = Test-NetConnection $h -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue
      "{0,-30} reachable={1}" -f $h, $ok
    }
    $s = New-Object -ComObject Microsoft.Update.Session
    $sr = $s.CreateUpdateSearcher(); $sr.Online = $true
    try { $r = $sr.Search('IsInstalled=0'); "online Windows Update search: ok, $($r.Updates.Count) updates" }
    catch { "online Windows Update search: failed (0x{0:X8})" -f $_.Exception.HResult }
    $mdm = (Get-Content C:\ProgramData\MDM\state.json -Raw | ConvertFrom-Json).server
    $u = [Uri]$mdm
    "{0,-30} reachable={1}" -f $mdm, (Test-NetConnection $u.Host -Port $u.Port -InformationLevel Quiet)
  }
  'remove' {
    $pkg = Get-WindowsPackage -Online | Where-Object { $_.PackageName -like 'Package_for_DotNetRollup*' -and $_.PackageState -eq 'Installed' }
    foreach ($p in $pkg) {
      "removing $($p.PackageName)"
      dism.exe /Online /Remove-Package "/PackageName:$($p.PackageName)" /Quiet /NoRestart | Out-Null
      "dism exit $LASTEXITCODE"
    }
    Stop-Service MyDMAgent
    Stop-Service wuauserv -Force
    # Windows Update's own download cache: nothing to fall back on.
    Remove-Item "$env:SystemRoot\SoftwareDistribution\Download\*" -Recurse -Force -ErrorAction SilentlyContinue
    # The agent's content cache: the update files must come from the MDM again.
    $st = Get-Content C:\ProgramData\MDM\state.json -Raw
    if ($st.Length -gt 0 -and [int]$st[0] -eq 0xFEFF) { $st = $st.Substring(1) }
    $j = $st | ConvertFrom-Json
    $up = $j.applied.'windows.updates#default'
    $keep = @($up.catalog)
    Get-ChildItem C:\ProgramData\MDM\content -File | Where-Object { $keep -notcontains $_.BaseName } |
      ForEach-Object { "deleting cached $($_.Name) ($([math]::Round($_.Length/1MB,1)) MB)"; Remove-Item $_.FullName -Force }
    Get-ChildItem C:\ProgramData\MDM\update-stage -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
    # Scan again at the next round.
    $up.scanned_at = '2000-01-01T00:00:00+00:00'
    $up.installed = @()
    [IO.File]::WriteAllText('C:\ProgramData\MDM\state.json', ($j | ConvertTo-Json -Depth 64 -Compress), (New-Object Text.UTF8Encoding $false))
    'state reset; restart the VM to finish the removal'
  }
  'history' {
    $s = New-Object -ComObject Microsoft.Update.Session
    $s.CreateUpdateSearcher().QueryHistory(0, 6) | ForEach-Object {
      "{0:u}  result={1}  client={2,-22} {3}" -f $_.Date, $_.ResultCode, $_.ClientApplicationID, $_.Title
    }
    Get-WindowsPackage -Online | Where-Object PackageName -like 'Package_for_DotNetRollup*' |
      ForEach-Object { "{0}  {1}" -f $_.PackageName, $_.PackageState }
  }
  'blocked' {
    $log = "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log"
    if (Test-Path $log) {
      $drops = Get-Content $log | Where-Object { $_ -match ' DROP TCP .* SEND' }
      "dropped outbound TCP connections: $($drops.Count)"
      $drops | ForEach-Object { ($_ -split ' ')[5] } | Group-Object | Sort-Object Count -Descending |
        Select-Object -First 8 | ForEach-Object { "  {0,-16} {1}" -f $_.Name, $_.Count }
    }
  }
  'restore' {
    Set-NetFirewallProfile -All -DefaultOutboundAction NotConfigured -LogBlocked False
    Remove-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue
    'outbound restored'
  }
}
