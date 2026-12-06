# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab: point the Windows lab VM's Windows Update client at a WSUS endpoint and run a scan.
# Copy to the VM and run as an administrator over SSH.
#   point <url>   set WUServer/WUStatusServer/UseWUServer (the same values Group Policy sets)
#   scan          search for updates against the managed server as SYSTEM, print the result
#   log           decode the Windows Update ETW log, print the lines about the server
#   unpoint       remove the policy values
param([Parameter(Mandatory)][string]$Step, [string]$Arg)
$ErrorActionPreference = 'Stop'
$wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
switch ($Step) {
  'point' {
    New-Item $wu -Force | Out-Null; New-Item "$wu\AU" -Force | Out-Null
    Set-ItemProperty $wu WUServer $Arg; Set-ItemProperty $wu WUStatusServer $Arg
    Set-ItemProperty "$wu\AU" UseWUServer 1 -Type DWord
    Restart-Service wuauserv -Force
    "Windows Update now uses $Arg"
  }
  'unpoint' {
    Remove-ItemProperty $wu WUServer, WUStatusServer -ErrorAction SilentlyContinue
    Remove-ItemProperty "$wu\AU" UseWUServer -ErrorAction SilentlyContinue
    Restart-Service wuauserv -Force
    'policy removed'
  }
  { $_ -in 'scan', 'install' } {
    $install = if ($Step -eq 'install') { '$true' } else { '$false' }
    $out = 'C:\Windows\Temp\mydm-wsus-scan.txt'
    Remove-Item $out -ErrorAction SilentlyContinue
    $cmd = @"
`$ErrorActionPreference = 'Stop'
try {
  `$s = New-Object -ComObject Microsoft.Update.Session
  `$s.ClientApplicationID = 'MyDM WSUS spike'
  `$sr = `$s.CreateUpdateSearcher()
  `$sr.ServerSelection = 1
  `$r = `$sr.Search('IsInstalled=0')
  "result=`$(`$r.ResultCode) updates=`$(`$r.Updates.Count)" | Out-File $out
  foreach (`$u in `$r.Updates) { "  `$(`$u.Identity.UpdateID) `$(`$u.Title)" | Out-File $out -Append }
  if ($install -and `$r.Updates.Count -gt 0) {
    `$d = `$s.CreateUpdateDownloader(); `$d.Updates = `$r.Updates
    `$dr = `$d.Download(); "download result=`$(`$dr.ResultCode) hresult=0x{0:X8}" -f `$dr.HResult | Out-File $out -Append
    `$i = `$s.CreateUpdateInstaller(); `$i.Updates = `$r.Updates
    `$ir = `$i.Install(); "install result=`$(`$ir.ResultCode) hresult=0x{0:X8} reboot=`$(`$ir.RebootRequired)" -f `$ir.HResult | Out-File $out -Append
  }
} catch { 'failed 0x{0:X8} {1}' -f `$_.Exception.HResult, `$_.Exception.Message | Out-File $out -Append }
'done' | Out-File $out -Append
"@
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
    $a = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -EncodedCommand $enc"
    Register-ScheduledTask -TaskName 'MyDM WSUS spike scan' -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask 'MyDM WSUS spike scan'
    $t = 0
    while (-not ((Test-Path $out) -and (Select-String -Path $out -Pattern '^done$' -Quiet)) -and $t -lt 1800) { Start-Sleep 5; $t += 5 }
    Unregister-ScheduledTask 'MyDM WSUS spike scan' -Confirm:$false
    if (Test-Path $out) { Get-Content $out } else { 'no result after 30 minutes' }
  }
  'log' {
    $f = 'C:\Windows\Temp\mydm-wu.log'
    Get-WindowsUpdateLog -LogPath $f | Out-Null
    Get-Content $f | Select-String -Pattern 'Server|WUServer|SOAP|0x8024|WS error|SelfUpdate|wuident|ProtocolTalker|Cookie|Sync' |
      Select-Object -Last 80 | ForEach-Object { $_.Line }
  }
}
