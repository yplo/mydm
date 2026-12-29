# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: give a person who is signed in on a Windows lab VM a lock screen picture, the way the
tray does (WinRT `LockScreen`), so that pictures of the sign-in screen for the guides show MyDM's own
green hills and not a photo of Windows Spotlight.

    python server/deploy/lab-win-lockscreen.py <vm ip> <local account> <picture.jpg>

When the account isn't signed in, the picture is set for the whole PC instead (PersonalizationCSP).
Draw the picture with the console's image generator (console/src/brandImage.ts, palette `hills`).
Prints the picture Windows then names, and exits 1 when it isn't this one."""
import base64
import os
import subprocess
import sys

KEY = os.path.join(r"F:\Development\mydm", ".lab", "vm_ed25519")
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
ip, account, picture = sys.argv[1:4]

# Runs as the person: only they can set their own lock screen.
SET = r"""
Add-Type -AssemblyName System.Runtime.WindowsRuntime
[void][Windows.System.UserProfile.LockScreen,Windows.System.UserProfile,ContentType=WindowsRuntime]
[void][Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime]
$as = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 }
$op = $as | Where-Object { $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' } | Select-Object -First 1
$act = $as | Where-Object { $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' } | Select-Object -First 1
$t = $op.MakeGenericMethod([Windows.Storage.StorageFile]).Invoke($null, @([Windows.Storage.StorageFile]::GetFileFromPathAsync('C:\Users\Public\hills.jpg')))
$t.Wait(); $f = $t.Result
$act.Invoke($null, @([Windows.System.UserProfile.LockScreen]::SetImageFileAsync($f))).Wait()
[Windows.System.UserProfile.LockScreen]::OriginalImageFile.AbsoluteUri | Set-Content C:\Users\Public\hills-__WHO__.txt
""".replace("__WHO__", account)
encoded = base64.b64encode(SET.encode("utf-16-le")).decode()
subprocess.run(["scp", "-q", *OPTS, picture, f"lab@{ip}:C:/Users/Public/hills.jpg"], check=True)
RUN = f"""
$who = '{account}'
if (((quser 2>$null) -replace '^>', ' ' | Select-Object -Skip 1 | ForEach-Object {{ ($_.Trim() -split '\\s+')[0] }}) -contains $who) {{
  [IO.File]::WriteAllText('C:\\Users\\Public\\hills.ps1', [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{encoded}')))
  $a = New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\\Users\\Public\\hills.ps1'
  $p = New-ScheduledTaskPrincipal -UserId $who -LogonType Interactive
  Register-ScheduledTask -TaskName MyDMHills -Action $a -Principal $p -Force | Out-Null
  Start-ScheduledTask MyDMHills
  foreach ($i in 1..30) {{ Start-Sleep 1; if (Test-Path "C:\\Users\\Public\\hills-$who.txt") {{ break }} }}
  Unregister-ScheduledTask MyDMHills -Confirm:$false
  Get-Content "C:\\Users\\Public\\hills-$who.txt"
}} else {{
  # Nobody to set it for yet: the PC's own lock screen picture, as device management sets it.
  $k = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\PersonalizationCSP'
  New-Item $k -Force | Out-Null
  Set-ItemProperty $k LockScreenImagePath 'C:\\Users\\Public\\hills.jpg'
  Set-ItemProperty $k LockScreenImageUrl 'C:\\Users\\Public\\hills.jpg'
  Set-ItemProperty $k LockScreenImageStatus 1 -Type DWord
  # A sign-in screen that is up already keeps the picture it started with; Windows starts it again by itself.
  Stop-Process -Name LogonUI -Force -ErrorAction SilentlyContinue
  'the PC: ' + (Get-ItemProperty $k).LockScreenImagePath
}}
"""
# On standard input: the command line would be too long.
r = subprocess.run(["ssh", *OPTS, f"lab@{ip}", "powershell -NoProfile -Command -"], input=RUN + "\n\n", text=True,
                   capture_output=True, timeout=180)
print(account, "lock screen:", r.stdout.strip() or r.stderr.strip()[-300:])
sys.exit(0 if "hills.jpg" in r.stdout else 1)
