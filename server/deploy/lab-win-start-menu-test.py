# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the Start menu's MyDM entry opens the same window as the tray's menu.

    python server/deploy/lab-win-start-menu-test.py <vm ip> <agent.msi> <mydm-tray.exe>

Installs <agent.msi>, puts <mydm-tray.exe> in its place and, in the signed-in lab user's session with a
tray running, opens the Start menu's MyDM and App Store entries and reads which windows come up: first
with the package's own tray (shown for comparison), then with the new one, then with the new one while
the WinUI 3 app is missing, where the native window has to open. When nobody is signed in at the VM's
screen, it restarts the VM with a temporary automatic sign-in (password from .lab/win-lab.pass). It replaces the VM's own agent: take a
snapshot first and revert to it afterwards. Prints PASS / FAIL lines and a total.
"""
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
LAB = os.path.join(os.path.abspath(os.path.join(ROOT, "..", "mydm")), ".lab")
KEY = os.path.join(LAB, "vm_ed25519")
DIR = "C:/start-menu"
ip, msi, tray = sys.argv[1:4]
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
WINUI, NATIVE = "WinUIDesktopWin32WindowClass", "MyDMInfoWindow"
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what, flush=True)


def put(src, name):
    subprocess.run(["scp", "-q", *OPTS, src, f"lab@{ip}:{DIR}/{name}"], check=True, timeout=600)


def vm(script, name="step.ps1"):
    """Run a PowerShell script file on the VM: no quoting on the way through ssh."""
    with tempfile.TemporaryDirectory() as d:
        local = os.path.join(d, name)
        with open(local, "w", encoding="utf-8-sig") as f:
            f.write(script)
        put(local, name)
    r = subprocess.run(["ssh", *OPTS, f"lab@{ip}",
                        f"powershell -NoProfile -ExecutionPolicy Bypass -File {DIR}/{name}"],
                       capture_output=True, timeout=600)
    return (r.stdout + r.stderr).decode("utf-8", "replace").strip()


WL = "HKLM:/SOFTWARE/Microsoft/Windows NT/CurrentVersion/Winlogon"


def line(command, stdin=""):
    """One short command, "" while the VM is restarting."""
    try:
        r = subprocess.run(["ssh", *OPTS, f"lab@{ip}", command], input=stdin.encode(), capture_output=True, timeout=60)
    except subprocess.TimeoutExpired:
        return ""
    return r.stdout.decode("utf-8", "replace").strip()


def sign_in():
    """Windows open only in a desktop session: when nobody is signed in, restart with an automatic
    sign-in for the lab user (password over standard input), and turn it off again once it worked."""
    def desktop():
        return "lab" in line("(Get-Process explorer -IncludeUserName -ErrorAction SilentlyContinue).UserName").lower()

    def boot():
        return line("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('s')")

    if desktop():
        return True
    with open(os.path.join(LAB, "win-lab.pass"), encoding="utf-8") as f:
        password = f.read().strip()
    before = boot()
    line(f"$p = [Console]::In.ReadLine(); Set-ItemProperty '{WL}' AutoAdminLogon '1'; "
         f"Set-ItemProperty '{WL}' DefaultUserName 'lab'; Set-ItemProperty '{WL}' DefaultPassword $p; "
         "Restart-Computer -Force", password + "\n")
    end, there = time.time() + 600, False
    while time.time() < end and not there:
        time.sleep(10)
        there = boot() not in ("", before) and desktop()
    line(f"Set-ItemProperty '{WL}' AutoAdminLogon '0'; Remove-ItemProperty '{WL}' DefaultPassword -ErrorAction SilentlyContinue")
    time.sleep(20)
    return there


# In the user's session: a tray, then each Start menu entry; writes "<entry> <window classes>" lines.
UI = r"""
Add-Type @'
using System; using System.Text; using System.Collections.Generic; using System.Runtime.InteropServices;
public class W { delegate bool P(IntPtr h, IntPtr l);
[DllImport("user32")] static extern bool EnumWindows(P p, IntPtr l);
[DllImport("user32")] static extern bool IsWindowVisible(IntPtr h);
[DllImport("user32", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
public static List<string> All() { var a = new List<string>(); EnumWindows((h, l) => { var c = new StringBuilder(200);
  if (IsWindowVisible(h)) { GetClassName(h, c, 200); a.Add(c.ToString()); } return true; }, IntPtr.Zero); return a; } }
'@
$out = 'C:\start-menu\ui.txt'
function Stop-All { Get-Process mydm-tray, MyDM.Store -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 1 }
Stop-All
Start-Process 'C:\Program Files\MyDM\mydm-tray.exe'; Start-Sleep 5
$first = @(Get-Process mydm-tray -ErrorAction SilentlyContinue).Count
$lines = @("tray $first")
foreach ($entry in 'MyDM', 'MyDM App Store') {
    $link = Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs" -Recurse -Filter "$entry.lnk" | Select-Object -First 1
    Start-Process $link.FullName; Start-Sleep 10
    $seen = [W]::All() | Where-Object { $_ -in 'WinUIDesktopWin32WindowClass', 'MyDMInfoWindow' }
    $lines += "$($entry -replace ' ', '_') $($seen -join ' ')"
    Get-Process MyDM.Store -ErrorAction SilentlyContinue | Stop-Process -Force
    Get-Process mydm-tray | Sort-Object StartTime | Select-Object -Skip 1 | Stop-Process -Force; Start-Sleep 1
}
Stop-All
$lines + 'end' | Set-Content $out
"""
RUN = r"""
Remove-Item C:\start-menu\ui.txt -ErrorAction SilentlyContinue
$a = New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\start-menu\ui.ps1'
Register-ScheduledTask -TaskName start-menu-ui -Action $a -Principal (New-ScheduledTaskPrincipal -UserId lab -LogonType Interactive) -Force | Out-Null
Start-ScheduledTask start-menu-ui
foreach ($i in 1..45) { Start-Sleep 2; if ((Get-Content C:\start-menu\ui.txt -ErrorAction SilentlyContinue) -contains 'end') { break } }
Get-Content C:\start-menu\ui.txt
"""


def entries(what):
    said = vm(RUN, "run.ps1")
    print(f"  {what}: " + said.replace("\r", "").replace("\n", "; "), flush=True)
    seen = {w[0]: w[1:] for w in (line.split() for line in said.splitlines()) if w}
    ok(seen.get("tray") == ["1"], f"{what}: one tray runs before the entries are opened")
    return seen.get("MyDM"), seen.get("MyDM_App_Store")


signed_in = sign_in()
ok(signed_in, "the lab user is signed in at the VM's screen")
if not signed_in:
    sys.exit(1)
subprocess.run(["ssh", *OPTS, f"lab@{ip}", f"powershell -Command New-Item -ItemType Directory -Force {DIR}"],
               check=True, capture_output=True, timeout=60)
put(msi, "agent.msi")
put(tray, "mydm-tray.exe")
with open(os.path.join(tempfile.gettempdir(), "mydm-start-menu-ui.ps1"), "w", encoding="utf-8-sig") as f:
    f.write(UI)
put(f.name, "ui.ps1")
os.remove(f.name)
print("  " + vm(r"""
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object DisplayName -eq 'MyDM Agent' |
    ForEach-Object { "removed $((Start-Process msiexec.exe -ArgumentList '/x', $_.PSChildName, '/qn', '/norestart' -Wait -PassThru).ExitCode)" }
"installed $((Start-Process msiexec.exe -ArgumentList '/i', 'C:\start-menu\agent.msi', '/qn', '/norestart' -Wait -PassThru).ExitCode)"
""").replace("\r", "").replace("\n", "; "), flush=True)
window, store = entries("the package's own tray")
ok(window == [NATIVE] and store == [WINUI], "before: MyDM opens the native window, App Store the WinUI 3 one")
print("  " + vm(r"""
Get-Process mydm-tray -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 1
Copy-Item C:\start-menu\mydm-tray.exe 'C:\Program Files\MyDM\mydm-tray.exe' -Force
"same file: $((Get-FileHash C:\start-menu\mydm-tray.exe).Hash -eq (Get-FileHash 'C:\Program Files\MyDM\mydm-tray.exe').Hash)"
"""), flush=True)
window, store = entries("the new tray")
ok(window == [WINUI], "MyDM opens the WinUI 3 window")
ok(store == [WINUI], "App Store still opens the WinUI 3 store")
vm(r"Rename-Item 'C:\Program Files\MyDM\store' store-away")
window, _ = entries("the new tray without the WinUI 3 app")
ok(window == [NATIVE], "MyDM opens the native window where the WinUI 3 app is missing")
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
