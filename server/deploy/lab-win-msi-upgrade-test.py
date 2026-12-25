# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: every file of the Windows agent package survives agent updates, and the MyDM window
opens the App Store.

    python server/deploy/lab-win-msi-upgrade-test.py <vm ip> <old.msi> <new.msi> <newer.msi> [<without fix.msi>]

Installs <old.msi>, updates it to <new.msi> and <newer.msi> (each with a higher version) and after
each step looks for every file of the package and for files the package doesn't have. With <without fix.msi> it first shows the fault: the
same update with a package whose File table has no versions loses the App Store, and that
<newer.msi> brings it back on such a PC. Then, with the lab
user signed in on the VM's screen, it opens the MyDM window (WinUI 3) on a stand-in agent
(agent/packaging/tray-fake-agent.ps1), presses Open App Store and asks for an unapproved app there
(lab-win-store-ui.ps1); pictures go to agent/dist/shots/. It replaces the VM's own agent: take a snapshot first and revert
to it afterwards. Prints PASS / FAIL lines and a total.
"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
KEY = os.path.join(os.path.abspath(os.path.join(ROOT, "..", "mydm")), ".lab", "vm_ed25519")
SHOTS = os.path.join(ROOT, "agent", "dist", "shots")
DIR = "C:/msi-upgrade"
ip, packages = sys.argv[1], sys.argv[2:]
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what, flush=True)


def scp(src, dst):
    subprocess.run(["scp", "-q", *OPTS, src, dst], check=True, timeout=600)


def vm(script, args="", timeout=600):
    """Run a PowerShell script file on the VM: no quoting on the way through ssh."""
    local = os.path.join(SHOTS, "step.ps1")
    with open(local, "w", encoding="utf-8-sig") as f:
        f.write(script)
    scp(local, f"lab@{ip}:{DIR}/step.ps1")
    r = subprocess.run(["ssh", *OPTS, f"lab@{ip}",
                        f"powershell -NoProfile -ExecutionPolicy Bypass -File {DIR}/step.ps1 {args}"],
                       capture_output=True, timeout=timeout)
    return (r.stdout + r.stderr).decode("utf-8", "replace").strip()


# What the installed package lists, compared with the disk.
MISSING = r"""
$key = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products\*\InstallProperties' |
    Where-Object DisplayName -eq 'MyDM Agent'
$have = @(Get-ChildItem 'C:\Program Files\MyDM' -Recurse -File -ErrorAction SilentlyContinue).Count
$db = (New-Object -ComObject WindowsInstaller.Installer).OpenDatabase($key.LocalPackage, 0)
$v = $db.OpenView('SELECT `File` FROM `File`'); $v.Execute(); $want = 0
while ($v.Fetch()) { $want++ }
"$(@($key).Count) $($key.DisplayVersion) $have $want $(Test-Path 'C:\Program Files\MyDM\store\MyDM.Store.exe')"
"""
INSTALL = r"""param($name)
$p = Start-Process msiexec.exe -ArgumentList '/i', "C:\msi-upgrade\$name", '/qn', '/norestart', '/l*v', "C:\msi-upgrade\$name.log" -Wait -PassThru
$p.ExitCode
"""
REMOVE = r"""
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object DisplayName -eq 'MyDM Agent' |
    ForEach-Object { (Start-Process msiexec.exe -ArgumentList '/x', $_.PSChildName, '/qn', '/norestart' -Wait -PassThru).ExitCode }
Get-Process mydm-tray, MyDM.Store -ErrorAction SilentlyContinue | Stop-Process -Force
"files left: $(@(Get-ChildItem 'C:\Program Files\MyDM' -Recurse -File -ErrorAction SilentlyContinue).Count)"
"""


def install(path):
    name = os.path.basename(path)
    code = vm(INSTALL, name)
    one, version, have, want, store = (vm(MISSING).split() + [""] * 5)[:5]
    print(f"  {name}: msiexec {code}, version {version}, {have} of {want} files, store {store}", flush=True)
    return code == "0" and one == "1", have == want and store == "True"


os.makedirs(SHOTS, exist_ok=True)
subprocess.run(["ssh", *OPTS, f"lab@{ip}", f"powershell -Command New-Item -ItemType Directory -Force {DIR}"],
               check=True, capture_output=True, timeout=60)
names = [os.path.basename(p) for p in packages]
assert len(set(names)) == len(names), "the packages need different file names"
for p in packages:
    scp(p, f"lab@{ip}:{DIR}/")
old, new, newer = packages[:3]
print("  " + vm(REMOVE).replace("\n", " "), flush=True)
if len(packages) > 3:
    install(old)
    done, whole = install(packages[3])
    ok(done and not whole, "without the fix the update loses the App Store")
    done, whole = install(newer)
    ok(done and whole, "a PC that lost the App Store gets it back with the next update")
    print("  " + vm(REMOVE).replace("\n", " "), flush=True)
done, whole = install(old)
ok(done and whole, "the first package installs every file")
done, whole = install(new)
ok(done and whole, "an update keeps every file")
done, whole = install(newer)
ok(done and whole, "the next update keeps every file too")

# The button of the MyDM window, in the signed-in user's session.
scp(os.path.join(ROOT, "agent", "packaging", "tray-fake-agent.ps1"), f"lab@{ip}:{DIR}/")
scp(os.path.join(HERE, "lab-win-store-ui.ps1"), f"lab@{ip}:{DIR}/ui.ps1")
vm(r"""
$a = New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\msi-upgrade\ui.ps1 -Store "C:\Program Files\MyDM\store" -Fake C:\msi-upgrade\tray-fake-agent.ps1 -Out C:\msi-upgrade'
$p = New-ScheduledTaskPrincipal -UserId lab -LogonType Interactive
Register-ScheduledTask -TaskName msi-upgrade-ui -Action $a -Principal $p -Force | Out-Null
Start-ScheduledTask msi-upgrade-ui
""")
said, end = "", time.time() + 180
while "end" not in said.split() and time.time() < end:
    time.sleep(5)
    said = vm(r"Get-Content C:\msi-upgrade\ui.txt -ErrorAction SilentlyContinue")
print("  " + said.replace("\n", "; "), flush=True)
ok("button True" in said, "the MyDM window has Open App Store")
ok("processes 2" in said, "it opens the WinUI 3 store beside the MyDM window")
ok("apps True" in said, "the store lists the apps")
ok("dialog True" in said and "requested True" in said, "an unapproved app can be requested in its dialog")
ok("dark True" in said, "both windows follow a switch to dark mode without an error (see the pictures)")
for name in ("window", "store", "dialog", "requested", "screen-light", "screen-dark", "window-dark", "store-dark"):
    name = f"msi-upgrade-{name}"
    subprocess.run(["scp", "-q", *OPTS, f"lab@{ip}:{DIR}/{name}.png", SHOTS], timeout=60)
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
