#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: business hours and the tray's activity reports (mdm.update_schedule@1,
docs/design/business-hours-and-activity-aware-updates.md) on the Windows 11 lab VM.

Uses the branch test server of lab-business-hours-test.py (`--up`: API 127.0.0.1:18894, device API
:18895, reached by the VM through ssh -R) and a second agent instance on the VM with its own state
folder and pipe (`MDM_AGENT_SOCKET`), run as LocalSystem through a scheduled task, with a second
tray in the lab user's session on that pipe (the VM's own tray is stopped for the run and started
again afterwards; Winlogon autologon must be on).

  1. the lab MSI 1.0.0 and a schedule holding updates while the user was active in the last
     4 hours: the first install goes ahead; Status.activity_wanted is set;
  2. after a key press in the user's session, the tray reports the user active and the update
     to 1.1.0 is held, reported pending with "the device is in use";
  3. a schedule with business hours all day: held for business hours; the VM's clock moved two hours
     ahead (past max_deferral_hours 1): 1.1.0 installs; the clock is moved back;
  4. clean-up: tasks, test agent, its folder and the lab app are removed, the VM's tray restarted.

  python server/deploy/lab-business-hours-test.py --up <Linux binaries>
  python server/deploy/lab-win-business-hours-test.py [--vm 192.168.243.132] [--bin <dir with mdm-agent.exe, mdm-tray.exe>]
  python server/deploy/lab-business-hours-test.py --down
"""
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
p = argparse.ArgumentParser()
p.add_argument("--vm", default="192.168.243.132")
p.add_argument("--api", default="http://127.0.0.1:18894/api/v1")
p.add_argument("--device-port", type=int, default=18895)
p.add_argument("--lab", default=os.path.join(ROOT, ".lab-quiet"))
p.add_argument("--packages", default=os.path.join(ROOT, ".lab", "test-packages"))
p.add_argument("--bin", default="C:/Users/yplo/.cache/mydm-quiet-target/debug")
a = p.parse_args()
ADMIN = open(os.path.join(a.lab, "admin.txt")).read().strip()
KEY = os.path.join(ROOT, ".lab", "vm_ed25519")
PASSFILE = next(k for k in (os.path.join(ROOT, ".lab", "win-lab.pass"), os.path.join(ROOT, "..", "mydm", ".lab", "win-lab.pass"))
                if os.path.exists(k))
if not os.path.exists(KEY):
    KEY = os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519")
if not os.path.exists(a.packages):
    a.packages = os.path.join(ROOT, "..", "mydm", ".lab", "test-packages")
DIR = r"C:\ProgramData\MDM-quiet"
BIN = r"C:\Users\lab\mdm-quiet"
EXE = BIN + r"\mdm-agent.exe"
TRAY = BIN + r"\mdm-tray.exe"
PIPE = r"\\.\pipe\MyDM.QuietLab"
PIPE_CMD = PIPE.replace("\\", "@BS@")
PRODUCTS = [open(os.path.join(a.packages, "product-code-%s.txt" % v)).read().strip() for v in ("1.0.0", "1.1.0")]
passed = failed = 0


def check(cond, msg):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + msg, flush=True)


def api(method, path, body=None, raw=None, ctype="application/json"):
    req = urllib.request.Request(a.api + path, method=method,
                                 data=raw if raw is not None else (None if body is None else json.dumps(body).encode()),
                                 headers={"Authorization": "Bearer " + ADMIN, "Content-Type": ctype})
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        return {"http_error": e.code, "body": e.read().decode(errors="replace")[:300]}


def ssh_args():
    return ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no"]


def vm(script, timeout=900, stdin=None):
    r = subprocess.run(["ssh", *ssh_args(), "lab@" + a.vm, script], capture_output=True, text=True, timeout=timeout,
                       input=stdin)
    return r.stdout.strip()


WL = r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"


def desktop_user():
    return vm("(Get-Process explorer -IncludeUserName -ErrorAction SilentlyContinue).UserName", timeout=30)


def boot_time():
    return vm("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('s')")


def sign_in():
    """The tray reports activity only from a desktop session: when nobody is signed in, restart
    with a temporary automatic sign-in for the lab user (password over standard input)."""
    if "lab" in desktop_user().lower():
        return False
    pw = open(PASSFILE).read().strip()
    before = boot_time()
    vm("$p = [Console]::In.ReadLine(); Set-ItemProperty '%s' AutoAdminLogon '1'; Set-ItemProperty '%s' DefaultUserName 'lab'; "
       "Set-ItemProperty '%s' DefaultPassword $p; Restart-Computer -Force" % (WL, WL, WL), timeout=60, stdin=pw + "\n")
    time.sleep(30)
    end = time.time() + 900
    while time.time() < end and not (boot_time() not in ("", before) and "lab" in desktop_user().lower()):
        time.sleep(10)
    return True


def task(name, cmdline, user=None, wait=True):
    """A scheduled task: as SYSTEM, or as the signed-in lab user (Interactive)."""
    principal = ("New-ScheduledTaskPrincipal -UserId lab -LogonType Interactive" if user
                 else "New-ScheduledTaskPrincipal -UserId SYSTEM -RunLevel Highest")
    # A double backslash (the pipe name) loses one on its way through ssh: send it as @BS@.
    s = ("$a = New-ScheduledTaskAction -Execute cmd.exe -Argument ('/c \"%s\"'.Replace('@BS@', [string][char]92)); $p = %s; "
         "Register-ScheduledTask -TaskName %s -Action $a -Principal $p -Force | Out-Null; Start-ScheduledTask %s; "
         % (cmdline, principal, name, name))
    if wait:
        s += ("Start-Sleep 2; while ((Get-ScheduledTask %s).State -eq 'Running') { Start-Sleep 2 }; "
              "Unregister-ScheduledTask %s -Confirm:$false" % (name, name))
    return vm(s)


def pipe(req):
    """One agent_local@1 request on the test agent's pipe."""
    body = json.dumps(dict(req, v=1)).replace("'", "''")
    out = vm("$p = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'MyDM.QuietLab', 'InOut'); $p.Connect(5000); "
             "$w = New-Object IO.StreamWriter($p); $w.AutoFlush = $true; $w.WriteLine('%s'); "
             "$r = New-Object IO.StreamReader($p); $r.ReadLine(); $p.Dispose()" % body)
    try:
        return json.loads(out.splitlines()[-1])
    except (ValueError, IndexError):
        return {"client": out[-300:]}


def setting(kind):
    s = pipe({"op": "status", "brief": True}).get("status") or {}
    return next((x for x in s.get("settings", []) if x.get("type", "").startswith(kind)), None)


def installed():
    return vm("Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' | "
              "Where-Object DisplayName -like 'MyDM Lab Test App*' | ForEach-Object DisplayVersion")


def wait(what, f, seconds=240, every=10):
    end = time.time() + seconds
    while time.time() < end:
        r = f()
        if r:
            return r
        pipe({"op": "sync_now"})
        time.sleep(every)
    print("  (timed out waiting for " + what + ")", flush=True)
    return None


def upload(v):
    with open(os.path.join(a.packages, "mydm-lab-app-%s.msi" % v), "rb") as f:
        d = api("POST", "/apps/desktop?scope=machine", raw=f.read(), ctype="application/octet-stream")
    return d["setting"]


SCHED_BUSY = {"max_deferral_hours": 1, "hold_while": {"user_active_minutes": 240, "on_battery": False}}
SCHED_QUIET = {"max_deferral_hours": 1, "business_hours": [{"days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
                                                        "start": "00:00", "end": "00:00"}],
               "hold_while": {"user_active_minutes": 0, "fullscreen": False, "call": False, "on_battery": False}}


def publish(app, sched):
    v = api("POST", "/policies/%s/versions" % PID, {"settings": [
        {"type": "desktop.applications@1", "id": "quiet-msi", "value": app},
        {"type": "mdm.update_schedule@1", "value": sched},
        {"type": "mdm.agent_ui@1", "value": {"show_settings": "full"}}]})
    check("http_error" not in v, "policy version %s published" % v.get("version"))
    api("PUT", "/device-groups/%s/policies" % GID, {"assignments": [{"policy_id": PID, "version": v["version"], "priority": 10}]})


autologon = sign_in()
check("lab" in desktop_user().lower(), "the lab user is signed in at the desktop (%s)" % desktop_user())
tun = subprocess.Popen(["ssh", *ssh_args(), "-o", "ExitOnForwardFailure=yes", "-N", "-R",
                        "%d:127.0.0.1:%d" % (a.device_port, a.device_port), "lab@" + a.vm],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
moved = False
try:
    time.sleep(3)
    vm("New-Item -ItemType Directory -Force '%s' | Out-Null" % BIN)
    for f in ("mdm-agent.exe", "mdm-tray.exe"):
        subprocess.run(["scp", *ssh_args(), os.path.join(a.bin, f), "lab@%s:%s" % (a.vm, BIN.replace("\\", "/") + "/" + f)], check=True)
    app1, app2 = upload("1.0.0"), upload("1.1.0")
    check(app1.get("format") == "msi" and app2.get("version") != app1.get("version"), "both MSI versions read (%s, %s)" % (app1.get("version"), app2.get("version")))
    GID = api("POST", "/device-groups", {"name": "Business hours Windows " + time.strftime("%H%M%S")})["id"]
    PID = api("POST", "/policies", {"name": "Business hours Windows " + time.strftime("%H%M%S")})["id"]

    # ---- 1. first install, activity wanted ----
    publish(app1, SCHED_BUSY)
    tok = api("POST", "/enrollment-tokens", {"platform": "windows", "device_group_id": GID})["token"]
    task("MyDMQuietEnroll", '"%s" --dir "%s" enroll --server http://127.0.0.1:%d --token %s --allow-http > "%s\\enroll.log" 2>&1'
         % (EXE, DIR, a.device_port, tok, BIN))
    print("  " + vm("Get-Content '%s\\enroll.log' -Tail 1" % BIN))
    task("MyDMQuietAgent", 'set MDM_AGENT_SOCKET=%s&& "%s" --dir "%s" run > "%s\\agent.log" 2>&1' % (PIPE_CMD, EXE, DIR, BIN), wait=False)
    vm("Get-Process mydm-tray -ErrorAction SilentlyContinue | Stop-Process -Force")
    task("MyDMQuietTray", 'set MDM_AGENT_SOCKET=%s&& "%s"' % (PIPE_CMD, TRAY), user=True, wait=False)
    check(wait("the first install", lambda: installed() == "1.0.0") is not None, "first install of 1.0.0 goes ahead")
    st = wait("activity_wanted", lambda: (pipe({"op": "status", "brief": True}).get("status") or {}).get("activity_wanted"), seconds=120)
    check(st is True, "Status.activity_wanted set: the tray reports activity")

    # ---- 2. the tray's report holds the update ----
    task("MyDMQuietKey", "powershell -NoProfile -Command \"$s = New-Object -ComObject WScript.Shell; $s.SendKeys('+')\"", user=True)
    time.sleep(70)  # the tray reports once a minute
    print("  sessions: " + " | ".join(vm("quser 2>&1").splitlines()), flush=True)
    publish(app2, SCHED_BUSY)
    held = wait("the activity hold", lambda: (lambda s: s if s and "in use" in (s.get("detail") or "") else None)(setting("desktop.applications")))
    check(held is not None and held.get("state") == "pending", "update to 1.1.0 held while the user is active (%s)" % (held or {}).get("detail"))
    check(installed() == "1.0.0", "1.0.0 still installed")
    if held is None:
        print("  app: %s; schedule: %s" % (setting("desktop.applications"), setting("mdm.update_schedule")), flush=True)

    # ---- 3. business hours, then the deadline ----
    publish(app2, SCHED_QUIET)
    held = wait("the business hours hold", lambda: (lambda s: s if s and "business hours" in (s.get("detail") or "") else None)(setting("desktop.applications")))
    check(held is not None, "held for business hours (%s)" % (held or {}).get("detail"))
    us = setting("mdm.update_schedule")
    check(us is not None and "holding back" in (us.get("detail") or ""), "the schedule says what it holds (%s)" % (us or {}).get("detail"))
    vm("Set-Date -Adjust (New-TimeSpan -Hours 2) | Out-Null")
    moved = True
    check(wait("the deadline install", lambda: installed() == "1.1.0", seconds=300) is not None, "past the deferral limit 1.1.0 installs")
finally:
    if moved:
        vm("Set-Date -Adjust (New-TimeSpan -Hours -2) | Out-Null; w32tm /resync /nowait 2>&1 | Out-Null")
    if autologon:
        vm("Set-ItemProperty '%s' AutoAdminLogon '0'; Remove-ItemProperty '%s' -Name DefaultPassword -ErrorAction SilentlyContinue"
           % (WL, WL))
    print("--- agent log tail ---\n" + vm("Get-Content '%s\\agent.log' -Tail 6" % BIN))
    vm("foreach ($t in 'MyDMQuietAgent','MyDMQuietTray') { Stop-ScheduledTask $t -ErrorAction SilentlyContinue; "
       "Unregister-ScheduledTask $t -Confirm:$false -ErrorAction SilentlyContinue }; "
       "Get-Process mdm-agent,mdm-tray -ErrorAction SilentlyContinue | Where-Object Path -like '%s*' | Stop-Process -Force" % BIN)
    for pc in PRODUCTS:
        vm("Start-Process msiexec.exe -ArgumentList '/x','%s','/qn' -Wait" % pc)
    vm("Remove-Item -Recurse -Force '%s','%s' -ErrorAction SilentlyContinue" % (DIR, BIN))
    task("MyDMTrayBack", '"C:\\Program Files\\MyDM\\mydm-tray.exe"', user=True, wait=False)
    time.sleep(3)
    vm("Unregister-ScheduledTask MyDMTrayBack -Confirm:$false -ErrorAction SilentlyContinue")
    check(installed() == "", "lab app removed, test agent gone")
    tun.terminate()
    print("%d/%d passed" % (passed, passed + failed), flush=True)
    sys.exit(1 if failed else 0)
