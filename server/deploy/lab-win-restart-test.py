# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: App Store installs that need a restart, with real restarts of a Windows VM (contract
section 71, docs/design/restarts-for-app-store-installs.md), against this branch's own server.

    sh server/deploy/lab.sh build storerestart && sh server/deploy/lab.sh up storerestart
    python server/deploy/lab-win-restart-test.py <vm ip> <vnc port> <lab-restart-app.exe> <folder for pictures>

The VM has this branch's MSI installed and its built-in VNC on, which also sees the sign-in screen
(lab-vnc-shot.py). Its agent is enrolled anew with this branch's server, so run it from a snapshot
and revert the VM afterwards. lab-restart-app.c is the installer. The agent reaches the server
through a relay on this PC's address in the VMs' network. Windows 7 and 8.1 have no SSH:
LAB_SHELL=<control port> uses lab-win7-shell.py instead. LAB_PASS names the file with the lab
account's password, LAB_VMX the VM's .vmx (part I needs it). ONLY=<letters> runs some parts:

A  without the setting, somebody signed in: the app waits, Restart now restarts, then it is done
B  the installer wants a restart first; by hand too
C  automatic and before the sign-in, two apps: the view covers the sign-in screen, then goes away
D  Windows keeps asking for a restart: three further ones, then it stops and says so
E  the time limit: the view goes, the installation goes on and ends well
F  the agent ended for good: the view goes within about a minute
G  an account that signs in by itself: the view covers its desktop
H  at every start: a required app and an update that business hours hold install before the
   sign-in; a start with nothing to install or without the server isn't held up
I  the same after a shutdown with fast startup (Windows 8 and later)

Prints PASS / FAIL lines and a total.
"""
import base64
import json
import os
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.environ.get("LAB_MAIN", "F:/Development/mydm")
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
API, DEVICE_PORT = "http://127.0.0.1:24640/api/v1", 24641
ADMIN = open(os.path.join(ROOT, ".lab-storerestart", "admin.txt")).read().strip()
IP, VNC, APP, SHOTS = sys.argv[1:5]
ONLY = os.environ.get("ONLY", "ABCDEFGHI")
SHELL = os.environ.get("LAB_SHELL")
VMX = os.environ.get("LAB_VMX")
PASS = os.environ.get("LAB_PASS", os.path.join(MAIN, ".lab", "win-lab.pass"))
HOST = os.environ.get("LAB_HOST", "192.168.243.1")
VMRUN = r"C:\Program Files\VMware\VMware Workstation\vmrun.exe"
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
AGENT = r"C:\Program Files\MyDM\mydm-agent.exe"
STATE, TMP = r"C:\ProgramData\MyDM", r"C:\mydm-restart"
WL = r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(time.strftime("%H:%M:%S ") + ("PASS: " if cond else "FAIL: ") + what, flush=True)
    return cond


def vm(cmd, timeout=90, stdin=None):
    """Runs a PowerShell command (2.0 on Windows 7) in the VM; empty while it doesn't answer."""
    if stdin is not None:
        code = base64.b64encode(stdin.encode()).decode()
        cmd = f"$in = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{code}')); " + cmd
    try:
        if SHELL:
            req = urllib.request.Request(f"http://127.0.0.1:{SHELL}/", data=cmd.encode(), headers={"X-Timeout": str(timeout)}, method="POST")
            with urllib.request.urlopen(req, timeout=timeout + 30) as r:
                out = r.read().decode("utf-8", "replace").replace("\r", "").strip()
            out, _, code = out.rpartition("exit=")
            if code.strip() == "-2" and timeout > 60:
                print("  no answer to:", cmd[:150], flush=True)
            return "" if code.strip() == "-2" else out.strip()
        # Through standard input: nothing shows on a command line, and no quoting on the way.
        r = subprocess.run(["ssh", *OPTS, f"lab@{IP}", "powershell -NoProfile -NonInteractive -Command -"], capture_output=True,
                           timeout=timeout, input=(cmd + "\n").encode())
    except (subprocess.TimeoutExpired, OSError):
        return ""
    return (r.stdout.decode(errors="replace").strip() or r.stderr.decode(errors="replace").strip()).replace("\r", "")


def put(path, text):
    code = base64.b64encode(text.encode()).decode()
    vm(f"[IO.File]::WriteAllBytes('{path}', [Convert]::FromBase64String('{code}'))")


def api(path, body=None, method=None, raw=None):
    req = urllib.request.Request(API + path, method=method or ("POST" if body is not None or raw else "GET"),
                                 data=raw or (json.dumps(body).encode() if body is not None else None),
                                 headers={"Authorization": f"Bearer {ADMIN}", "X-Filename": "lab-restart-app.exe",
                                          "Content-Type": "application/octet-stream" if raw else "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{path}: {e.code} {e.read().decode(errors='replace')[:400]}") from None


def wait(f, seconds, every=3):
    end = time.time() + seconds
    while time.time() < end:
        v = f()
        if v:
            return v
        time.sleep(every)
    return None


ASK_PS1 = r"""param([string]$Request, [string]$Out = '')
Add-Type -AssemblyName System.Core
$p = New-Object IO.Pipes.NamedPipeClientStream('.', 'MyDM.Agent', [IO.Pipes.PipeDirection]::InOut)
$p.Connect(20000)
$w = New-Object IO.StreamWriter($p); $r = New-Object IO.StreamReader($p)
$w.WriteLine([IO.File]::ReadAllText($Request)); $w.Flush(); $l = $r.ReadLine(); $p.Dispose()
if ($Out) { [IO.File]::WriteAllText("$Out.tmp", $l); Move-Item -Force "$Out.tmp" $Out } else { $l }
"""


def in_session(cmdline, name):
    vm(f"schtasks /Create /F /TN MyDMRestart{name} /SC ONCE /ST 23:59 /RU lab /IT /TR \"{cmdline}\" | Out-Null; "
       f"schtasks /Run /TN MyDMRestart{name} | Out-Null")


def ask(req, desk=False):
    """One agent_local@1 request; `desk`: as the person at the desktop, which SSH is not."""
    put(TMP + r"\ask.json", json.dumps(dict(req, v=1)))
    if desk:
        out = TMP + r"\answer.json"
        vm(f"Remove-Item -Force '{out}' -ErrorAction SilentlyContinue")
        in_session(f"powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File {TMP}\\ask.ps1 {TMP}\\ask.json {out}", "Ask")
        text = wait(lambda: vm(f"if (Test-Path '{out}') {{ [IO.File]::ReadAllText('{out}') }}"), 40, 1) or ""
    else:
        text = vm(f"powershell -NoProfile -ExecutionPolicy Bypass -File {TMP}\\ask.ps1 {TMP}\\ask.json")
    try:
        return json.loads(text.splitlines()[-1])
    except (ValueError, IndexError):
        return {"client": text[-300:]}


def status():
    return ask({"op": "status"}).get("status") or {}


def app(name):
    return next((a for a in status().get("apps", []) if a.get("name") == name), {})


def installed(name):
    return vm(f"(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{name}' -ErrorAction SilentlyContinue).DisplayVersion") == "1.0"


def boot():
    """Names this start of the VM by the shutdown before it; empty while it doesn't answer."""
    t = vm("'b' + ((Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Windows').ShutdownTime -join '.')", 25)
    return t if t[:1] == "b" and "." in t else ""


def restarted(before, seconds):
    return wait(lambda: (lambda b: b if b and b != before else None)(boot()), seconds, 2)


def views():
    """The view's processes: session, account."""
    t = vm("Get-WmiObject Win32_Process -Filter \"Name='mydm-tray.exe'\" | Where-Object { $_.CommandLine -like '*--startup-install*' } | "
           "ForEach-Object { \"$($_.SessionId) $($_.GetOwner().User)\" }", 30)
    return [x for x in t.splitlines() if x[:1].isdigit()]


def explorer():
    return vm("(Get-Process explorer -ErrorAction SilentlyContinue | Measure-Object).Count", 30) not in ("0", "")


def shot(name):
    os.makedirs(SHOTS, exist_ok=True)
    try:
        subprocess.run([sys.executable, os.path.join(HERE, "lab-vnc-shot.py"), "127.0.0.1", VNC, os.path.join(SHOTS, name + ".png")],
                       capture_output=True, timeout=40)
    except subprocess.TimeoutExpired:
        pass


class Film:
    """A picture of the screen every few seconds, also while Windows starts."""
    def __init__(self, name, every=6):
        self.go, self.n = True, 0

        def run():
            while self.go:
                self.n += 1
                shot(f"{name}-{self.n:03}")
                time.sleep(every)
        self.t = threading.Thread(target=run, daemon=True)
        self.t.start()

    def end(self):
        self.go = False
        self.t.join(60)


def sign_in(on):
    """Whether the lab account signs in by itself, from the next start on."""
    if on:
        pw = open(PASS).read().strip()
        vm(f"$p = $in; Set-ItemProperty '{WL}' AutoAdminLogon '1'; Set-ItemProperty '{WL}' DefaultUserName 'lab'; "
           f"Set-ItemProperty '{WL}' DefaultPassword $p", stdin=pw)
    else:
        vm(f"Set-ItemProperty '{WL}' AutoAdminLogon '0'; Remove-ItemProperty '{WL}' DefaultPassword -ErrorAction SilentlyContinue")


def restart():
    b = boot()
    vm("shutdown.exe /r /f /t 1", 30)
    return restarted(b, 420)


def publish(settings):
    v = api(f"/policies/{policy}/versions", {"settings": settings})
    api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": policy, "version": v["version"], "priority": 10}]}, "PUT")


def offer(apps, rule):
    """Publishes the apps [(name, seconds, kind)] as offers, and the setting."""
    s = [{"type": "mdm.agent_ui@1", "value": {"show_settings": "full", "show_app_store": True}}]
    s += [{"type": "desktop.store_app@1", "id": n.lower().replace(" ", "-"),
           "value": {"name": n, "publisher": "MyDM Lab", "category": "Lab", "format": "exe", "version": "1.0", "display_name": n,
                     "install_args": [n, str(secs), kind], "mdm": {"sha256": blob["sha256"], "size": blob["size"]}}} for n, secs, kind in apps]
    if rule:
        s.append({"type": "desktop.startup_install@1", "value": rule})
    publish(s)

    def there():
        ask({"op": "sync_now"})
        return {n for n, _, _ in apps} <= {a["name"] for a in status().get("apps", [])}
    if not ok(wait(there, 180, 8), f"offered: {', '.join(n for n, _, _ in apps)}"):
        return False
    for n, _, _ in apps:
        r = ask({"op": "install_app", "id": app(n).get("id")})
        if r.get("error") or r.get("client"):
            print("  install_app:", r, flush=True)
    return True


def detail():
    return next((x.get("detail") or "" for x in status().get("settings", []) if x.get("type") == "desktop.startup_install@1"), "")


AUTO = {"restart": "automatic", "warning_minutes": 1, "before_sign_in": True, "max_minutes": 30}


def part_a():
    sign_in(True)
    ok(restart() and wait(explorer, 240, 5), "the lab user is signed in at the desktop")
    offer([("Lab Finish", 5, "finish")], None)
    ok(wait(lambda: app("Lab Finish").get("restart") == "finish", 120), "installed, waits for a restart")
    ok(app("Lab Finish").get("state") == "installing", "older App Stores see it as installing")
    # Windows 7 and 8.1 have the tray's own store window.
    in_session(r"'C:\Program Files\MyDM\mydm-tray.exe' --store" if SHELL else r"'C:\Program Files\MyDM\store\MyDM.Store.exe'", "Store")
    time.sleep(25)
    if vm("[Environment]::OSVersion.Version.Major * 100 + [Environment]::OSVersion.Version.Minor") in ("602", "603"):
        # Windows 8 and 8.1 start with the Start screen: over to the desktop.
        in_session("explorer.exe shell:::{3080F90D-D7AD-11D9-BD98-0000947B0257}", "Desktop")
        time.sleep(6)
    shot("a-store")
    b = boot()
    r = ask({"op": "restart_now"})
    ok((r.get("error") or {}).get("code") == "refused", f"someone who isn't at the desktop can't restart it ({r.get('error')})")
    r = ask({"op": "restart_now"}, True)
    if (r.get("error") or {}).get("code") == "others":
        r = ask({"op": "restart_now", "others_ok": True}, True)
    ok(not r.get("error") and not r.get("client"), f"Restart now is taken ({r})")
    ok(restarted(b, 420), "the computer restarts")
    ok(wait(lambda: app("Lab Finish").get("state") == "installed", 240, 5), "then the app is installed")
    ok(not app("Lab Finish").get("restart"), "and waits for nothing")


def part_b():
    offer([("Lab Retry", 5, "retry")], None)
    ok(wait(lambda: app("Lab Retry").get("restart") == "retry", 120), "the installer wants a restart first")
    ok(not installed("Lab Retry"), "not installed yet")
    restart()
    ok(wait(lambda: installed("Lab Retry"), 300, 5), "installed by itself after the restart")
    ok(wait(lambda: app("Lab Retry").get("restart") == "finish", 60), "and waits for the restart that finishes it")
    restart()
    ok(wait(lambda: app("Lab Retry").get("state") == "installed", 240, 5), "done after that one")


def watch_view(name, seconds=900):
    """From the restart on until the view was there and went: where it ran, and the seconds it stood."""
    film, seen, since, desk = Film(name), None, 0, False
    end = time.time() + seconds
    while time.time() < end:
        v = views()
        if v and not seen:
            seen, since = v, time.time()
        if v:
            desk = desk or explorer()
        # Twice: a VM that is busy or restarts gives no answer now and then.
        if seen and not v and boot():
            time.sleep(3)
            if boot() and not views():
                break
        time.sleep(2)
    film.end()
    return seen, round(time.time() - since) if since else 0, desk


def nobody():
    sign_in(False)
    ok(restart(), "restarted with nobody signed in")
    time.sleep(20)


def part_c():
    nobody()
    b = boot()
    offer([("Lab Editor", 40, "retry"), ("Lab Database", 40, "retry"), ("Lab Tool", 3, "finish")], AUTO)
    ok(restarted(b, 420), "the computer restarts by itself")
    seen, secs, desk = watch_view("c-view")
    ok(seen and seen[0].endswith("SYSTEM") and not seen[0].startswith("0 "), f"the view is on the screen, as SYSTEM ({seen}, {secs} s)")
    ok(not desk, "no desktop meanwhile")
    shot("c-after")
    ok(all(installed(n) for n in ("Lab Editor", "Lab Database", "Lab Tool")), "all three are installed when it goes")
    s = status()
    ok(all(a["state"] == "installed" and not a.get("restart") for a in s.get("apps", [])), "and the App Store says so")
    ok(not s.get("startup_install"), "the status says that it is over")


def part_d():
    nobody()
    starts = [boot()]
    offer([("Lab Flag", 3, "flag")], AUTO)
    film = Film("d-view", 8)
    end = time.time() + 2400
    last = time.time()
    while time.time() < end and time.time() - last < 420:
        b = boot()
        if b and b != starts[-1]:
            starts.append(b)
            last = time.time()
            print(f"  start {len(starts) - 1}: {b}", flush=True)
        time.sleep(4)
    film.end()
    # One restart for the app, then three more.
    ok(len(starts) - 1 == 4, f"one restart and three further ones ({len(starts) - 1})")
    ok(not views(), "no view is left")
    ok(installed("Lab Flag"), "the app is installed")
    ok("not restarted again" in detail(), f"the setting says that it stopped ({detail()})")
    vm("schtasks /Delete /F /TN MyDMLabFlag; reg delete 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired' /f")


def part_e():
    nobody()
    b = boot()
    offer([("Lab Slow", 420, "retry")], dict(AUTO, max_minutes=5))
    ok(restarted(b, 420), "the computer restarts by itself")
    seen, secs, _ = watch_view("e-limit")
    ok(seen and 200 <= secs <= 330, f"the view goes at the time limit ({secs} s)")
    ok(not installed("Lab Slow"), "while the installer still works")
    ok(wait(lambda: installed("Lab Slow"), 400, 10), "which ends well behind it")
    ok(wait(lambda: app("Lab Slow").get("state") == "installed", 200, 5), "and the App Store says so")


def part_f():
    nobody()
    b = boot()
    offer([("Lab Hang", 600, "retry")], AUTO)
    ok(restarted(b, 420), "the computer restarts by itself")
    ok(wait(views, 180, 2), "the view is there")
    vm("Set-Service MyDMAgent -StartupType Disabled; Stop-Process -Name mydm-agent -Force")
    t = time.time()
    ok(wait(lambda: not views(), 150, 2), f"the agent ended for good: the view goes after {round(time.time() - t)} s")
    vm("Stop-Process -Name lab-restart-app -Force -ErrorAction SilentlyContinue; Set-Service MyDMAgent -StartupType Automatic; Start-Service MyDMAgent")
    time.sleep(15)
    ok(not views(), "and doesn't come back when the agent does")
    # Withdrawn, or its ten minutes begin again at the next start.
    publish([{"type": "mdm.agent_ui@1", "value": {"show_settings": "full", "show_app_store": True}}])
    ok(wait(lambda: ask({"op": "sync_now"}) and status().get("enrolled") and not app("Lab Hang"), 180, 8), "an app no longer offered isn't installed on")


def part_g():
    nobody()
    b = boot()
    offer([("Lab Desk", 60, "retry")], AUTO)
    sign_in(True)
    ok(restarted(b, 420), "the computer restarts by itself")
    seen, secs, _ = watch_view("g-desktop")
    ok(seen, f"the view is there though the account signs in by itself ({seen}, {secs} s)")
    ok(wait(explorer, 120, 5) and installed("Lab Desk"), "then the desktop is free, with the app installed")


def need(name, version, seconds, kind, rule=None):
    """A required app, with every hour of the week a business hour."""
    publish([{"type": "desktop.applications@1", "id": name.lower().replace(" ", "-"),
              "value": {"name": name, "action": "install", "format": "exe", "version": version, "display_name": name,
                        "install_args": [name, str(seconds), kind, version], "mdm": {"sha256": blob["sha256"], "size": blob["size"]}}},
             {"type": "mdm.update_schedule@1", "value": {"business_hours": [
                 {"days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"], "start": "00:00", "end": "23:59"}]}},
             {"type": "desktop.startup_install@1", "value": rule or {"restart": "automatic", "at_every_start": True}}])


def version(name):
    return vm(f"(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{name}' -ErrorAction SilentlyContinue).DisplayVersion")


def quiet(seconds):
    """Whether no view shows for so long."""
    return not wait(views, seconds, 2)


def part_h():
    nobody()
    need("Lab Required", "1.0", 1, "done")
    ok(wait(lambda: ask({"op": "sync_now"}) and version("Lab Required") == "1.0", 180, 8), "1.0 is installed, business hours or not")
    need("Lab Required", "2.0", 40, "finish")
    for _ in range(2):
        ask({"op": "sync_now"})
        time.sleep(30)
    ok(version("Lab Required") == "1.0", "while it runs, business hours hold the update")
    b = boot()
    vm("shutdown.exe /r /f /t 1", 30)
    ok(restarted(b, 420), "restarted")
    b = boot()
    seen, secs, desk = watch_view("h-every", 300)
    ok(seen and seen[0].endswith("SYSTEM") and not desk, f"the update shows before the sign-in ({seen}, {secs} s)")
    ok(restarted(b, 300), "and gets the restart it needs")
    ok(version("Lab Required") == "2.0", "2.0 is installed")
    ok(wait(lambda: not views(), 180, 2), "and no restart more")
    restart()
    ok(quiet(100), "a start with nothing to install shows nothing")
    relay_on.clear()
    b = boot()
    vm("shutdown.exe /r /f /t 1", 30)
    ok(restarted(b, 420) and quiet(100), "nor does one without the server")
    shot("h-no-server")
    relay_on.set()


def part_i():
    if not VMX or vm("[Environment]::OSVersion.Version.Major * 100 + [Environment]::OSVersion.Version.Minor") == "601":
        print("  left out: Windows 7 has no fast startup, or no LAB_VMX", flush=True)
        return
    nobody()
    vm("powercfg.exe /hibernate on")
    key = "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power"
    states = vm(f"Set-ItemProperty '{key}' HiberbootEnabled 1; powercfg.exe /a")
    if "Fast Startup" not in states.split("not available")[0]:
        print("  left out: this VM can't do fast startup:\n" + states, flush=True)
        return
    # The running agent doesn't hear of the app before the computer is off.
    relay_on.clear()
    need("Lab Morning", "1.0", 30, "done")
    vm("shutdown.exe /s /hybrid /f /t 0", 30)
    time.sleep(90)
    relay_on.set()
    subprocess.run([VMRUN, "-T", "ws", "start", VMX, "nogui"], capture_output=True, timeout=120)
    seen, secs, _ = watch_view("i-fast-startup", 420)
    kind = vm("(Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-Kernel-Boot'; Id=27} -MaxEvents 1).Message")
    ok("0x1" in kind, f"Windows used fast startup ({kind})")
    ok(seen, f"the view shows after it too ({seen}, {secs} s)")
    ok(version("Lab Morning") == "1.0", "with the app installed")


def relay():
    """HOST:DEVICE_PORT, which the VM reaches, to the lab server on this PC's loopback address."""
    def pump(a, b):
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    break
                b.sendall(d)
        except OSError:
            pass
        for x in (a, b):
            try:
                x.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    srv = socket.create_server((HOST, DEVICE_PORT))
    while True:
        c, _ = srv.accept()
        if not relay_on.is_set():
            c.close()
            continue
        try:
            u = socket.create_connection(("127.0.0.1", DEVICE_PORT), 10)
        except OSError:
            c.close()
            continue
        u.settimeout(None)
        threading.Thread(target=pump, args=(c, u), daemon=True).start()
        threading.Thread(target=pump, args=(u, c), daemon=True).start()


relay_on = threading.Event()
relay_on.set()
threading.Thread(target=relay, daemon=True).start()
time.sleep(1)
blob = api("/content", raw=open(APP, "rb").read())
stamp = time.strftime("%H%M%S")
group = api("/device-groups", {"name": f"Store restarts {stamp}"})["id"]
policy = api("/policies", {"name": f"Store restarts {stamp}"})["id"]
token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group, "max_uses": 1})["token"]
vm(f"New-Item -ItemType Directory -Force '{TMP}' | Out-Null; icacls '{TMP}' /grant 'lab:(OI)(CI)M' | Out-Null; "
   f"Stop-Service MyDMAgent -Force; Stop-Process -Name mydm-tray -Force -ErrorAction SilentlyContinue; "
   f"if (Test-Path '{STATE}') {{ Rename-Item '{STATE}' 'MyDM-before' }}")
# Defender takes the lab's own little installer for malware as soon as it waits for long.
vm(f"if (Get-Command Add-MpPreference -ErrorAction SilentlyContinue) {{ Add-MpPreference -ExclusionPath '{STATE}', '{TMP}' }}")
put(TMP + r"\ask.ps1", ASK_PS1)
put(TMP + r"\token", token)
print("  " + vm(f"& '{AGENT}' enroll --server http://{HOST}:{DEVICE_PORT} --token-file '{TMP}\\token' --allow-http 2>&1 | "
                f"Select-Object -Last 2; Remove-Item '{TMP}\\token'; Start-Service MyDMAgent; (Get-Service MyDMAgent).Status"), flush=True)
if ok(wait(lambda: status().get("enrolled"), 60), "the agent is enrolled with this branch's server"):
    for part in "ABCDEFGHI":
        if part in ONLY:
            print(f"--- {part}", flush=True)
            try:
                globals()["part_" + part.lower()]()
            except Exception:
                traceback.print_exc()
                ok(False, f"part {part} ran to its end")
vm(f"Get-Content '{STATE}\\*.log' -ErrorAction SilentlyContinue | Select-Object -Last 400 | Set-Content '{TMP}\\agent.txt'")
os.makedirs(SHOTS, exist_ok=True)
with open(os.path.join(SHOTS, "agent.txt"), "w", encoding="utf-8") as f:
    f.write(vm(f"Get-Content '{TMP}\\agent.txt'"))
print(f"{passed} passed, {failed} failed", flush=True)
sys.exit(1 if failed else 0)
