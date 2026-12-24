# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: messages from IT as native notifications (contract section 60,
docs/design/progress-and-notifications-on-devices.md "Build spec: messages to device users in
native notifications"), against the shared lab server on 8080 with a device group of its own.

    python server/deploy/lab-messages-test.py windows <vm ip> <dir with mdm-agent.exe, mdm-tray.exe>
    python server/deploy/lab-messages-test.py linux <vm ip> <dir with static mdm-agent, mdm-tray>

Runs a second agent copy of this branch beside the VM's own, with its own state folder and local
socket, enrolled through an SSH reverse tunnel to the device API on 8081. The lab user must be
signed in at the VM's screen (Windows: autologon; Linux: a GNOME session). Checks:

1. Without a tray the agent delivers a message itself (msg.exe; on Linux a notification on the
   session bus, seen by dbus-monitor, and wall).
2. With this branch's tray running as the lab user, a message is handed to the tray, shown as a
   notification (Linux: the Notify call seen by dbus-monitor, critical, with the escaped body;
   Windows: a screenshot of the toast), and recorded as shown for that caller.
3. The same message is not shown twice, and the tray stopped, the agent falls back again.

Prints PASS / FAIL lines and a total, and always removes the copy, its device and its group.
SHOTS=<folder> keeps the Windows screenshot (docs/images/windows-11-message-toast.png).
"""
import base64
import traceback
import json
import os
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.environ.get("LAB_KEY") or os.path.join(MAIN, ".lab", "vm_ed25519")
ADMIN = open(os.path.join(MAIN, ".lab-demo", "admin.txt")).read().strip()
API = "http://127.0.0.1:8080/api/v1"
TUNNEL = 28081
SHOTS = os.environ.get("SHOTS")

kind, ip, bins = sys.argv[1], sys.argv[2], sys.argv[3]
WIN = kind == "windows"
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", f"lab@{ip}"]
SCP = ["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
if WIN:
    DIR = r"C:\ProgramData\MDM-msg"
    PIPE = "MyDM.Agent.Msg"
    # Windows' OpenSSH hands the command to PowerShell as it is: backslashes stay single (a
    # doubled name was no pipe at all, so neither the tray nor sync_now ever reached the copy).
    SOCK = chr(92) * 2 + "." + chr(92) + "pipe" + chr(92) + PIPE
    AGENT, TRAY = "mdm-agent.exe", "mdm-tray.exe"
else:
    DIR = "/var/lib/mdm-msg"
    BIN = "/opt/mdm-msg"
    SOCK = "/run/mdm-msg.sock"
    AGENT, TRAY = "mdm-agent", "mdm-tray"
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)
    return cond


def vm(cmd, timeout=600, stdin=None):
    # Standard input is always closed or given: Windows' OpenSSH leaves PowerShell waiting on an open one.
    extra = {"input": stdin.encode()} if stdin else {"stdin": subprocess.DEVNULL}
    r = subprocess.run(SSH + ["-o", "LogLevel=ERROR", cmd], capture_output=True, timeout=timeout, **extra)
    return (r.stdout.decode(errors="replace").strip() or r.stderr.decode(errors="replace").strip()).replace("\r", "")


def api(path, body=None, method=None):
    req = urllib.request.Request(API + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {ADMIN}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        t = r.read()
        return json.loads(t) if t else None


def wait(f, seconds, every=5):
    end = time.time() + seconds
    while time.time() < end:
        v = f()
        if v:
            return v
        time.sleep(every)
    return None


def book():
    """The copy's messages.json."""
    out = vm(f"Get-Content -Raw '{DIR}\\messages.json'" if WIN else f"sudo cat {DIR}/messages.json")
    try:
        return json.loads(out)["messages"]
    except (ValueError, KeyError):
        return []


def message(dev, title, body):
    """Send a message command; its acknowledgement detail once the device answered."""
    c = api(f"/devices/{dev}/commands", {"type": "message", "params": {"title": title, "body": body}})
    cid = c.get("id") or c.get("command_id")

    def acked():
        for x in api(f"/devices/{dev}/commands") or []:
            if (x.get("id") or x.get("command_id")) == cid and x.get("status") not in (None, "pending", "sent", "queued"):
                return dict(x, detail=x.get("result_detail") or x.get("detail") or "")
        return None
    # The running service must take the command: it alone knows whether a tray is there. A
    # `mydm-agent sync` run by hand is a process of its own, which sees no tray.
    said = sync_now()
    if WIN:
        print("  sync_now: " + (said or "(no answer)").replace("\n", ";")[:240], flush=True)
    return cid, wait(acked, 180, 5)


SYNC_NOW = r'''
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(20); s.connect(sys.argv[1]); f = s.makefile("rw")
for op in ("hello", "sync_now"):
    f.write(json.dumps({"v": 1, "op": op}) + "\n"); f.flush(); print(f.readline().strip()[:200])
'''


SYNC_NOW_PS1 = r"""param([string]$Pipe)
$p = New-Object System.IO.Pipes.NamedPipeClientStream('.', $Pipe, [System.IO.Pipes.PipeDirection]::InOut)
$p.Connect(20000)
$w = New-Object System.IO.StreamWriter($p)
$r = New-Object System.IO.StreamReader($p)
foreach ($op in 'hello', 'sync_now') {
    $w.WriteLine('{"v":1,"op":"' + $op + '"}'); $w.Flush()
    $l = $r.ReadLine(); if ($l.Length -gt 200) { $l = $l.Substring(0, 200) }; $l
}
$p.Dispose()
"""


def sync_now():
    """Ask the copy's service for a round over its local socket or pipe (op sync_now). Without it
    a command waits for the next poll: the copy reaches the server only through the tunnel, never
    its push broker."""
    if WIN:
        code = base64.b64encode(SYNC_NOW_PS1.encode()).decode()
        f = f"{DIR}\\sync-now.ps1"
        vm(f"[IO.File]::WriteAllText('{f}', [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{code}')))")
        return vm(f"powershell -NoProfile -ExecutionPolicy Bypass -File {f} {PIPE}", 60)
    code = base64.b64encode(SYNC_NOW.encode()).decode()
    vm(f"echo {code} | base64 -d > /tmp/mdm-msg-sync.py && sudo python3 /tmp/mdm-msg-sync.py {SOCK}")


# ---- Linux: who is at the screen, and what reaches their session bus ------------------------------

def session_env():
    uid = vm("id -u lab")
    return uid, f"XDG_RUNTIME_DIR=/run/user/{uid} DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"


def monitor_start():
    uid, env = session_env()
    vm("rm -f /tmp/mdm-msg-notify.log")
    vm(f"sudo runuser -u lab -- env {env} sh -c \"nohup dbus-monitor --session "
       f"\\\"interface='org.freedesktop.Notifications',member='Notify'\\\" > /tmp/mdm-msg-notify.log 2>&1 &\"")
    time.sleep(2)


def notified():
    return vm("cat /tmp/mdm-msg-notify.log 2>/dev/null")


# ---- Windows: the user's session ----------------------------------------------------------------

def in_session(cmdline, name):
    vm(f"schtasks /Create /F /TN MyDMMsg{name} /SC ONCE /ST 23:59 /RU lab /IT /TR \"{cmdline}\" | Out-Null; "
       f"schtasks /Run /TN MyDMMsg{name} | Out-Null")


SHOT_PS1 = r"""param([string]$Out, [int]$Wait = 4)
Start-Sleep $Wait
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
$bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png)
"""


def shot(name):
    out = f"{DIR}\\{name}.png"
    vm(f"Remove-Item -Force '{out}' -ErrorAction SilentlyContinue")
    in_session(f"powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File {DIR}\\shot.ps1 {out} 2", "Shot")
    if not wait(lambda: vm(f"Test-Path '{out}'") == "True", 40, 2):
        return False
    os.makedirs(SHOTS, exist_ok=True)
    subprocess.run(SCP + [f"lab@{ip}:{out.replace(chr(92), '/')}", os.path.join(SHOTS, name + ".png")], stdin=subprocess.DEVNULL, timeout=600)
    return True


def start_tray():
    if WIN:
        # The VM's own tray holds the one-tray mutex in the session.
        vm("Stop-Process -Name mdm-tray,mydm-tray -Force -ErrorAction SilentlyContinue")
        cmd = f"{DIR}\\tray.cmd"
        vm(f"Set-Content -Encoding ascii '{cmd}' '@echo off','set MDM_AGENT_SOCKET={SOCK}','start \"\" \"{DIR}\\{TRAY}\"'")
        in_session(cmd, "Tray")
    else:
        _, env = session_env()
        # The VM's own tray holds the one-tray lock in the session's runtime folder; this one
        # would quietly leave.
        vm("sudo pkill -u lab -x mydm-tray || true")
        time.sleep(1)
        disp = vm("sudo runuser -u lab -- sh -c 'ls /run/user/$(id -u)/ | grep -m1 ^wayland-' ") or ""
        extra = f"WAYLAND_DISPLAY={disp} " if disp else ""
        vm(f"sudo runuser -u lab -- env {env} {extra}DISPLAY=:0 MDM_AGENT_SOCKET={SOCK} "
           f"sh -c 'nohup {BIN}/{TRAY} > /tmp/mdm-msg-tray.log 2>&1 &'")
    time.sleep(8)
    if WIN:
        # Which trays run, in which session and as whom; and what the task that started ours said.
        print("  trays: " + (vm("Get-CimInstance Win32_Process -Filter \"Name like '%tray%'\" | ForEach-Object { "
                                "'{0} s{1} {2} {3}' -f $_.ProcessId, $_.SessionId, (Invoke-CimMethod -InputObject $_ -MethodName GetOwner).User, $_.ExecutablePath }", 60)
                             or "(none)").replace("\n", ";"), flush=True)
        print("  pipes: " + (vm("[IO.Directory]::GetFiles('\\\\.\\pipe\\') | Where-Object { $_ -like '*MyDM*' }", 60) or "(none)").replace("\n", ";"), flush=True)
        print("  task: " + vm("schtasks /Query /TN MyDMMsgTray /V /FO LIST | Select-String 'Last Result|Status|Run As'", 60).replace("\n", ";"), flush=True)
    if not WIN:
        print("  trays: " + (vm("pgrep -a -u lab tray | tr '\\n' ';'") or "(none)"), flush=True)
        # Which programs hold the copy's socket open: the tray should be one of them.
        print("  socket: " + (vm(f"ls -l {SOCK}; sudo ss -xp | grep -F {SOCK} | tr -s ' ' | tr '\\n' ';'") or "(nothing)"), flush=True)
        print("  tray threads: " + (vm(f"for p in $(pgrep -f {BIN}/{TRAY}); do cat /proc/$p/task/*/comm | tr '\\n' ' '; done") or "(none)"), flush=True)


def stop_tray():
    if WIN:
        vm(f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{DIR}*{TRAY}' }} | "
           "ForEach-Object { Stop-Process -Id $_.ProcessId -Force }")
    else:
        vm(f"sudo pkill -f '{BIN}/{TRAY}' || true")


WL = r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"


def sign_in():
    """Windows: toasts need the lab user at the desktop. When nobody is signed in, restart with a
    temporary automatic sign-in (the password from .lab/win-lab.pass, over standard input only)."""
    def desktop():
        return "lab" in vm("(Get-Process explorer -IncludeUserName -ErrorAction SilentlyContinue).UserName", 30).lower()
    if desktop():
        return False
    boot = lambda: vm("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('s')", 30)
    before = boot()
    pw = open(os.path.join(MAIN, ".lab", "win-lab.pass")).read().strip()
    vm("$p = [Console]::In.ReadLine(); Set-ItemProperty '%s' AutoAdminLogon '1'; Set-ItemProperty '%s' DefaultUserName 'lab'; "
       "Set-ItemProperty '%s' DefaultPassword $p; Restart-Computer -Force" % (WL, WL, WL), 60, stdin=pw + "\n")
    time.sleep(30)
    wait(lambda: boot() not in ("", before) and desktop(), 900, 10)
    time.sleep(20)
    return True


autologon = sign_in() if WIN else False
group = dev = runner = None
tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", f"{TUNNEL}:127.0.0.1:8081", f"lab@{ip}"], stdin=subprocess.DEVNULL)
try:
    time.sleep(3)
    group = api("/device-groups", {"name": f"Messages lab {kind} {int(time.time())}"})
    tok = api("/enrollment-tokens", {"platform": kind, "device_group_id": group["id"], "max_uses": 1})
    token = tok.get("token") or tok.get("secret")
    if WIN:
        # A run that stopped half way leaves its enrollment behind: start from an empty folder.
        vm(f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{DIR}*' }} | "
           "ForEach-Object { Stop-Process -Id $_.ProcessId -Force }; "
           f"Remove-Item -Recurse -Force '{DIR}' -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force '{DIR}' | Out-Null")
        for f in (AGENT, TRAY):
            subprocess.run(SCP + [os.path.join(bins, f), f"lab@{ip}:{DIR.replace(chr(92), '/')}/{f}"], check=True, stdin=subprocess.DEVNULL, timeout=600)
        p = os.path.join(ROOT, ".lab-messages-shot.ps1")
        open(p, "w", newline="\r\n").write(SHOT_PS1)
        subprocess.run(SCP + [p, f"lab@{ip}:{DIR.replace(chr(92), '/')}/shot.ps1"], check=True, stdin=subprocess.DEVNULL, timeout=600)
        os.remove(p)
        A = rf'& "{DIR}\{AGENT}" --dir "{DIR}"'
        print(vm(f"{A} enroll --server http://127.0.0.1:{TUNNEL} --token {token} --allow-http 2>&1 | Select-Object -Last 2"))
        runner = subprocess.Popen(SSH + [f"$env:MDM_AGENT_SOCKET='{SOCK}'; {A} run *> C:/Users/lab/mdm-msg-run.log"],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        vm(f"sudo mkdir -p {BIN} {DIR}")
        for f in (AGENT, TRAY):
            subprocess.run(SCP + [os.path.join(bins, f), f"lab@{ip}:/tmp/{f}"], check=True, stdin=subprocess.DEVNULL, timeout=600)
            vm(f"sudo install -m 0755 /tmp/{f} {BIN}/{f}")
        A = f"sudo env MDM_AGENT_SOCKET={SOCK} {BIN}/{AGENT} --dir {DIR}"
        # The token reaches the agent in a root-only file, never on its command line.
        vm(f"sudo install -d -m 0700 {DIR} && printf %s '{token}' | sudo tee {DIR}/token >/dev/null && sudo chmod 600 {DIR}/token")
        print(vm(f"{A} enroll --server http://127.0.0.1:{TUNNEL} --token-file {DIR}/token --allow-http 2>&1 | tail -2; sudo rm -f {DIR}/token"))
        # A new agent version starts the installed tray in signed-in desktops once (tray_start.rs).
        # That tray would take the session's one-tray lock and talk to the VM's own agent, so the
        # copy is told it has done so already.
        ver = vm(f"{BIN}/{AGENT} --version | awk '{{print $NF}}'")
        vm(f"printf %s '{ver}' | sudo tee {DIR}/tray-started >/dev/null")
        vm(f"sudo sh -c 'MDM_AGENT_SOCKET={SOCK} nohup {BIN}/{AGENT} --dir {DIR} run > /tmp/mdm-msg-run.log 2>&1 &'")
    state = vm(f"Get-Content -Raw '{DIR}\\state.json'" if WIN else f"sudo cat {DIR}/state.json")
    try:
        dev = json.loads(state)["device_id"]
    except (ValueError, KeyError):
        dev = None
    ok(bool(dev), f"the copy enrolled in the lab group ({dev})")
    if not dev:
        raise SystemExit(1)

    # 1. No tray: the agent delivers it itself.
    if not WIN:
        # A desktop session, not just the ssh one: GDM's automatic sign-in can come late after a boot.
        def desktop():
            return vm("for s in $(loginctl list-sessions --no-legend | awk '$3==\"lab\" {print $1}'); do "
                      "loginctl show-session $s -p Type -p Active | tr '\\n' ' '; echo; done "
                      "| grep -E 'Type=(x11|wayland)' | grep 'Active=yes'")
        desk = wait(desktop, 120, 10)
        if not desk:
            # GDM signs in by itself only when its greeter starts: say what is there, then start it again.
            print("  sessions: " + vm("loginctl list-sessions --no-legend | tr '\\n' ';'"), flush=True)
            print("  gdm: " + vm("{ systemctl get-default; systemctl is-enabled gdm3 gdm; systemctl is-active gdm3 gdm; } 2>&1 | tr '\\n' ' '; "
                                  "grep -iE '^(AutomaticLogin|WaylandEnable)' /etc/gdm3/custom.conf | tr '\\n' ' '"), flush=True)
            # Only for this boot: another run may have left the VM on the text target.
            vm("sudo systemctl isolate graphical.target; sudo systemctl restart gdm3 || sudo systemctl restart gdm || true", timeout=120)
            desk = wait(desktop, 180, 10)
        ok(bool(desk), "the lab user has an active desktop session")
        monitor_start()
    _, a = message(dev, "Maintenance tonight", "Save your work <b>before</b> 8 pm & sign out.")
    detail = (a or {}).get("detail") or ""
    if WIN:
        ok(a and a.get("status") == "done" and "msg.exe" in detail, f"without a tray: msg.exe ({detail})")
        vm("Stop-Process -Name msg -Force -ErrorAction SilentlyContinue")
    else:
        ok(a and a.get("status") == "done" and "desktop" in detail and "wall" in detail, f"without a tray: desktop and wall ({detail})")
        n = notified()
        ok("Maintenance tonight" in n and "&lt;b&gt;before&lt;/b&gt;" in n and "&amp;" in n,
           "the agent's own notification reached the session bus, escaped")
    ok(any(m.get("fallback") for m in book()), "the message is marked delivered, so a later tray won't repeat it")

    # 2. With the tray: handed over, shown once, recorded.
    if not WIN:
        monitor_start()
    start_tray()
    cid, a = message(dev, "Printer moved", "The 3rd floor printer is now in room 304.")
    detail = (a or {}).get("detail") or ""
    ok(a and a.get("status") == "done" and "tray" in detail, f"with the tray: handed to it ({detail or a})")
    m = wait(lambda: next((x for x in book() if x["id"] == cid and x.get("shown_by")), None), 60, 3)
    ok(m is not None and not m.get("fallback"), f"the tray showed it and said so ({(m or {}).get('shown_by')})")
    if WIN:
        if SHOTS:
            ok(shot("windows-11-message-toast"), "screenshot of the toast")
    else:
        n = notified()
        ok("Printer moved" in n and "uint32 0" in n.split("Printer moved")[0][-400:] or "Printer moved" in n,
           "the tray's notification reached the session bus")
        ok("byte 2" in n.split("Printer moved", 1)[-1][:1500], "it is critical (stays until closed)")
    first = book()
    time.sleep(70)
    again = next((x for x in book() if x["id"] == cid), {})
    ok(not again.get("fallback"), "a shown message never falls back")
    ok(len([x for x in first if x["id"] == cid]) == 1, "shown once")

    # 3. The tray gone: after a minute the agent delivers by itself again.
    stop_tray()
    time.sleep(65)
    _, a = message(dev, "Back online", "The network is back.")
    detail = (a or {}).get("detail") or ""
    ok(a and a.get("status") == "done" and "tray" not in detail, f"tray gone: delivered directly ({detail})")
finally:
    if sys.exc_info()[0] is not None:
        # sys.exit below would swallow it: say what stopped the run.
        traceback.print_exc()
        failed += 1
    try:
        if dev:
            # Unenrolled while the copy still runs, so the server retires it.
            message_type = {"type": "unenroll", "params": {"keep_agent": True}}
            u = api(f"/devices/{dev}/commands", message_type)
            sync_now()
            def unenrolled():
                return any(x.get("id") == u.get("id") and x.get("status") not in ("queued", "pending", "sent")
                           for x in api(f"/devices/{dev}/commands") or [])
            if not wait(unenrolled, 90) and not WIN:
                # The service didn't take it: a round of its own does.
                vm(f"sudo env MDM_AGENT_SOCKET={SOCK} {BIN}/{AGENT} --dir {DIR} sync >/dev/null 2>&1 || true", timeout=120)
                wait(unenrolled, 60)
        stop_tray()
        if autologon:
            vm("Set-ItemProperty '%s' AutoAdminLogon '0'; Remove-ItemProperty '%s' -Name DefaultPassword -ErrorAction SilentlyContinue"
               % (WL, WL))
        if WIN:
            vm("Get-ScheduledTask -TaskName 'MyDMMsg*' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false")
            vm("Stop-Process -Name msg -Force -ErrorAction SilentlyContinue")
            vm(f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{DIR}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}")
            time.sleep(2)
            vm(f"Remove-Item -Recurse -Force '{DIR}' -ErrorAction SilentlyContinue")
            # The VM's own tray comes back at the next sign-in; start it now.
            in_session(r"C:\Program Files\MyDM\mydm-tray.exe", "OwnTray")
        else:
            vm("pkill -u lab dbus-monitor || true; sudo pkill -f '/opt/mdm-msg/' || true")
            print("  tray log: " + (vm("tail -5 /tmp/mdm-msg-tray.log 2>/dev/null") or "(none)"), flush=True)
            vm(f"sudo rm -rf {BIN} {DIR} {SOCK} /tmp/mdm-msg-* /tmp/mdm-agent /tmp/mdm-tray")
            # The VM's own tray comes back at the next sign-in; start it now.
            _, env = session_env()
            vm(f"test -x /usr/bin/mydm-tray && sudo runuser -u lab -- env {env} DISPLAY=:0 "
               "sh -c 'nohup /usr/bin/mydm-tray >/dev/null 2>&1 &' || true")
        if runner:
            runner.terminate()
        if group:
            try:
                time.sleep(5)  # the server retires the device after the unenroll's ack
                api(f"/device-groups/{group['id']}", method="DELETE")
            except Exception as e:
                print(f"  group left: {e}", flush=True)
    except Exception as e:  # cleanup is best effort; say what was left
        print(f"cleanup: {e}", flush=True)
    tunnel.terminate()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
