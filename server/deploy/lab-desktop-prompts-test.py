# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: asking before updates and restarts on Windows and Linux (contract section 56.6,
docs/design/progress-and-notifications-on-devices.md "Build spec: install prompts on Windows and
Linux"), against this branch's own server.

    sh server/deploy/lab.sh build deskprompts && sh server/deploy/lab.sh up deskprompts
    python server/deploy/lab-desktop-prompts-test.py windows <vm ip> <dir with mdm-agent.exe, mdm-tray.exe>
    python server/deploy/lab-desktop-prompts-test.py linux <vm ip> <dir with static mdm-agent, mdm-tray>

Runs a second agent of this branch beside the VM's own, with its own state folder and local socket,
enrolled through an SSH reverse tunnel, and its tray in the lab user's desktop session. Checks:

1. a first install asks nobody;
2. an update while the PC is in use waits, reaches the tray as a question (Linux: the Notify call
   with its buttons; Windows: SHOTS=<folder> keeps a screenshot), and only for somebody at the desktop;
3. an answer to another question is refused, Later holds the update, Now installs it at once;
4. without snoozes there is no Later, and past the deadline (clock two hours on) comes the countdown
   and then the install;
5. a restart "when allowed" waits for an answer; Now starts the system's own one-minute restart,
   which the test cancels;
6. an update installs quietly once nobody has touched the PC for ten minutes (NOIDLE=1 leaves it out);
7. with the setting gone nothing is asked any more, and the timeline has the three events.

Prints PASS / FAIL lines and a total, and always removes what it made. Not checked: two people
signed in (the agent's own tests do), and pressing the buttons themselves.
"""
import base64
import json
import os
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
MAIN = os.environ.get("LAB_MAIN", "F:/Development/mydm")
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
PACKAGES = os.path.join(MAIN, ".lab", "test-packages")
API = "http://127.0.0.1:23740/api/v1"
DEVICE_PORT = 23741
ADMIN = open(os.path.join(ROOT, ".lab-deskprompts", "admin.txt")).read().strip()
SHOTS = os.environ.get("SHOTS")
KIND, IP, BINS = sys.argv[1], sys.argv[2], sys.argv[3]
WIN = KIND == "windows"
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
BS = chr(92)
if WIN:
    DIR, BIN, PIPE = r"C:\ProgramData\MDM-prompt", r"C:\ProgramData\MDM-prompt-bin", "MyDM.PromptLab"
    SOCK = BS * 2 + "." + BS + "pipe" + BS + PIPE
    AGENT, TRAY = "mdm-agent.exe", "mdm-tray.exe"
else:
    DIR, BIN, SOCK = "/var/lib/mdm-prompt", "/opt/mdm-prompt", "/run/mdm-prompt.sock"
    AGENT, TRAY = "mdm-agent", "mdm-tray"
WL = r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)
    return cond


def vm(cmd, timeout=600, stdin=None):
    extra = {"input": stdin.encode()} if stdin is not None else {"stdin": subprocess.DEVNULL}
    r = subprocess.run(["ssh", *OPTS, f"lab@{IP}", cmd], capture_output=True, timeout=timeout, **extra)
    return (r.stdout.decode(errors="replace").strip() or r.stderr.decode(errors="replace").strip()).replace("\r", "")


def put(path, text):
    """Write a text file on the VM."""
    code = base64.b64encode(text.encode()).decode()
    if WIN:
        vm(f"[IO.File]::WriteAllBytes('{path}', [Convert]::FromBase64String([Console]::In.ReadToEnd()))", stdin=code)
    else:
        vm(f"base64 -d | sudo tee {path} >/dev/null; sudo chmod 644 {path}", stdin=code)


def api(path, body=None, method=None, raw=None):
    req = urllib.request.Request(API + path, method=method or ("POST" if body is not None or raw else "GET"),
                                 data=raw or (json.dumps(body).encode() if body is not None else None),
                                 headers={"Authorization": f"Bearer {ADMIN}",
                                          "Content-Type": "application/octet-stream" if raw else "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{path}: {e.code} {e.read().decode(errors='replace')[:300]}") from None


def wait(f, seconds, every=5, sync=False):
    end = time.time() + seconds
    while time.time() < end:
        v = f()
        if v:
            return v
        if sync:
            ask({"op": "sync_now"})
        time.sleep(every)
    return None


# ---- The agent's local socket ---------------------------------------------------------------------

ASK_PY = """import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(30); s.connect(sys.argv[1])
f = s.makefile("rw"); f.write(sys.argv[2] + "\\n"); f.flush(); print(f.readline().strip())
"""
ASK_PS1 = r"""param([string]$Pipe, [string]$Request, [string]$Out = '')
$p = New-Object IO.Pipes.NamedPipeClientStream('.', $Pipe, [IO.Pipes.PipeDirection]::InOut)
$p.Connect(20000)
$w = New-Object IO.StreamWriter($p); $r = New-Object IO.StreamReader($p)
$w.WriteLine([IO.File]::ReadAllText($Request)); $w.Flush(); $l = $r.ReadLine(); $p.Dispose()
if ($Out) { [IO.File]::WriteAllText("$Out.tmp", $l); Move-Item -Force "$Out.tmp" $Out } else { $l }
"""


def in_session(cmdline, name):
    """Windows: run in the lab user's desktop session."""
    vm(f"schtasks /Create /F /TN MyDMPrompt{name} /SC ONCE /ST 23:59 /RU lab /IT /TR \"{cmdline}\" | Out-Null; "
       f"schtasks /Run /TN MyDMPrompt{name} | Out-Null")


def ask(req, desk=False):
    """One agent_local@1 request. `desk`: as the person at the desktop (Windows: a pipe client in
    their session; the SSH session is not at the desktop. Linux: the lab account itself)."""
    line = json.dumps(dict(req, v=1))
    if WIN:
        put(BIN + r"\ask.json", line)
        if desk:
            out = BIN + r"\answer.json"
            vm(f"Remove-Item -Force '{out}' -ErrorAction SilentlyContinue")
            in_session(f"powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File {BIN}\\ask.ps1 "
                       f"{PIPE} {BIN}\\ask.json {out}", "Ask")
            text = wait(lambda: vm(f"if (Test-Path '{out}') {{ Get-Content -Raw '{out}' }}"), 40, 1) or ""
        else:
            text = vm(f"powershell -NoProfile -ExecutionPolicy Bypass -File {BIN}\\ask.ps1 {PIPE} {BIN}\\ask.json")
    else:
        text = vm(f"{'' if desk else 'sudo '}python3 {BIN}/ask.py {SOCK} '{line}'")
    try:
        return json.loads(text.splitlines()[-1])
    except (ValueError, IndexError):
        return {"client": text[-300:]}


def prompt(desk=True):
    # Only a client that says it shows questions gets them, as the tray does.
    return (ask({"op": "status", "brief": True, "prompts": True}, desk).get("status") or {}).get("prompt")


def setting(kind):
    s = ask({"op": "status", "brief": True}).get("status") or {}
    return next((x for x in s.get("settings", []) if x.get("type", "").startswith(kind)), {})


def why():
    return setting("desktop.applications").get("detail") or ""


# ---- The test app, the person and the clock ---------------------------------------------------------

def installed():
    if WIN:
        return vm("Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' | "
                  "Where-Object DisplayName -like 'MyDM Lab Test App*' | ForEach-Object DisplayVersion")
    return vm("dpkg-query -W -f '${Status} ${Version}' mydm-lab-app 2>/dev/null | sed -n 's/^install ok installed //p'")


def remove_app():
    if WIN:
        for v in ("1.0.0", "1.1.0"):
            code = open(os.path.join(PACKAGES, f"product-code-{v}.txt")).read().strip()
            vm(f"Start-Process msiexec.exe -ArgumentList '/x','{code}','/qn' -Wait")
    else:
        vm("sudo dpkg --purge mydm-lab-app 2>/dev/null || true")


KEY_PY = """import fcntl, os, struct, time
f = os.open('/dev/uinput', os.O_WRONLY)
fcntl.ioctl(f, 0x40045564, 1); fcntl.ioctl(f, 0x40045565, 42)
os.write(f, struct.pack('80sHHHHi', b'mydm-lab-key', 3, 1, 1, 1, 0) + bytes(1024))
fcntl.ioctl(f, 0x5501); time.sleep(1)
for v in (1, 0):
    os.write(f, struct.pack('llHHi', 0, 0, 1, 42, v) + struct.pack('llHHi', 0, 0, 0, 0, 0)); time.sleep(.1)
time.sleep(.5); fcntl.ioctl(f, 0x5502)
"""


def touch():
    """The person presses a key (Shift)."""
    if WIN:
        in_session(f"powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File {BIN}\\key.ps1", "Key")
    else:
        vm(f"sudo modprobe uinput; sudo python3 {BIN}/key.py")


def clock(hours):
    if WIN:
        vm(f"Set-Date -Adjust (New-TimeSpan -Hours {hours}) | Out-Null")
    else:
        vm("sudo timedatectl set-ntp false; sudo date -s \"%s hours\" >/dev/null" % ("+%d" % hours if hours > 0 else hours))


def clock_back():
    if WIN:
        vm("Set-Date -Adjust (New-TimeSpan -Hours -2) | Out-Null; w32tm /resync /nowait 2>&1 | Out-Null")
    else:
        clock(-2)
        vm("sudo timedatectl set-ntp true")


def session_env():
    uid = vm("id -u lab")
    return f"XDG_RUNTIME_DIR=/run/user/{uid} DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"


def monitor():
    vm("pkill -u lab dbus-monitor; rm -f /tmp/mdm-prompt-notify.log; "
       f"env {session_env()} sh -c \"nohup dbus-monitor --session \\\"interface='org.freedesktop.Notifications',member='Notify'\\\" "
       "> /tmp/mdm-prompt-notify.log 2>&1 &\"")
    time.sleep(2)


SHOT_PS1 = r"""param([string]$Out)
Start-Sleep 2
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$b = [Windows.Forms.Screen]::PrimaryScreen.Bounds
$bmp = New-Object Drawing.Bitmap $b.Width, $b.Height
[Drawing.Graphics]::FromImage($bmp).CopyFromScreen($b.Location, [Drawing.Point]::Empty, $b.Size)
$bmp.Save($Out, [Drawing.Imaging.ImageFormat]::Png)
"""


def shot(name):
    if not (WIN and SHOTS):
        return
    out = f"{BIN}\\{name}.png"
    in_session(f"powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File {BIN}\\shot.ps1 {out}", "Shot")
    if wait(lambda: vm(f"Test-Path '{out}'") == "True", 40, 2):
        time.sleep(1)
        os.makedirs(SHOTS, exist_ok=True)
        subprocess.run(["scp", "-q", *OPTS, f"lab@{IP}:{out.replace(BS, '/')}", os.path.join(SHOTS, name + ".png")],
                       stdin=subprocess.DEVNULL, timeout=120)


def desktop():
    if WIN:
        return "lab" in vm("(Get-Process explorer -IncludeUserName -ErrorAction SilentlyContinue).UserName", 60).lower()
    return "Active=yes" in vm("for s in $(loginctl list-sessions --no-legend | awk '$3==\"lab\" {print $1}'); do "
                              "loginctl show-session $s -p Type -p Active | tr '\\n' ' '; echo; done | grep -E 'Type=(x11|wayland)'")


def sign_in():
    """Somebody at the desktop. Windows: a restart with a temporary automatic sign-in when nobody is."""
    if desktop():
        return False
    if not WIN:
        # GDM signs in by itself only when its greeter starts, and that can come late after a boot.
        if wait(desktop, 60, 10):
            return False
        print("  gdm: " + vm("{ systemctl get-default; systemctl is-active gdm3; } 2>&1 | tr '\\n' ' '; "
                              "grep -iE '^AutomaticLogin' /etc/gdm3/custom.conf | tr '\\n' ' '; loginctl list-sessions --no-legend | tr '\\n' ';'"), flush=True)
        # For this run only; the file goes back at the end.
        vm("grep -qi '^AutomaticLoginEnable *= *true' /etc/gdm3/custom.conf || { sudo cp /etc/gdm3/custom.conf /etc/gdm3/custom.conf.mdm-lab && "
           "sudo sed -i 's/^\\[daemon\\].*/[daemon]\\nAutomaticLoginEnable=true\\nAutomaticLogin=lab/' /etc/gdm3/custom.conf; }")
        vm("sudo systemctl isolate graphical.target; sudo systemctl restart gdm3 || true", 120)
        wait(desktop, 240, 10)
        return False
    pw = open(os.path.join(MAIN, ".lab", "win-lab.pass")).read().strip()
    vm(f"$p = [Console]::In.ReadLine(); Set-ItemProperty '{WL}' AutoAdminLogon '1'; Set-ItemProperty '{WL}' DefaultUserName 'lab'; "
       f"Set-ItemProperty '{WL}' DefaultPassword $p; Restart-Computer -Force", 60, stdin=pw + "\n")
    time.sleep(60)
    wait(desktop, 900, 10)
    time.sleep(20)
    return True


def upload(v):
    name = f"mydm-lab-app-{v}.msi" if WIN else f"mydm-lab-app_{v}_all.deb"
    d = api("/apps/desktop" + ("?scope=machine" if WIN else ""), raw=open(os.path.join(PACKAGES, name), "rb").read())
    return d["setting"]


def publish(app, prompts):
    s = [{"type": "desktop.applications@1", "id": "prompt-app", "value": app},
         {"type": "mdm.agent_ui@1", "value": {"show_settings": "full"}}]
    if prompts is not None:
        s.append({"type": "mdm.install_prompts@1", "value": prompts})
    v = api(f"/policies/{policy}/versions", {"settings": s})
    api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": policy, "version": v["version"], "priority": 10}]}, "PUT")
    ask({"op": "sync_now"})


def fresh(prompts):
    """1.0.0 installed again, so that the next publish is an update."""
    remove_app()
    publish(app1, prompts)
    return wait(lambda: installed() == "1.0.0", 240, 5, True)


ASKING = {"max_snoozes": 3, "deadline_hours": 72, "countdown_minutes": 15}
HURRY = {"max_snoozes": 0, "deadline_hours": 1, "countdown_minutes": 1}
group = policy = dev = None
moved = restart_cancel = False
autologon = sign_in()
tunnel = subprocess.Popen(["ssh", *OPTS, "-o", "ServerAliveInterval=15", "-N", "-R", f"{DEVICE_PORT}:127.0.0.1:{DEVICE_PORT}", f"lab@{IP}"],
                          stdin=subprocess.DEVNULL)
runner = None
try:
    if not ok(desktop(), "the lab user is signed in at the desktop"):
        raise SystemExit(1)
    time.sleep(3)
    app1, app2 = upload("1.0.0"), upload("1.1.0")
    stamp = time.strftime("%H%M%S")
    group = api("/device-groups", {"name": f"Update questions {KIND} {stamp}"})["id"]
    policy = api("/policies", {"name": f"Update questions {KIND} {stamp}"})["id"]
    token = api("/enrollment-tokens", {"platform": KIND, "device_group_id": group, "max_uses": 1})["token"]
    remove_app()
    if WIN:
        vm(f"Remove-Item -Recurse -Force '{DIR}','{BIN}' -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force '{BIN}' | Out-Null; "
           f"icacls '{BIN}' /grant 'lab:(OI)(CI)M' | Out-Null")
        for f in (AGENT, TRAY):
            subprocess.run(["scp", "-q", *OPTS, os.path.join(BINS, f), f"lab@{IP}:{BIN.replace(BS, '/')}/{f}"], check=True, stdin=subprocess.DEVNULL)
        put(BIN + r"\ask.ps1", ASK_PS1)
        put(BIN + r"\shot.ps1", SHOT_PS1)
        put(BIN + r"\key.ps1", "(New-Object -ComObject WScript.Shell).SendKeys('+')\r\n")
        put(BIN + r"\token", token)
        print("  " + vm(f"& '{BIN}\\{AGENT}' --dir '{DIR}' enroll --server http://127.0.0.1:{DEVICE_PORT} --token-file '{BIN}\\token' --allow-http 2>&1 | "
                        f"Select-Object -Last 1; Remove-Item '{BIN}\\token'"))
        # As SYSTEM, like the real service: installs and the sessions' names need it.
        put(BIN + r"\agent.cmd", f"@echo off\r\nset MDM_AGENT_SOCKET={SOCK}\r\n\"{BIN}\\{AGENT}\" --dir \"{DIR}\" run > \"{BIN}\\agent.log\" 2>&1\r\n")
        put(BIN + r"\tray.cmd", f"@echo off\r\nset MDM_AGENT_SOCKET={SOCK}\r\nstart \"\" \"{BIN}\\{TRAY}\"\r\n")
        vm(f"schtasks /Create /F /TN MyDMPromptAgent /SC ONCE /ST 23:59 /RU SYSTEM /RL HIGHEST /TR \"{BIN}\\agent.cmd\" | Out-Null; "
           "schtasks /Run /TN MyDMPromptAgent | Out-Null")
        vm("Stop-Process -Name mdm-tray,mydm-tray -Force -ErrorAction SilentlyContinue")
        time.sleep(5)
        in_session(f"{BIN}\\tray.cmd", "Tray")
    else:
        vm(f"sudo mkdir -p {BIN} && sudo install -d -m 0700 {DIR}")
        for f in (AGENT, TRAY):
            subprocess.run(["scp", "-q", *OPTS, os.path.join(BINS, f), f"lab@{IP}:/tmp/{f}"], check=True, stdin=subprocess.DEVNULL)
            vm(f"sudo install -m 0755 /tmp/{f} {BIN}/{f}; rm -f /tmp/{f}")
        put(f"{BIN}/ask.py", ASK_PY)
        put(f"{BIN}/key.py", KEY_PY)
        vm(f"sudo sh -c 'umask 077; cat > {DIR}/token'", stdin=token)
        print("  " + vm(f"sudo {BIN}/{AGENT} --dir {DIR} enroll --server http://127.0.0.1:{DEVICE_PORT} --token-file {DIR}/token --allow-http 2>&1 | tail -1; "
                        f"sudo rm -f {DIR}/token"))
        # A new agent version starts the installed tray once; this copy is told that it has.
        vm(f"{BIN}/{AGENT} --version | awk '{{printf $NF}}' | sudo tee {DIR}/tray-started >/dev/null")
        vm(f"sudo sh -c 'MDM_AGENT_SOCKET={SOCK} nohup {BIN}/{AGENT} --dir {DIR} run > /tmp/mdm-prompt-agent.log 2>&1 </dev/null &'")
        vm("sudo pkill -u lab -x mydm-tray || true")
        time.sleep(5)
        way = vm("ls /run/user/$(id -u)/ | grep -m1 '^wayland-[0-9]*$'")
        vm(f"env {session_env()} {'WAYLAND_DISPLAY=' + way if way else ''} DISPLAY=:0 MDM_AGENT_SOCKET={SOCK} "
           f"sh -c 'nohup {BIN}/{TRAY} > /tmp/mdm-prompt-tray.log 2>&1 </dev/null &'")
    text = vm(f"Get-Content -Raw '{DIR}\\state.json'" if WIN else f"sudo cat {DIR}/state.json")
    dev = json.loads(text).get("device_id")
    ok(bool(dev), f"the copy enrolled ({dev})")
    time.sleep(10)

    # 1. First install.
    publish(app1, ASKING)
    ok(wait(lambda: installed() == "1.0.0", 240, 5, True), "the first install goes ahead without a question")
    ok(prompt() is None, "nothing is asked")

    # 2. An update while the PC is in use.
    if not WIN:
        monitor()
    touch()
    time.sleep(65)  # the tray reports activity once a minute
    publish(app2, ASKING)
    p = wait(prompt, 180, 5, True)
    ok(p and not p.get("restart") and p.get("names"), f"the update becomes a question ({p})")
    p = p or {}
    ok(installed() == "1.0.0", "1.0.0 stays installed meanwhile")
    ok("waiting for the person (put off 0 of 3 times" in why(), f"reported as waiting for the person ({why()})")
    ok({x["kind"] for x in p.get("later", [])} >= {"one_hour", "four_hours"}, "Later offers its choices")
    time.sleep(20)
    if WIN:
        shot("prompt-question")
        ok(prompt(False) is None, "a caller who isn't at the desktop sees no question")
        r = ask({"op": "prompt_answer", "id": p.get("id"), "answer": "now"})
        ok((r.get("error") or {}).get("code") == "refused", f"and can't answer it ({r.get('error')})")
    else:
        n = vm("cat /tmp/mdm-prompt-notify.log")
        ok('string "now"' in n and "later:one_hour" in n, "the notification reached the session bus with its buttons")
        ok(prompt(False) is None, "root sees no question")

    # 3. Answers.
    r = ask({"op": "prompt_answer", "id": "0000000000000000", "answer": "now"}, True)
    ok((r.get("error") or {}).get("code") == "gone", f"an answer to another question is refused ({r.get('error') or r})")
    r = ask({"op": "prompt_answer", "id": p.get("id"), "answer": "later", "later": "one_hour"}, True)
    ok("error" not in r and "client" not in r, f"Later is taken ({r})")
    time.sleep(10)
    ask({"op": "sync_now"})
    ok(wait(lambda: "put off 1 of 3 times, until" in why(), 90, 5), f"put off for an hour ({why()})")
    ok((prompt() or {}).get("snoozed_until") and installed() == "1.0.0", "the question says until when, and nothing installs")
    r = ask({"op": "prompt_answer", "id": (prompt() or {}).get("id"), "answer": "now"}, True)
    ok("error" not in r and wait(lambda: installed() == "1.1.0", 120, 3), f"Now installs it right away ({r})")
    ok(wait(lambda: prompt() is None, 60, 5), "the question is gone")

    # 4. The deadline.
    ok(fresh(HURRY), "1.0.0 is back for the deadline")
    touch()
    time.sleep(65)
    publish(app2, HURRY)
    p = wait(prompt, 180, 5, True) or {}
    ok(p.get("deadline") and not p.get("later"), f"no snoozes: no Later ({p})")
    moved = True
    clock(2)
    touch()
    c = wait(lambda: (lambda q: q if q and q.get("countdown_until") else None)(prompt()), 100, 2)
    if c:
        shot("prompt-countdown")
    ok(c or installed() == "1.1.0", f"past the deadline the countdown runs ({(c or {}).get('countdown_until')})")
    ok(wait(lambda: installed() == "1.1.0", 240, 5), "and then the update installs")
    clock_back()
    moved = False

    # 5. A restart.
    touch()
    restart_cancel = True
    api(f"/devices/{dev}/commands", {"type": "reboot", "params": {"when": "allowed"}})
    p = wait(lambda: (lambda q: q if q and q.get("restart") else None)(prompt()), 180, 5, True) or {}
    ok(p, f"a restart waits for an answer ({p})")
    time.sleep(15)
    shot("prompt-restart")
    if p:
        body = {"op": "prompt_answer", "id": p["id"], "answer": "now"}
        if not WIN:
            # Linux lets nobody sign in during the last five minutes (/run/nologin), so the VM itself
            # notes the restart and cancels it.
            put(f"{BIN}/restart.sh", "for i in $(seq 90); do\n  if [ -e /run/systemd/shutdown/scheduled ]; then\n"
                "    cp /run/systemd/shutdown/scheduled /tmp/mdm-prompt-restart; shutdown -c; exit\n  fi\n  sleep 1\ndone\n")
            vm(f"sudo rm -f /tmp/mdm-prompt-restart; sudo sh -c 'nohup sh {BIN}/restart.sh >/dev/null 2>&1 </dev/null &'")
        r = ask(body, True)
        if (r.get("error") or {}).get("code") == "others":
            print("  somebody else is signed in too: answered again", flush=True)
            r = ask(dict(body, others_ok=True), True)

        def scheduled():
            if WIN:
                # Cancelling says whether one was under way.
                return vm("shutdown.exe /a 2>&1 | Out-Null; $LASTEXITCODE") == "0"
            return "MODE=reboot" in vm("cat /tmp/mdm-prompt-restart 2>/dev/null")
        ok("error" not in r and wait(scheduled, 50, 2), f"Restart now starts the system's restart ({r})")
    vm("shutdown.exe /a 2>&1 | Out-Null" if WIN else "sudo shutdown -c")

    # 6. Nobody there.
    if not os.environ.get("NOIDLE"):
        ok(fresh(ASKING), "1.0.0 is back for the quiet install")
        touch()
        time.sleep(65)
        publish(app2, ASKING)
        ok(wait(prompt, 180, 5, True), "asked again")
        # No more requests from the desktop session: they aren't input, but leave the PC alone.
        ok(wait(lambda: installed() == "1.1.0", 1200, 30), "after ten minutes without input it installs quietly")

    # 7. The setting gone.
    ok(fresh(ASKING), "1.0.0 is back")
    publish(app2, None)
    ok(wait(lambda: installed() == "1.1.0", 180, 5, True), "without the setting the update installs as before")
    left = vm(f"Test-Path '{DIR}\\install-prompts.json'" if WIN else f"sudo test -e {DIR}/install-prompts.json && echo True || echo False")
    ok(prompt() is None and left == "False", f"nothing is asked or kept (file: {left})")
    kinds = set()
    for path in (f"/devices/{dev}/timeline?limit=200", f"/devices/{dev}/reports?limit=200", f"/audit?limit=500"):
        try:
            t = json.dumps(api(path))
            kinds |= {k for k in ("install_prompt_shown", "install_prompt_answered", "install_prompt_deadline") if k in t}
        except RuntimeError:
            pass
    ok(len(kinds) == 3, f"the server has the three events ({sorted(kinds)})")
except SystemExit:
    pass
except BaseException:
    traceback.print_exc()
    failed += 1
finally:
    try:
        if moved:
            clock_back()
        if restart_cancel:
            vm("shutdown.exe /a 2>&1 | Out-Null" if WIN else "sudo shutdown -c")
        print("--- agent log ---\n" + vm(f"Get-Content '{BIN}\\agent.log' -Tail 12" if WIN else "sudo tail -12 /tmp/mdm-prompt-agent.log"), flush=True)
        if dev:
            u = api(f"/devices/{dev}/commands", {"type": "unenroll", "params": {"keep_agent": True}})
            ask({"op": "sync_now"})
            wait(lambda: any(x.get("id") == u.get("id") and x.get("status") not in ("queued", "pending", "sent")
                             for x in api(f"/devices/{dev}/commands") or []), 90)
        if WIN:
            vm("foreach ($t in 'Agent','Tray','Ask','Key','Shot') { Stop-ScheduledTask MyDMPrompt$t -ErrorAction SilentlyContinue }; "
               f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{BIN}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}; "
               "Get-ScheduledTask -TaskName 'MyDMPrompt*' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false")
            remove_app()
            vm(f"Start-Sleep 2; Remove-Item -Recurse -Force '{DIR}','{BIN}' -ErrorAction SilentlyContinue")
            in_session(r"C:\Program Files\MyDM\mydm-tray.exe", "OwnTray")
            time.sleep(3)
            vm("Unregister-ScheduledTask MyDMPromptOwnTray -Confirm:$false -ErrorAction SilentlyContinue")
            if autologon:
                vm(f"Set-ItemProperty '{WL}' AutoAdminLogon '0'; Remove-ItemProperty '{WL}' -Name DefaultPassword -ErrorAction SilentlyContinue")
        else:
            vm("test -e /etc/gdm3/custom.conf.mdm-lab && sudo mv /etc/gdm3/custom.conf.mdm-lab /etc/gdm3/custom.conf || true")
            print("--- tray log ---\n" + vm("tail -5 /tmp/mdm-prompt-tray.log"), flush=True)
            vm(f"pkill -u lab dbus-monitor; sudo pkill -f '^{BIN}/'; true")
            remove_app()
            vm(f"sudo rm -rf {BIN} {DIR} {SOCK} /tmp/mdm-prompt-*")
            vm(f"test -x /usr/bin/mydm-tray && env {session_env()} DISPLAY=:0 sh -c 'nohup /usr/bin/mydm-tray >/dev/null 2>&1 </dev/null &' || true")
        ok(installed() == "", "the test app and the copy are gone")
        if group:
            time.sleep(5)
            api(f"/device-groups/{group}", method="DELETE")
    except Exception as e:  # cleanup is best effort; say what was left
        print(f"cleanup: {e}", flush=True)
    tunnel.terminate()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
