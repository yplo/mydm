# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: settings sync on the Windows 11 VM (docs/design/user-settings-sync.md), against the
branch test server of lab-usersync-run.sh.

    sh server/deploy/lab-usersync-run.sh up
    python server/deploy/lab-win-usersync-test.py <vm ip>

Uses this branch's debug builds from CARGO_TARGET_DIR (mdm-agent.exe, mdm-sync.exe and the
lab_seed example). A copy of the agent runs beside the VM's own, with its own folder and pipe,
enrolled as a device over HTTPS through an SSH reverse tunnel to 127.0.0.1:19043. The lab_seed example on this
PC plays the person's other computer. Everything the person does runs in the signed-in user's session
(a scheduled task), because Credential Manager isn't open to an SSH logon.

Checks: link, a wrong sync password refused, unlock with the key kept in Credential Manager, the
git login and the token from the other computer, a Windows setting, the wallpaper and a picked
Credential Manager entry uploaded and seen by the other computer, a change from the other computer
arriving, and no secret in the server's database. With STORE_DIR (ui/mdm-store/build.ps1's output,
Release) and SHOTS (a folder on this PC) it also opens the WinUI 3 MyDM window on the Settings sync
tab, saves window screenshots, and checks Apply now (Explorer restarted, the row gone). Needs the lab
user signed in on the VM's screen. Puts the user's values back, and always removes
the copy, its state and the test entry.
"""
import base64
import json
import re
import os
import secrets
import struct
import subprocess
import sys
import time
import urllib.request
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
LAB = os.path.join(ROOT, ".lab-usersync")
RUN = os.path.join(LAB, "win")
API = "http://127.0.0.1:19080"
DEV_HTTP = "http://127.0.0.1:19081"
DB = "mdm_usersync_lab"
DIR = r"C:\ProgramData\MDM-usync"
PIPE = r"\\.\pipe\MyDM.Agent.Usync"
SAFE = PIPE.replace("\\", "\\\\")  # one level of backslashes is lost on the way through ssh
SEED = os.path.join(TARGET, "debug", "examples", "lab_seed.exe")
STORE = os.environ.get("STORE_DIR")
SHOTS = os.environ.get("SHOTS")

# A screenshot of the MyDM window only, run in the user's session.
SHOT_PS1 = r"""param([string]$Out, [int]$Wait = 6)
Start-Sleep $Wait
Add-Type -AssemblyName System.Drawing
Add-Type -Namespace W -Name R -MemberDefinition '[DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r); [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h); [DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(IntPtr h, int a, out RECT r, int s); public struct RECT { public int L, T, R, B; }'
$h = (Get-Process MyDM.Store | Where-Object { $_.MainWindowHandle -ne 0 } | Select-Object -First 1).MainWindowHandle
[W.R]::SetForegroundWindow($h) | Out-Null
Start-Sleep 1
$r = New-Object W.R+RECT
[W.R]::DwmGetWindowAttribute($h, 9, [ref]$r, 16) | Out-Null
$bmp = New-Object System.Drawing.Bitmap ($r.R - $r.L), ($r.B - $r.T)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($r.L, $r.T, 0, 0, $bmp.Size)
$bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png)
"""

ip = sys.argv[1]
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
CA = open(os.path.join(LAB, "ca_sha256.txt")).read().strip()
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", f"lab@{ip}"]
SCP = ["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def vm(cmd, timeout=600):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip() or r.stderr.strip()


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        t = r.read()
        return json.loads(t) if t else None


def put(name, text, crlf=True):
    p = os.path.join(RUN, name)
    open(p, "w", newline="\r\n" if crlf else "\n").write(text)
    subprocess.run(SCP + [p, f"lab@{ip}:{DIR.replace(chr(92), '/')}/{name}"], check=True)


n = 0


def step(cmdline, stdin=""):
    """Runs one command line in the user's session with the copy's pipe, its standard input from a
    file; returns what it printed."""
    global n
    n += 1
    put(f"in{n}.txt", stdin, crlf=False)
    put(f"step{n}.cmd", "\n".join([
        "@echo off", f"set MDM_AGENT_SOCKET={PIPE}", f"set PATH={DIR};%PATH%", f"cd /d {DIR}",
        f"{cmdline} < in{n}.txt > out{n}.txt 2>&1", f"echo done > done{n}.txt", ""]))
    vm(f"schtasks /Create /F /TN MyDMUsync /SC ONCE /ST 23:59 /RU lab /IT /TR \"{DIR}\\step{n}.cmd\" | Out-Null; "
       "schtasks /Run /TN MyDMUsync | Out-Null")
    end = time.time() + 300
    while time.time() < end and vm(f"Test-Path '{DIR}\\done{n}.txt'") != "True":
        time.sleep(2)
    return vm(f"Get-Content -Raw '{DIR}\\out{n}.txt'")


def png(rgb, size=64):
    raw = b"".join(b"\x00" + bytes(rgb) * size for _ in range(size))
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


run = int(time.time())
username = f"ana.win{run}"
pw = "Lab-" + secrets.token_hex(6)
syncpw = "Sync-" + secrets.token_hex(8)
gitpw = "glpat-LAB" + secrets.token_hex(6)
envv = "envLAB" + secrets.token_hex(6)
envv2 = "envLAB2" + secrets.token_hex(6)
credpw = "credLAB" + secrets.token_hex(6)
os.makedirs(RUN, exist_ok=True)
if os.path.exists(os.path.join(RUN, "cred")):
    os.remove(os.path.join(RUN, "cred"))
for name, v in (("pw", pw), ("syncpw", syncpw)):
    open(os.path.join(RUN, name), "w").write(v)

gid = api("/device-groups", {"name": f"Sync windows {run}"})["id"]
pid = api("/policies", {"name": f"Settings sync windows {run}"})["id"]
api(f"/policies/{pid}/versions", {"settings": [{"type": "desktop.user_sync@1", "value": {}}]})
api(f"/device-groups/{gid}/policies", {"assignments": [{"policy_id": pid, "version": 1}]}, method="PUT")
uid = api("/end-users", {"username": username, "display_name": "Ana Windows"})["id"]
api(f"/end-users/{uid}/password", {"password": pw, "must_change": False})


def seed(*extra, env=envv):
    """The person's other computer (a Linux device enrolled over the device API)."""
    cred = os.path.join(RUN, "cred")
    if not os.path.exists(cred):
        tok = api("/enrollment-tokens", {"platform": "linux", "device_group_id": gid})["token"]
        req = urllib.request.Request(DEV_HTTP + "/device/v1/enroll", method="POST", headers={"Content-Type": "application/json"},
                                     data=json.dumps({"token": tok, "platform": "linux", "hostname": f"lab-pc-{run}"}).encode())
        with urllib.request.urlopen(req) as r:
            open(cred, "w").write(json.loads(r.read())["device_credential"])
    r = subprocess.run([SEED, DEV_HTTP, cred, "lab-ana", username, os.path.join(RUN, "pw"), os.path.join(RUN, "syncpw"),
                        gitpw, env, *extra], capture_output=True, text=True)
    return r.stdout + r.stderr


out = seed()
ok("uploaded 2" in out, f"the other computer uploaded a git login and a token ({out.strip()[-120:]})")

tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "19043:127.0.0.1:19043", f"lab@{ip}"])
runner = None
A = rf'& "{DIR}\mdm-agent.exe" --dir "{DIR}"'
before = {}
try:
    time.sleep(3)
    vm(f"New-Item -ItemType Directory -Force '{DIR}' | Out-Null")
    subprocess.run(SCP + [os.path.join(TARGET, "debug", "mdm-agent.exe"), f"lab@{ip}:{DIR.replace(chr(92), '/')}/mdm-agent.exe"], check=True)
    subprocess.run(SCP + [os.path.join(TARGET, "debug", "mdm-sync.exe"), f"lab@{ip}:{DIR.replace(chr(92), '/')}/mydm-sync.exe"], check=True)
    tok = api("/enrollment-tokens", {"platform": "windows", "device_group_id": gid})["token"]
    # Over HTTPS with the device certificate: the server refuses settings sync over a bearer
    # credential alone once a device holds a certificate.
    vm(f"{A} enroll --server https://127.0.0.1:19043 --ca-sha256 {CA} --token {tok} 2>&1 | Out-Null")
    runner = subprocess.Popen(SSH + [f"$env:MDM_AGENT_SOCKET='{SAFE}'; {A} run *> C:/Users/lab/usync-run.log"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(36):
        if "isn't linked" in step("mydm-sync status"):
            break
        time.sleep(5)
    st = step("mydm-sync status")
    ok("isn't linked" in st, f"the device holds the sync setting ({st.strip()[-160:]})")
    if os.environ.get("STOP"):
        print(vm(f"Get-Content C:/Users/lab/usync-run.log -Tail 15"))
        raise SystemExit(1)

    # The user's values to put back afterwards.
    before = json.loads(vm(
        "$p = Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize'; "
        "$w = (Get-ItemProperty 'HKCU:\\Control Panel\\Desktop').WallPaper; "
        "@{light = $p.AppsUseLightTheme; wall = $w} | ConvertTo-Json -Compress") or "{}")

    out = step("mydm-sync --stdin link", f"{username}\n{pw}\n")
    ok("Linked lab" in out, f"linked with the MyDM account ({out.strip()[-80:]})")
    out = step("mydm-sync --stdin unlock", "Wrong-" + syncpw + "\n")
    ok("locked" in step("mydm-sync status"), f"a wrong sync password opens nothing ({out.strip()[-80:]})")
    out = step("mydm-sync --stdin --remember unlock", syncpw + "\n")
    ok("Credential Manager" in out, f"unlocked, key kept in Credential Manager ({out.strip()[-120:]})")
    # Unlocking runs the first round.
    out += step("mydm-sync sync")
    ok(re.search(r"[1-9]\d* downloaded", out), f"the first round downloads ({out.strip()[-160:]})")
    got = step("mydm-sync git-credential get", "protocol=https\nhost=gitlab.example\n\n")
    ok(f"password={gitpw}" in got and "username=ana" in got, "git gets the other computer's login from the helper")
    got = step("mydm-sync exec -- powershell -NoProfile -Command $env:GITLAB_TOKEN")
    ok(envv in got, "the token is set for a program started through mydm-sync exec")

    # Made here: a Windows setting, the wallpaper, a picked Credential Manager entry.
    open(os.path.join(RUN, "wall.png"), "wb").write(png((20, 120, 200)))
    subprocess.run(SCP + [os.path.join(RUN, "wall.png"), f"lab@{ip}:{DIR.replace(chr(92), '/')}/wall.png"], check=True)
    put("change.ps1", "\n".join([
        "Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize' AppsUseLightTheme 0 -Type DWord",
        f"New-Item -ItemType Directory -Force \"$env:USERPROFILE\\Pictures\" | Out-Null; Copy-Item '{DIR}\\wall.png' \"$env:USERPROFILE\\Pictures\\usync-wall.png\"",
        "Add-Type -Namespace W -Name S -MemberDefinition '[DllImport(\"user32.dll\", CharSet = CharSet.Unicode)] public static extern bool SystemParametersInfo(uint a, uint b, string c, uint d);'",
        "[W.S]::SystemParametersInfo(20, 0, \"$env:USERPROFILE\\Pictures\\usync-wall.png\", 3) | Out-Null",
        f"cmdkey /generic:mydm-lab-target /user:labuser /pass:{credpw} | Out-Null", ""]))
    print(step(f"powershell -NoProfile -ExecutionPolicy Bypass -File {DIR}\\change.ps1").strip())
    # Picking an entry runs a round itself, so the round after it may find nothing new.
    out = step("mydm-sync credentials pick mydm-lab-target")
    out += step("mydm-sync sync")
    ok(re.search(r"[1-9]\d* uploaded", out), f"what changed here is uploaded ({out.strip()[-200:]})")
    kinds = seed("--list")
    for k in ("windows.settings", "personal.pictures", "windows.credentials", "windows.shell_layout"):
        ok(f"kind {k}@1 " in kinds, f"the other computer sees {k} items")

    # A change from the other computer arrives.
    out = seed(env=envv2)
    out = step("mydm-sync sync")
    got = step("mydm-sync exec -- powershell -NoProfile -Command $env:GITLAB_TOKEN")
    ok(envv2 in got, "the other computer's new token value arrived")
    st = step("mydm-sync status")
    ok("windows.settings" in st or "syncing" in st, f"status lists what syncs ({st.strip()[-200:]})")

    if STORE and SHOTS:
        D = DIR.replace(chr(92), '/')
        subprocess.run(SCP + ["-r", STORE, f"lab@{ip}:{D}/store"], check=True)
        subprocess.run(SCP + [os.path.join(TARGET, "debug", "mdm-tray.exe"), f"lab@{ip}:{D}/mydm-tray.exe"], check=True)
        put("shot.ps1", SHOT_PS1)

        def gui(cmdline):
            """Starts a program in the user's session without waiting for it."""
            put("gui.cmd", "\n".join(["@echo off", f"set MDM_AGENT_SOCKET={PIPE}", f"set PATH={DIR};%PATH%",
                                       f"cd /d {DIR}", f"start \"\" {cmdline}", ""]))
            vm(f"schtasks /Create /F /TN MyDMUsyncUi /SC ONCE /ST 23:59 /RU lab /IT /TR \"{DIR}\\gui.cmd\" | Out-Null; "
               "schtasks /Run /TN MyDMUsyncUi | Out-Null")

        def shot(name):
            out = f"{DIR}\\{name}.png"
            step(f"powershell -NoProfile -ExecutionPolicy Bypass -File {DIR}\\shot.ps1 {out}")
            os.makedirs(SHOTS, exist_ok=True)
            subprocess.run(SCP + [f"lab@{ip}:{out.replace(chr(92), '/')}", os.path.join(SHOTS, name + ".png")])
            return os.path.exists(os.path.join(SHOTS, name + ".png"))

        # Docs use the light theme: the test made apps dark above (and puts the user's value back
        # at the end).
        vm("Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize' AppsUseLightTheme 1 -Type DWord")
        gui(f"{DIR}\\store\\MyDM.Store.exe --info sync")
        time.sleep(15)
        ok("MyDM.Store" in vm("Get-Process MyDM.Store -ErrorAction SilentlyContinue | Select-Object -Expand Name"),
           "the WinUI 3 MyDM window opens")
        ok(shot("windows-info-sync"), "screenshot: the Settings sync tab")
        # Pins written by the sync after Explorer started: the tab offers Apply now.
        step("powershell -NoProfile -Command New-Item -ItemType File -Force \"$env:LOCALAPPDATA\\MyDM\\sync\\taskbar-apply\"")
        info = step("mydm-tray --info-json")
        ok("apply_now" in info, "the Settings sync tab offers Apply now after pins changed")
        time.sleep(12)  # the window reloads every 10 s
        ok(shot("windows-info-sync-apply"), "screenshot: Taskbar pins changed, Apply now")
        before_pid = vm("(Get-Process explorer | Sort-Object StartTime | Select-Object -Last 1).Id")
        step("mydm-tray --info-action apply_now")
        time.sleep(5)
        after_pid = vm("(Get-Process explorer | Sort-Object StartTime | Select-Object -Last 1).Id")
        ok(after_pid and after_pid != before_pid, f"Apply now restarted File Explorer ({before_pid} -> {after_pid})")
        ok("apply_now" not in step("mydm-tray --info-json"), "Apply now is gone once Explorer has restarted")
        vm("Stop-Process -Name MyDM.Store -Force -ErrorAction SilentlyContinue; schtasks /Delete /F /TN MyDMUsyncUi 2>$null | Out-Null")

    dump = subprocess.run(["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--", "podman", "exec", "mdm-db",
                           "pg_dump", "-U", "mdm", DB], capture_output=True, text=True).stdout
    ok(dump and not any(s in dump for s in (gitpw, envv, envv2, syncpw, credpw)),
       "the database holds none of the secrets or the sync password")
finally:
    try:
        step("mydm-sync forget")
    except Exception:
        pass
    light = before.get("light")
    wall = (before.get("wall") or "").replace("'", "''")
    vm("schtasks /Delete /F /TN MyDMUsync 2>$null | Out-Null; cmdkey /delete:mydm-lab-target 2>$null | Out-Null; "
       + (f"Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize' AppsUseLightTheme {light} -Type DWord; " if light is not None else "")
       + "Get-Process mdm-agent -ErrorAction SilentlyContinue | Where-Object { $_.Path -like 'C:\\ProgramData\\MDM-usync*' } | Stop-Process -Force; "
       + "Remove-Item -Force \"$env:USERPROFILE\\Pictures\\usync-wall.png\" -ErrorAction SilentlyContinue")
    if wall:
        put("restore.ps1", "\n".join([
            "Add-Type -Namespace W -Name S -MemberDefinition '[DllImport(\"user32.dll\", CharSet = CharSet.Unicode)] public static extern bool SystemParametersInfo(uint a, uint b, string c, uint d);'",
            f"[W.S]::SystemParametersInfo(20, 0, '{wall}', 3) | Out-Null", ""]))
        try:
            step(f"powershell -NoProfile -ExecutionPolicy Bypass -File {DIR}\\restore.ps1")
        except Exception:
            pass
    vm(f"schtasks /Delete /F /TN MyDMUsync 2>$null | Out-Null; Start-Sleep 2; Remove-Item -Recurse -Force '{DIR}' -ErrorAction SilentlyContinue")
    if runner:
        runner.terminate()
    tunnel.terminate()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
