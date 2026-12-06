# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: sign in with a MyDM account on the Windows sign-in screen (desktop.user_signin@1,
PLAN.md "User sign-in on enrolled devices and kiosk hardening") against a branch test server.

    python server/deploy/lab-win-signin-test.py <vm ip> <lab dir> --vnc PORT [--setup | --teardown]

<lab dir> holds the test server's admin.txt, ca_sha256.txt, token-windows.txt (a token for a group
whose policy has desktop.user_signin@1) and jane-onetime.txt (the device user's one-time
password). The VM reaches the server's TLS device port 18643 through an SSH reverse tunnel.

--setup: copies the branch's agent and mdm_credprov.dll to C:\\ProgramData\\MDM-signin, enrolls
it, and starts it as SYSTEM from a scheduled task (its own state directory and local pipe; the
sign-in pipe is the real one). Then signs the lab user out so the sign-in screen shows, types
jane.doe and her one-time password over VMware's VNC, then a new password twice, and checks the
account jane-doe exists, is a standard user, and the device is assigned. Screenshots go to
<lab dir>/shots. Run it from a snapshot: the VM is reverted afterwards.
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
DIR = r"C:\ProgramData\MDM-signin"
PIPE = r"\\.\pipe\MyDM.Agent.Signin"
NEW_PW = "lab-" + __import__("secrets").token_hex(8)  # throwaway, made per run

ip, lab = sys.argv[1], sys.argv[2]
vnc = int(sys.argv[sys.argv.index("--vnc") + 1])
shots = os.path.join(lab, "shots")
os.makedirs(shots, exist_ok=True)
admin = open(os.path.join(lab, "admin.txt")).read().strip()
token = open(os.path.join(lab, "token-windows.txt")).read().strip()
ca = open(os.path.join(lab, "ca_sha256.txt")).read().strip()
onetime = open(os.path.join(lab, "jane-onetime.txt")).read().strip()
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", f"lab@{ip}"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed, failed = (passed + 1, failed) if cond else (passed, failed + 1)
    print("PASS:" if cond else "FAIL:", what, flush=True)


def vm(cmd, timeout=600, stdin=None):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout, input=stdin)
    return r.stdout.strip()


def api(path, body=None, method=None):
    req = urllib.request.Request("http://127.0.0.1:18180/api/v1" + path,
                                 method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


def shot(name, keys=None, click=None):
    args = [sys.executable, os.path.join(HERE, "lab-vnc-shot.py"), "127.0.0.1", str(vnc),
            os.path.join(shots, name)]
    if click:
        args += ["--click", click]
    if keys:
        args += ["--keys", keys]
    subprocess.run(args, check=False, timeout=120)
    return os.path.exists(os.path.join(shots, name))


A = rf'& "{DIR}\mdm-agent.exe" --dir "{DIR}"'
signin_only = "--signin-only" in sys.argv
tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "18643:127.0.0.1:18643", f"lab@{ip}"])
try:
    time.sleep(3)
    if signin_only:
        raise StopIteration
    for src, dst in [(os.path.join(TARGET, "debug", "mdm-agent.exe"), "mdm-agent-signin.exe"),
                     (os.path.join(TARGET, "debug", "mdm_credprov.dll"), "mdm-credprov-signin.dll")]:
        subprocess.run(["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                        "-o", "UserKnownHostsFile=/dev/null", src, f"lab@{ip}:C:/Users/lab/{dst}"], check=True)
    vm(f'New-Item -ItemType Directory -Force "{DIR}" | Out-Null; '
       f'Copy-Item C:\\Users\\lab\\mdm-agent-signin.exe "{DIR}\\mdm-agent.exe" -Force; '
       f'Copy-Item C:\\Users\\lab\\mdm-credprov-signin.dll "{DIR}\\mdm-credprov.dll" -Force')
    vm(f"{A} enroll --server https://127.0.0.1:18643 --token {token} --ca-sha256 {ca} 2>&1 | Out-Null")
    dev = api("/devices")["items"][0]["id"]
    ok(bool(dev), "the branch agent enrolled")
    # The service: SYSTEM, its own local pipe (the VM's own agent keeps MyDM.Agent).
    task = (f'$a = New-ScheduledTaskAction -Execute "cmd.exe" -Argument \'/c set MDM_AGENT_SOCKET={PIPE}&& '
            f'"{DIR}\\mdm-agent.exe" --dir "{DIR}" run > "{DIR}\\run.log" 2>&1\'; '
            '$t = New-ScheduledTaskTrigger -AtStartup; '
            '$p = New-ScheduledTaskPrincipal -UserId SYSTEM -RunLevel Highest; '
            'Register-ScheduledTask -TaskName MyDMSignin -Action $a -Trigger $t -Principal $p -Force | Out-Null; '
            'Start-ScheduledTask -TaskName MyDMSignin')
    vm(task)
    time.sleep(20)
    prov = vm(r"Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{7B0C6F4E-3D1A-4F7E-9A52-6C1E8D2B9F30}'")
    ok(prov == "True", "desktop.user_signin@1 registered the sign-in tile")
    # Sign the lab user out: the sign-in screen shows the work-account tile.
    vm("logoff console 2>$null; shutdown /l 2>$null", timeout=30)
    time.sleep(25)
except StopIteration:
    pass
try:
    dev = api("/devices")["items"][0]["id"]
    # The tile appears once the agent answers (after a boot that can take a minute).
    time.sleep(int(os.environ.get("TILE_WAIT", "90")))
    # Lift the lock screen curtain first, so the typing goes into the tile's fields.
    shot("00-lock-screen.png", keys=" ")
    time.sleep(4)
    ok(shot("01-signin-screen.png"), "sign-in screen captured")
    # When the sign-in screen came up before the agent, Windows selected another tile first.
    shot("01b-select-tile.png", click="160,713")
    time.sleep(3)
    # Keyboard only: Enter in an empty field moves on to the next one (remote consoles drop Tab).
    shot("02a-user.png", keys="jane.doe\n")
    time.sleep(2)
    ok(shot("02-typed.png", keys=onetime), "username and one-time password typed")
    ok(shot("03-new-password.png", keys="\n"), "submitted; asks for a new password")
    time.sleep(10)
    shot("04a-new.png", keys=NEW_PW + "\n")
    time.sleep(2)
    ok(shot("04-new-typed.png", keys=NEW_PW), "new password typed twice")
    ok(shot("05-setting-up.png", keys="\n"), "setting up the PC")
    time.sleep(120)
    ok(shot("06-signed-in.png"), "after the sign-in")
    acct = vm("Get-LocalUser -Name jane-doe -ErrorAction SilentlyContinue | Select-Object -Expand Name")
    ok(acct == "jane-doe", "local account jane-doe created")
    admins = vm("(Get-LocalGroupMember -SID S-1-5-32-544).Name -join ','")
    ok("jane-doe" not in admins, "jane-doe is a standard user")
    d = api(f"/devices/{dev}")
    ok(d.get("primary_user_name") or d.get("primary_user_id"), "the device is assigned to Jane")
    s = api(f"/devices/{dev}/user-signin")
    ok(any(a["account_name"] == "jane-doe" for a in s["accounts"]), "the console lists the account")
    tile = vm(f'Get-Content "{DIR}\\signin-accounts.json" -Raw')
    ok(onetime not in tile and NEW_PW not in tile, "no password in the agent's files")
finally:
    tunnel.terminate()
print(f"== user sign-in: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
