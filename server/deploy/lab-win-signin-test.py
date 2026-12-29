# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: sign in with a MyDM account on the Windows sign-in screen (desktop.user_signin@1,
docs/design/user-sign-in-on-enrolled-devices-and-kiosk-hardening.md) of the Windows 11 lab VM, with
the pictures of docs/WINDOWS-LINUX.md "What the person sees (Windows)".

    IMAGE=<server image> sh server/deploy/lab-workaccount-run.sh up
    python server/deploy/lab-win-signin-test.py <vm ip> .lab-workaccount --vnc PORT

The server's console port is 19680 and its HTTPS device port 19643 (SIGNIN_API, SIGNIN_PORT). The VM
reaches the device port through an SSH reverse tunnel. The script makes a group with the policy and
the person jane.doe with a one-time password, copies the branch's agent and mdm_credprov.dll to
C:\\ProgramData\\MDM-signin, enrolls it and runs it as SYSTEM from a scheduled task. Then it signs the
lab user out and, over VMware's VNC, tries to sign in with the server out of reach, signs in with the
one-time password and a new one, and looks at the account, its flat picture, and what a start of the
agent does with a glossy picture of an older agent and with a picture of the person's own.
Pictures go to <lab dir>/shots-signin. Run it from a snapshot: the VM is reverted afterwards.
"""
import hashlib
import json
import os
import secrets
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
PROV = (r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers"
        r"\{7B0C6F4E-3D1A-4F7E-9A52-6C1E8D2B9F30}")
TILE = "160,713"  # the tile in the list of accounts, 1024 x 768
PIPE = r"\\.\pipe\MyDM.Agent.Signin"
NEW_PW = "lab-" + secrets.token_hex(8)  # throwaway, made per run

ip, lab = sys.argv[1], sys.argv[2]
API = os.environ.get("SIGNIN_API", "http://127.0.0.1:19680") + "/api/v1"
PORT = os.environ.get("SIGNIN_PORT", "19643")
vnc = int(sys.argv[sys.argv.index("--vnc") + 1])
shots = os.path.join(lab, "shots-signin")
os.makedirs(shots, exist_ok=True)
admin = open(os.path.join(lab, "admin.txt")).read().strip()
ca = open(os.path.join(lab, "ca_sha256.txt")).read().strip()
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
    req = urllib.request.Request(API + path,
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


def open_tunnel():
    t = subprocess.Popen(SSH[:-1] + ["-o", "ExitOnForwardFailure=yes", "-N", "-R", f"{PORT}:127.0.0.1:{PORT}",
                                     f"lab@{ip}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(6)
    return t


def restart_agent():
    vm("Stop-ScheduledTask -TaskName MyDMSignin; Get-Process mdm-agent -ErrorAction SilentlyContinue | "
       f"Where-Object Path -like '{DIR}*' | Stop-Process -Force; Start-Sleep 2; Start-ScheduledTask -TaskName MyDMSignin")
    time.sleep(40)


def picture():
    """SHA-256 of the 192-pixel picture Windows shows for jane-doe."""
    return vm("$s = (Get-LocalUser jane-doe).SID.Value; (Get-FileHash -Algorithm SHA256 (Get-ItemProperty "
              "('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AccountPicture\\Users\\' + $s)).Image192).Hash").lower()


def asset(name):
    return hashlib.sha256(open(os.path.join(ROOT, "ui", "assets", name), "rb").read()).hexdigest()


def put_picture(name):
    subprocess.run(["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o",
                    "UserKnownHostsFile=/dev/null", os.path.join(ROOT, "ui", "assets", name),
                    f"lab@{ip}:C:/Users/lab/picture.png"], check=True)
    vm("$s = (Get-LocalUser jane-doe).SID.Value; Copy-Item -Force C:\\Users\\lab\\picture.png "
       "(Join-Path $env:PUBLIC ('AccountPictures\\' + $s + '\\Image192.png'))")


stamp = time.strftime("%H%M%S")
group = api("/device-groups", {"name": f"Front desk {stamp}"})["id"]
policy = api("/policies", {"name": f"Sign-in {stamp}"})["id"]
version = api(f"/policies/{policy}/versions", {"settings": [{"type": "desktop.user_signin@1", "id": "default", "value": {
    "enabled": True, "who": "any_user", "offer": "until_first_account", "account_type": "standard"}}]})["version"]
api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": policy, "version": version, "priority": 10}]}, "PUT")
token = api("/enrollment-tokens", {"device_group_id": group, "platform": "windows", "description": "sign-in lab"})["token"]
people = api("/end-users?limit=200")["items"]
jane = next((u["id"] for u in people if u["username"] == "jane.doe"), None) or api(
    "/end-users", {"username": "jane.doe", "display_name": "Jane Doe", "email": "jane.doe@example.org"})["id"]
onetime = "Lab-" + secrets.token_hex(6)
api(f"/end-users/{jane}/password", {"password": onetime, "must_change": True})

tunnel = open_tunnel()
try:
    vm("Stop-Service MyDMAgent -Force -ErrorAction SilentlyContinue")
    for src, dst in [(os.path.join(TARGET, "debug", "mdm-agent.exe"), "mdm-agent-signin.exe"),
                     (os.path.join(TARGET, "debug", "mdm_credprov.dll"), "mdm-credprov-signin.dll")]:
        subprocess.run(["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                        "-o", "UserKnownHostsFile=/dev/null", src, f"lab@{ip}:C:/Users/lab/{dst}"], check=True)
    vm(f'New-Item -ItemType Directory -Force "{DIR}" | Out-Null; '
       f'Copy-Item C:\\Users\\lab\\mdm-agent-signin.exe "{DIR}\\mdm-agent.exe" -Force; '
       f'Copy-Item C:\\Users\\lab\\mdm-credprov-signin.dll "{DIR}\\mydm-credprov.dll" -Force; '
       f'Copy-Item C:\\Users\\lab\\mdm-credprov-signin.dll "{DIR}\\mdm-credprov.dll" -Force')
    # The token goes in on standard input into a file only administrators read, never on a command line.
    vm(f"[IO.File]::WriteAllText('{DIR}\\token.txt', [Console]::In.ReadToEnd().Trim())", stdin=token)
    print(vm(f"{A} enroll --server https://127.0.0.1:{PORT} --token-file '{DIR}\\token.txt' --ca-sha256 {ca} --reenroll "
             f"2>&1 | Select-Object -Last 1; Remove-Item '{DIR}\\token.txt' -Force"))
    mine = [d for d in api("/devices?limit=200")["items"] if d.get("device_group_id") == group]
    ok(len(mine) == 1, "the branch agent enrolled")
    dev = mine[0]["id"]
    # The service: SYSTEM, its own local pipe; the sign-in pipe is the real one.
    vm(f'$a = New-ScheduledTaskAction -Execute "cmd.exe" -Argument \'/c set MDM_AGENT_SOCKET={PIPE}&& '
       f'"{DIR}\\mdm-agent.exe" --dir "{DIR}" run >> "{DIR}\\run.log" 2>&1\'; '
       '$t = New-ScheduledTaskTrigger -AtStartup; '
       '$p = New-ScheduledTaskPrincipal -UserId SYSTEM -RunLevel Highest; '
       'Register-ScheduledTask -TaskName MyDMSignin -Action $a -Trigger $t -Principal $p -Force | Out-Null; '
       'Start-ScheduledTask -TaskName MyDMSignin')
    time.sleep(40)
    ok(vm(rf"Test-Path '{PROV}'") == "True", "desktop.user_signin@1 registered the sign-in tile")
    # Sign the lab user out: the sign-in screen shows the work-account tile.
    vm("logoff console 2>$null; shutdown /l 2>$null", timeout=30)
    time.sleep(int(os.environ.get("TILE_WAIT", "60")))
    # Lift the lock screen curtain first, so the typing goes into the tile's fields.
    shot("00-lock-screen.png", keys=" ")
    time.sleep(4)
    # When the sign-in screen came up before the agent, Windows selected another tile first.
    shot("01a-select.png", click=TILE)
    time.sleep(3)
    ok(shot("tile.png"), "the tile on the sign-in screen")

    # The server out of reach.
    tunnel.terminate()
    tunnel.wait()
    time.sleep(5)
    shot("02a-user.png", keys="jane.doe\n")
    time.sleep(2)
    shot("02b-pass.png", keys=onetime + "\n")
    time.sleep(45)
    ok(shot("offline.png"), "the server out of reach")
    tunnel = open_tunnel()

    # The one-time password, then a new one twice. The username is still there after a refusal.
    shot("03a-select.png", click=TILE)
    time.sleep(2)
    ok(shot("typed.png", keys=onetime), "username and one-time password typed")
    shot("03b-sent.png", keys="\n")
    time.sleep(12)
    ok(shot("must-change.png"), "asks for a new password")
    shot("04a-new.png", keys=NEW_PW + "\n")
    time.sleep(2)
    shot("04b-new.png", keys=NEW_PW)
    shot("05-setting-up.png", keys="\n")
    for i in range(24):  # Windows' Welcome shows for some seconds once the account is made.
        time.sleep(4)
        shot(f"welcome-{i:02}.png")
        if i > 12 and vm("(Get-Process explorer -IncludeUserName -ErrorAction SilentlyContinue).UserName -match 'jane-doe'"):
            break
    time.sleep(60)
    shot("06-signed-in.png")
    ok(vm("Get-LocalUser -Name jane-doe -ErrorAction SilentlyContinue | Select-Object -Expand Name") == "jane-doe",
       "local account jane-doe created")
    ok("jane-doe" not in vm("(Get-LocalGroupMember -SID S-1-5-32-544).Name -join ','"), "jane-doe is a standard user")
    d = api(f"/devices/{dev}")
    ok(d.get("primary_user_name") or d.get("primary_user_id"), "the device is assigned to Jane")
    ok(any(a["account_name"] == "jane-doe" for a in api(f"/devices/{dev}/user-signin")["accounts"]),
       "the console lists the account")
    tile = vm(f'Get-Content "{DIR}\\signin-accounts.json" -Raw')
    ok("jane" in tile and onetime not in tile and NEW_PW not in tile, "no password in the agent's files")

    flat, glossy, own = asset("mydm-account-flat-192.png"), asset("mydm-account-192.png"), asset("mydm-128.png")
    ok(picture() == flat, "the account shows the flat picture")
    put_picture("mydm-account-192.png")
    ok(picture() == glossy, "(an older agent's glossy picture put in its place)")
    restart_agent()
    ok(picture() == flat, "the agent's start replaced it with the flat one")
    put_picture("mydm-128.png")
    restart_agent()
    ok(picture() == own, "another picture stays")
    put_picture("mydm-account-flat-192.png")

    # The sign-in screen shows the lock screen picture of whoever signed out last.
    if os.environ.get("LOCK_PICTURE"):
        subprocess.run([sys.executable, os.path.join(HERE, "lab-win-lockscreen.py"), ip, "jane-doe", os.environ["LOCK_PICTURE"]])

    # Signed out again: Windows' own sign-in of the new account, without the tile.
    vm("$id = ((quser) -match 'jane' -split '\\s+' | Where-Object { $_ -match '^\\d+$' })[0]; logoff $id", timeout=60)
    time.sleep(40)
    shot("07-lock.png", keys=" ")
    time.sleep(6)
    ok(shot("after.png"), "the new account on the sign-in screen")
finally:
    tunnel.terminate()
print(f"== user sign-in: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
