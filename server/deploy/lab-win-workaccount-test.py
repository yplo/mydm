# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the work account on the Windows sign-in tile (desktop.user_signin@1 `work_account`,
contract §23.8) on the Windows 11 lab VM, against the branch test server and Keycloak of
lab-workaccount-run.sh.

    sh server/deploy/lab-workaccount-run.sh up
    python server/deploy/lab-win-workaccount-test.py <vm ip> <step> [--vnc PORT]

Steps (state in .lab-workaccount/win.json):

  keycloak  realm `mydm` with the confidential client `mydm-console` and the person ana; the
            server's single sign-on set to it
  setup     group, policy (work account only, no MyDM password), token; the branch agent and
            credential provider from C:\\ProgramData\\MDM-workaccount, enrolled (token from a file)
            and run as SYSTEM by a scheduled task; the tile registered
  tile      the lab user signed out; over VMware's VNC: the tile with its QR code and code; the
            code approved here as a phone would (MyDM's page, Keycloak's sign-in, Approve); the tile
            asks for the PC's password, typed twice; the account `ana` made, a standard user, the
            device assigned to ana, audited as a work-account sign-in, no password in the agent's
            files. Screenshots in .lab-workaccount/shots
  down      the branch agent stopped and removed
"""
import html
import http.cookiejar
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-workaccount")
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
BIN = os.path.join(TARGET, "debug")
CONSOLE = "http://localhost:19680"
API = CONSOLE + "/api/v1"
PORT = 19643  # the device API over HTTPS: user sign-in needs the device's client certificate
CA = open(os.path.join(LAB, "ca_sha256.txt")).read().strip()
KC = "http://localhost:18080"
ISSUER = KC + "/realms/mydm"
DIR = r"C:\ProgramData\MDM-workaccount"
EXE = DIR + r"\mydm-agent.exe"
ADMIN = open(os.path.join(LAB, "admin.txt")).read().strip()
STATE = os.path.join(LAB, "win.json")
SHOTS = os.path.join(LAB, "shots")
PROV = r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{7B0C6F4E-3D1A-4F7E-9A52-6C1E8D2B9F30}"
SSH = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no",
       "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
ip, step = sys.argv[1], sys.argv[2]
vnc = int(sys.argv[sys.argv.index("--vnc") + 1]) if "--vnc" in sys.argv else 0
passed = failed = 0
state = json.load(open(STATE)) if os.path.exists(STATE) else {}
os.makedirs(SHOTS, exist_ok=True)


def save():
    json.dump(state, open(STATE, "w"), indent=1)


def check(cond, msg):
    global passed, failed
    passed, failed = (passed + 1, failed) if cond else (passed, failed + 1)
    print("PASS:" if cond else "FAIL:", msg, flush=True)


def call(method, path, body=None):
    req = urllib.request.Request(API + path, method=method,
                                 headers={"Content-Type": "application/json", "Authorization": "Bearer " + ADMIN},
                                 data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read()
            return r.status, json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def api(method, path, body=None):
    s, r = call(method, path, body)
    if s >= 300:
        raise SystemExit(f"{method} {path}: {s} {r}")
    return r


def kc(method, path, body=None, token=None, form=None):
    h = {}
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        h["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    if token:
        h["Authorization"] = "Bearer " + token
    try:
        with urllib.request.urlopen(urllib.request.Request(KC + path, method=method, headers=h, data=data)) as r:
            t = r.read()
            return r.status, json.loads(t) if t and t[:1] in b"[{" else None
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:300]


def vm(script, timeout=600, stdin=None):
    r = subprocess.run(["ssh", *SSH, "lab@" + ip, script], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout, input=stdin)
    return r.stdout.strip()


def scp(src, dst):
    subprocess.run(["scp", "-q", *SSH, src, f"lab@{ip}:{dst}"], check=True)


def psql(sql):
    r = subprocess.run(["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--exec", "podman", "exec", "mdm-db", "psql",
                        "-U", "mdm", "-d", "mdm_workaccount_lab", "-tAc", sql], capture_output=True, text=True, check=True)
    return r.stdout.strip()


def shot(name, keys=None, click=None):
    args = [sys.executable, os.path.join(HERE, "lab-vnc-shot.py"), "127.0.0.1", str(vnc), os.path.join(SHOTS, name)]
    if click:
        args += ["--click", click]
    if keys:
        args += ["--keys", keys]
    subprocess.run(args, check=False, timeout=120)
    return os.path.exists(os.path.join(SHOTS, name))


class LoopbackPolicy(http.cookiejar.DefaultCookiePolicy):
    """Keycloak marks its cookies Secure; browsers send them to http://localhost, so do the same."""

    def return_ok_secure(self, cookie, request):
        return True


def approve(code, user, password):
    """What the person does on their phone: MyDM's page, the identity provider's sign-in, Approve."""
    jar = http.cookiejar.CookieJar(LoopbackPolicy())
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    page = op.open(f"{CONSOLE}/s/{code}").read().decode()
    check(code in page, f"MyDM's page /s/{code} names the code")
    page = op.open(f"{CONSOLE}/s/{code}/login").read().decode()  # follows to Keycloak's form
    m = re.search(r'<form[^>]*action="([^"]+)"', page)
    if not m:
        print(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", page))[:500])
        return False
    action = urllib.parse.urljoin(KC + "/", html.unescape(m.group(1)))
    page = op.open(urllib.request.Request(action, data=urllib.parse.urlencode(
        {"username": user, "password": password, "credentialId": ""}).encode())).read().decode()
    # Back on MyDM's page, signed in: the decision form.
    form = re.search(r'<form[^>]*action="([^"]*decision[^"]*)"(.*?)</form>', page, re.S)
    if not form:
        print(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", page))[:600])
        return False
    fields = dict(re.findall(r'<input[^>]*type="hidden"[^>]*name="([^"]+)"[^>]*value="([^"]*)"', form.group(2)))
    fields["decision"] = "approve"
    url = urllib.parse.urljoin(f"{CONSOLE}/s/{code}", html.unescape(form.group(1)))
    page = op.open(urllib.request.Request(url, data=urllib.parse.urlencode(fields).encode())).read().decode()
    low = page.lower()
    return "approved" in low or "go back" in low or "you can close" in low


def open_tunnel():
    t = subprocess.Popen(["ssh", *SSH, "-o", "ExitOnForwardFailure=yes", "-N",
                          "-R", f"{PORT}:127.0.0.1:{PORT}", "lab@" + ip],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(20):
        time.sleep(1)
        if vm(f"(Test-NetConnection 127.0.0.1 -Port {PORT} -WarningAction SilentlyContinue).TcpTestSucceeded") == "True":
            break
    return t


POLICY = {"enabled": True, "who": "assigned_only", "offer": "until_first_account", "account_type": "standard",
          "mydm_password": False, "work_account": True}

tunnel = open_tunnel() if step in ("setup", "tile") else None
try:
    if step == "keycloak":
        pw = open(os.path.join(LAB, "kc-admin.txt")).read().strip()
        _, t = kc("POST", "/realms/master/protocol/openid-connect/token",
                  form={"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": pw})
        tok = t["access_token"]
        kc("POST", "/admin/realms", {"realm": "mydm", "enabled": True}, tok)
        secret = secrets.token_urlsafe(24)
        s, _ = kc("POST", "/admin/realms/mydm/clients", {
            "clientId": "mydm-console", "publicClient": False, "secret": secret, "standardFlowEnabled": True,
            "redirectUris": [CONSOLE + "/api/v1/auth/oidc/callback"]}, tok)
        check(s in (201, 409), f"client mydm-console ({s})")
        ana_pw = "Ana-" + secrets.token_urlsafe(12)
        s, _ = kc("POST", "/admin/realms/mydm/users", {
            "username": "ana", "email": "ana@mydm.lab", "emailVerified": True, "firstName": "Ana",
            "lastName": "Lab", "enabled": True,
            "credentials": [{"type": "password", "value": ana_pw, "temporary": False}]}, tok)
        check(s in (201, 409), f"person ana ({s})")
        state.update(ana=ana_pw)
        save()
        s, r = call("PUT", "/oidc", {"issuer": ISSUER, "client_id": "mydm-console", "client_secret": secret,
                                     "redirect_uri": CONSOLE + "/api/v1/auth/oidc/callback", "role_mappings": []})
        check(s == 200, f"MyDM's single sign-on uses the realm ({s} {r if s != 200 else ''})")

    elif step == "setup":
        stamp = time.strftime("%H%M%S")
        state["group"] = api("POST", "/device-groups", {"name": "Work account lab " + stamp})["id"]
        state["policy"] = api("POST", "/policies", {"name": "Work account " + stamp})["id"]
        v = api("POST", f"/policies/{state['policy']}/versions",
                {"settings": [{"type": "desktop.user_signin@1", "id": "default", "value": POLICY}]})["version"]
        api("PUT", f"/device-groups/{state['group']}/policies",
            {"assignments": [{"policy_id": state["policy"], "version": v, "priority": 10}]})
        tok = api("POST", "/enrollment-tokens", {"device_group_id": state["group"], "platform": "windows",
                                                  "description": "work account lab"})["token"]
        save()
        vm("Stop-Service MyDMAgent -Force -ErrorAction SilentlyContinue; "
           f"New-Item -ItemType Directory -Force '{DIR}' | Out-Null")
        for src, dst in (("mdm-agent.exe", "mydm-agent.exe"), ("mdm_credprov.dll", "mydm-credprov.dll")):
            scp(os.path.join(BIN, src), "C:/Users/lab/wa-" + dst)
            vm(f"Copy-Item C:\\Users\\lab\\wa-{dst} '{DIR}\\{dst}' -Force; Remove-Item C:\\Users\\lab\\wa-{dst}")
        # The token goes in on standard input into a file only administrators read, never on a command line.
        vm(f"[IO.File]::WriteAllText('{DIR}\\token.txt', [Console]::In.ReadToEnd().Trim())", stdin=tok)
        out = vm(f"& '{EXE}' --dir '{DIR}' enroll --server https://127.0.0.1:{PORT} --token-file '{DIR}\\token.txt' "
                 f"--ca-sha256 {CA} --reenroll 2>&1; Remove-Item '{DIR}\\token.txt' -Force")
        print(out.splitlines()[-1] if out else "(no output)")
        devs = [d for d in api("GET", "/devices?limit=200")["items"]
                if d.get("device_group_id") == state["group"] and d.get("status") != "retired"]
        check(len(devs) == 1, "the branch agent enrolled")
        state["device"] = devs[0]["id"] if devs else None
        save()
        vm(f"$a = New-ScheduledTaskAction -Execute cmd.exe -Argument '/c \"\"{EXE}\" --dir \"{DIR}\" run > \"{DIR}\\run.log\" 2>&1\"'; "
           "$t = New-ScheduledTaskTrigger -AtStartup; "
           "$p = New-ScheduledTaskPrincipal -UserId SYSTEM -RunLevel Highest; "
           "$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0; "
           "Register-ScheduledTask -TaskName MyDMWorkAccount -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null; "
           "Start-ScheduledTask -TaskName MyDMWorkAccount")
        time.sleep(40)
        check(vm(f"Test-Path '{PROV}'") == "True", "desktop.user_signin@1 registered the sign-in tile")

    elif step == "tile":
        new_pw = "Pc-" + secrets.token_urlsafe(12)
        if "--no-logoff" not in sys.argv:
            vm("logoff console 2>$null; shutdown /l 2>$null", timeout=30)
            time.sleep(int(os.environ.get("TILE_WAIT", "60")))
        shot("00-lock.png", keys=" ")
        time.sleep(6)
        # A PC enrolled again keeps its owner, so one that another test on this server gave to jane.doe
        # would turn ana away ("This device is assigned to someone else").
        api("PATCH", f"/devices/{state['device']}", {"primary_user_id": None})
        ok = shot("01-qr.png")
        code = psql("SELECT code FROM signin_requests WHERE status = 'pending' "
                    "ORDER BY created_at DESC LIMIT 1")
        check(ok and bool(code), f"the tile asked for a code ({code or 'none'}); QR captured")
        if code:
            check(approve(code, "ana", state["ana"]), "approved on MyDM's page after Keycloak's sign-in")
            # Windows drops the sign-in screen back to the lock screen after a short idle time: a click
            # on an empty spot brings it back without typing anything into the tile.
            time.sleep(6)
            shot("02a.png", click="900,120")
            time.sleep(3)
            check(shot("02-choose-password.png"), "the tile asks for the PC's password")
            # Click into each field first: a Tab between the two can overtake the typed characters.
            shot("03a.png", click="510,429", keys=new_pw)
            time.sleep(1)
            check(shot("03-typed.png", click="500,481", keys=new_pw), "password typed twice")
            check(shot("04-setting-up.png", keys="{enter}"), "setting up the PC")
            time.sleep(150)
            shot("05-signed-in.png")
            acct = vm("Get-LocalUser -Name ana -ErrorAction SilentlyContinue | Select-Object -Expand Name")
            check(acct == "ana", "local account ana made")
            admins = vm("(Get-LocalGroupMember -SID S-1-5-32-544).Name -join ','")
            check(acct == "ana" and "\\ana" not in admins.lower(), "ana is a standard user")
            d = api("GET", f"/devices/{state['device']}")
            check(bool(d.get("primary_user_id")), "the device is assigned to ana")
            n = psql("SELECT count(*) FROM audit_log WHERE action = 'device.user_signin' "
                     "AND detail->>'method' = 'work_account'")
            check(n not in ("", "0"), f"audited as a work-account sign-in ({n})")
            files = vm(f"Get-ChildItem '{DIR}' -File | Get-Content -Raw -ErrorAction SilentlyContinue")
            check(new_pw not in files and state["ana"] not in files, "no password in the agent's files")
            check(psql("SELECT count(*) FROM signin_requests WHERE status = 'used'") not in ("", "0"),
                  "the one-time ticket was used")

    elif step == "down":
        vm("Stop-ScheduledTask -TaskName MyDMWorkAccount -ErrorAction SilentlyContinue; "
           "Unregister-ScheduledTask -TaskName MyDMWorkAccount -Confirm:$false -ErrorAction SilentlyContinue; "
           "Get-Process mydm-agent -ErrorAction SilentlyContinue | Stop-Process -Force")
    else:
        raise SystemExit("unknown step " + step)
finally:
    if tunnel:
        tunnel.terminate()
print(f"\n{step}: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
