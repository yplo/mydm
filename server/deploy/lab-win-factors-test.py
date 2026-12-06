# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: second factors at the Windows sign-in (desktop.signin_factor@1, contract §35) on the
Windows 11 lab VM, against the branch test server of lab-factors-run.sh.

    sh server/deploy/lab-factors-run.sh up
    python server/deploy/lab-win-factors-test.py <vm ip> <step> [--vnc PORT]

Steps, in order (each prints PASS/FAIL lines; state between steps in .lab-factors/win.json):

  setup     group, policy (required; totp, hotp, security_key; console, unlock, rdp), token; stops the
            VM's own MyDMAgent (the credential provider uses the real sign-in pipe) and starts the
            branch agent as SYSTEM from C:\\ProgramData\\MDM-factors; checks the provider and filter
            are registered
  tray      as the lab user over the agent pipe, what the tray's Sign-in security… does: the list
            (must register), add an app factor (code made here, in software), confirm it, recovery
            codes, add and remove a second factor
  checks    over the SYSTEM-only sign-in pipe, what the credential provider asks: factor_status per
            surface, a right code, a reused code, a recovery code, five wrong codes -> locked, the
            lock ending; then offline (tunnel closed): a code still checks
  bypass    an offline unlock code for bypass_signin_factor (unlock_challenge + /unlock-codes) lets
            the account in once without its factor
  hello     windows_hello require_factor: the registry values that hide PIN and face; back to allow
  reset     an admin resets the account's factors from the console API (local console account with
            a TOTP step-up); the device drops them and asks to register again
  down      stops the branch agent, unregisters its task, starts the VM's own agent again

The screens (sign-in, unlock, fail-closed with the agent stopped) are driven by hand over VMware's
VNC with lab-vnc-shot.py between the steps; the lab user is signed in by Winlogon autologon.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-factors")
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
BIN = os.path.join(TARGET, "debug")
API = "http://127.0.0.1:19280/api/v1"
PORT = 19281
DIR = r"C:\ProgramData\MDM-factors"
EXE = DIR + r"\mydm-agent.exe"
ADMIN = open(os.path.join(LAB, "admin.txt")).read().strip()
LAB_PW = open(os.path.join(MAIN, ".lab", "win-lab.pass")).read().strip()
STATE = os.path.join(LAB, "win.json")
SSH = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no",
       "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
ip, step = sys.argv[1], sys.argv[2]
passed = failed = 0
state = json.load(open(STATE)) if os.path.exists(STATE) else {}


def save():
    json.dump(state, open(STATE, "w"), indent=1)


def check(cond, msg):
    global passed, failed
    passed, failed = (passed + 1, failed) if cond else (passed, failed + 1)
    print("PASS:" if cond else "FAIL:", msg, flush=True)


def call(method, path, body=None, token=ADMIN):
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = "Bearer " + token
    req = urllib.request.Request(API + path, method=method, headers=h,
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


def vm(script, timeout=600, stdin=None):
    r = subprocess.run(["ssh", *SSH, "lab@" + ip, script], capture_output=True, text=True,
                       timeout=timeout, input=stdin)
    return r.stdout.strip()


def scp(src, dst):
    subprocess.run(["scp", "-q", *SSH, src, f"lab@{ip}:{dst}"], check=True)


def totp(b32, at=None):
    key = base64.b32decode(b32.upper() + "=" * (-len(b32) % 8))
    h = hmac.new(key, struct.pack(">Q", int((at or time.time()) // 30)), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def next_window(b32, used):
    while totp(b32) == used:
        time.sleep(1)
    return totp(b32)


# A pipe client on the VM: one JSON line in, one line out. The request goes in through a file the
# caller deletes at once (it can hold the lab password), never on a command line.
PIPE_PS = r"""param([string]$Pipe, [string]$In, [string]$Out)
$req = [IO.File]::ReadAllText($In); Remove-Item $In -Force
$c = New-Object IO.Pipes.NamedPipeClientStream('.', $Pipe, [IO.Pipes.PipeDirection]::InOut)
try { $c.Connect(15000) } catch { [IO.File]::WriteAllText($Out, '{"result":"pipe_error"}'); exit }
$b = [Text.Encoding]::UTF8.GetBytes($req.Trim() + "`n"); $c.Write($b, 0, $b.Length); $c.Flush()
$line = (New-Object IO.StreamReader($c)).ReadLine()
[IO.File]::WriteAllText($Out, $line)
"""


def tray(req):
    """agent_local@1 as the lab user (the SSH session's token is the caller the agent sees)."""
    req = dict(req, v=1)
    vm(r"New-Item -ItemType Directory -Force C:\Users\lab\factors-lab | Out-Null; "
       r"[IO.File]::WriteAllText('C:\Users\lab\factors-lab\req.json', [Console]::In.ReadToEnd()); "
       r"powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\lab\factors-pipe.ps1 -Pipe MyDM.Agent "
       r"-In C:\Users\lab\factors-lab\req.json -Out C:\Users\lab\factors-lab\out.json",
       stdin=json.dumps(req))
    out = vm(r"Get-Content C:\Users\lab\factors-lab\out.json -Raw; Remove-Item C:\Users\lab\factors-lab\out.json")
    try:
        return json.loads(out)
    except ValueError:
        return {"result": "bad_answer", "raw": out}


def signin(req):
    """agent_signin@1 as SYSTEM, the way the credential provider inside LogonUI calls it."""
    req = dict(req, v=1)
    d = DIR + r"\lab"
    vm(f"New-Item -ItemType Directory -Force '{d}' | Out-Null; "
       f"[IO.File]::WriteAllText('{d}\\req.json', [Console]::In.ReadToEnd())", stdin=json.dumps(req))
    vm(f"$a = New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\\Users\\lab\\factors-pipe.ps1 "
       f"-Pipe MyDM.Signin -In {d}\\req.json -Out {d}\\out.json'; "
       "Register-ScheduledTask -TaskName MyDMFactorsPipe -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null; "
       "Start-ScheduledTask MyDMFactorsPipe; Start-Sleep 1; "
       "while ((Get-ScheduledTask MyDMFactorsPipe).State -eq 'Running') { Start-Sleep 1 }; "
       "Unregister-ScheduledTask MyDMFactorsPipe -Confirm:$false")
    out = vm(f"Get-Content '{d}\\out.json' -Raw -ErrorAction SilentlyContinue; Remove-Item '{d}\\out.json' -ErrorAction SilentlyContinue")
    try:
        return json.loads(out)
    except ValueError:
        return {"result": "bad_answer", "raw": out}


def open_tunnel():
    t = subprocess.Popen(["ssh", *SSH, "-o", "ExitOnForwardFailure=yes", "-N", "-R",
                          f"{PORT}:127.0.0.1:{PORT}", "lab@" + ip],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(4)
    return t


def sync_now():
    r = tray({"op": "sync_now"})
    time.sleep(25)
    return r


def publish(value):
    v = api("POST", f"/policies/{state['policy']}/versions",
            {"settings": [{"type": "desktop.signin_factor@1", "id": "default", "value": value}]})["version"]
    api("PUT", f"/device-groups/{state['group']}/policies",
        {"assignments": [{"policy_id": state["policy"], "version": v, "priority": 10}]})
    return v


POLICY = {"mode": "required", "factors": ["totp", "hotp", "security_key"], "accounts": "all_interactive",
          "surfaces": ["console", "unlock", "rdp"], "grace_days": 0, "require_pin": True,
          "windows_hello": "allow", "exempt_vault_admin": True}
PROV = r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{5A1F3C2E-8B47-4D19-A6E0-3C9B2F71D846}"
FILT = r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters\{9D4E7B10-2C63-4A8F-B1D5-E07A6C3F2984}"

tunnel = open_tunnel() if step not in ("down",) else None
try:
    if step == "setup":
        stamp = time.strftime("%H%M%S")
        state["group"] = api("POST", "/device-groups", {"name": "Factors lab " + stamp})["id"]
        state["policy"] = api("POST", "/policies", {"name": "Sign-in factors " + stamp})["id"]
        publish(POLICY)
        tok = api("POST", "/enrollment-tokens", {"device_group_id": state["group"], "platform": "windows",
                                                  "description": "factors lab"})["token"]
        save()
        pipe_ps = os.path.join(LAB, "factors-pipe.ps1")
        open(pipe_ps, "w", newline="\r\n").write(PIPE_PS)
        scp(pipe_ps, "C:/Users/lab/factors-pipe.ps1")
        vm("Stop-Service MyDMAgent -Force -ErrorAction SilentlyContinue; Set-Service MyDMAgent -StartupType Disabled; "
           f"New-Item -ItemType Directory -Force '{DIR}' | Out-Null")
        check(vm("(Get-Service MyDMAgent).Status") == "Stopped", "the VM's own agent is stopped")
        for src, dst in (("mdm-agent.exe", "mydm-agent.exe"), ("mdm_credprov.dll", "mydm-credprov.dll"),
                         ("mdm-tray.exe", "mydm-tray.exe")):
            scp(os.path.join(BIN, src), "C:/Users/lab/factors-" + dst)
            vm(f"Copy-Item C:\\Users\\lab\\factors-{dst} '{DIR}\\{dst}' -Force; Remove-Item C:\\Users\\lab\\factors-{dst}")
        out = vm(f"& '{EXE}' --dir '{DIR}' enroll --server http://127.0.0.1:{PORT} --token {tok} --allow-http --reenroll 2>&1")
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
           "Register-ScheduledTask -TaskName MyDMFactors -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null; "
           "Start-ScheduledTask -TaskName MyDMFactors")
        time.sleep(40)
        check(vm(f"Test-Path '{PROV}'") == "True", "the credential provider is registered")
        check(vm(f"Test-Path '{FILT}'") == "True", "the filter that hides the bare password tile is registered")
        dll = vm(f"(Get-ItemProperty 'Registry::HKEY_CLASSES_ROOT\\CLSID\\{{5A1F3C2E-8B47-4D19-A6E0-3C9B2F71D846}}\\InprocServer32').'(default)'")
        check(dll.lower() == (DIR + r"\mydm-credprov.dll").lower(), f"the provider is the DLL beside the agent ({dll})")
        st = tray({"op": "status", "brief": True})
        check((st.get("status") or {}).get("signin_factors") is True, "the tray is told to offer Sign-in security…")

    elif step == "tray":
        l = tray({"op": "factor_list"})
        f = l.get("factors") or {}
        check(f.get("mode") == "required" and f.get("need") == "register",
              f"no factor yet: must register (mode {f.get('mode')}, need {f.get('need')})")
        check("totp" in f.get("allowed", []) and "security_key" in f.get("allowed", []), "apps and security keys allowed")
        bad = tray({"op": "factor_start", "factor_kind": "totp", "label": "Phone", "password": "wrong-" + LAB_PW})
        check(bad.get("result") != "factor_started" and not bad.get("factor_started"), f"a wrong password adds nothing ({bad.get('result')})")
        s = tray({"op": "factor_start", "factor_kind": "totp", "label": "Phone", "password": LAB_PW})
        fs = s.get("factor_started") or {}
        check(bool(fs.get("secret")) and fs.get("otpauth_uri", "").startswith("otpauth://totp/"), "factor started with a QR secret")
        w = tray({"op": "factor_confirm", "factor_id": fs.get("id"), "code": "000000" if totp(fs["secret"]) != "000000" else "111111"})
        check(not w.get("factor_confirmed"), f"a wrong code doesn't confirm ({w.get('result')})")
        code = totp(fs["secret"])
        c = tray({"op": "factor_confirm", "factor_id": fs["id"], "code": code})
        fc = c.get("factor_confirmed") or {}
        check(len(fc.get("recovery_codes", [])) >= 8, f"confirmed with {len(fc.get('recovery_codes', []))} recovery codes")
        state.update(secret=fs["secret"], factor=fs["id"], recovery=fc.get("recovery_codes", []), last_code=code)
        save()
        l = tray({"op": "factor_list"})
        f = l.get("factors") or {}
        check(f.get("need") == "factor" and len(f.get("factors", [])) == 1, "the list shows the app; a factor is now asked")
        check(f.get("recovery_codes_left", 0) >= 8, f"recovery codes left: {f.get('recovery_codes_left')}")
        # A second app, then removed again (needs the password too).
        s2 = (tray({"op": "factor_start", "factor_kind": "totp", "label": "Spare", "password": LAB_PW}).get("factor_started") or {})
        c2 = tray({"op": "factor_confirm", "factor_id": s2.get("id"), "code": totp(s2.get("secret", "AAAA"))})
        check(bool(c2.get("factor_confirmed")) and not (c2.get("factor_confirmed") or {}).get("recovery_codes"),
              "a second app added, without new recovery codes")
        r = tray({"op": "factor_remove", "factor_id": s2.get("id"), "password": "nope"})
        check(r.get("result") != "ok", f"removing with a wrong password is refused ({r.get('result')})")
        r = tray({"op": "factor_remove", "factor_id": s2.get("id"), "password": LAB_PW})
        l = tray({"op": "factor_list"})
        check(len((l.get("factors") or {}).get("factors", [])) == 1, f"the second app removed ({r.get('result')})")
        sync_now()

    elif step == "checks":
        for surf, want in (("console", "factor"), ("unlock", "factor"), ("rdp", "factor"), ("elevation", "none")):
            r = signin({"op": "factor_status", "username": "lab", "surface": surf})
            check(r.get("result") == "status" and r.get("factor") == want,
                  f"factor_status on {surf}: {r.get('factor')} (want {want}), kinds {r.get('factor_kinds')}")
        code = next_window(state["secret"], state.get("last_code"))
        r = signin({"op": "factor_check", "username": "lab", "surface": "console", "code": code})
        check(r.get("result") == "ok", f"a code from the app lets the account in ({r.get('result')})")
        r = signin({"op": "factor_check", "username": "lab", "surface": "console", "code": code})
        check(r.get("result") != "ok", f"the same code a second time is refused ({r.get('result')})")
        rc = state["recovery"].pop(0)
        save()
        r = signin({"op": "factor_check", "username": "lab", "surface": "unlock", "code": rc})
        check(r.get("result") == "ok", f"a recovery code works ({r.get('result')})")
        r = signin({"op": "factor_check", "username": "lab", "surface": "unlock", "code": rc})
        check(r.get("result") != "ok", f"a recovery code works only once ({r.get('result')})")
        results = []
        for i in range(5):
            results.append(signin({"op": "factor_check", "username": "lab", "surface": "console", "code": "%06d" % (123456 + i)}))
        check(results[-1].get("result") == "locked" and results[-1].get("retry_after_secs", 0) > 0,
              f"five wrong codes lock the account ({[x.get('result') for x in results]}, {results[-1].get('retry_after_secs')} s)")
        good = next_window(state["secret"], code)
        r = signin({"op": "factor_check", "username": "lab", "surface": "console", "code": good})
        check(r.get("result") == "locked", f"while locked even a right code is refused ({r.get('result')})")
        wait = results[-1].get("retry_after_secs", 60)
        print(f"waiting {wait + 5} s for the lock to end", flush=True)
        time.sleep(wait + 5)
        # Offline: the server can't be reached; the agent checks the code itself.
        tunnel.terminate()
        tunnel = None
        time.sleep(3)
        code = next_window(state["secret"], good)
        r = signin({"op": "factor_check", "username": "lab", "surface": "console", "code": code})
        check(r.get("result") == "ok", f"offline (server unreachable), after the lock: a code still checks ({r.get('result')})")
        state["last_code"] = code
        save()

    elif step == "bypass":
        c = signin({"op": "unlock_challenge", "action": "bypass_signin_factor"})
        check(c.get("result") == "challenge" and bool(c.get("challenge")), f"a challenge for the bypass ({c.get('result')})")
        r = signin({"op": "unlock", "action": "bypass_signin_factor", "challenge": c.get("challenge"), "code": "12345678"})
        check(r.get("result") != "unlocked", f"a wrong unlock code doesn't bypass ({r.get('result')})")
        c = signin({"op": "unlock_challenge", "action": "bypass_signin_factor"})
        code = api("POST", f"/devices/{state['device']}/unlock-codes",
                   {"action": "bypass_signin_factor", "challenge": c.get("challenge")}).get("code", "")
        r = signin({"op": "unlock", "action": "bypass_signin_factor", "challenge": c.get("challenge"), "code": code})
        check(r.get("result") == "invalid" or r.get("result") != "unlocked",
              f"without an account name the bypass is refused ({r.get('result')})")
        c = signin({"op": "unlock_challenge", "action": "bypass_signin_factor"})
        code = api("POST", f"/devices/{state['device']}/unlock-codes",
                   {"action": "bypass_signin_factor", "challenge": c.get("challenge")}).get("code", "")
        r = signin({"op": "unlock", "action": "bypass_signin_factor", "challenge": c.get("challenge"),
                    "code": code, "username": "lab"})
        check(r.get("result") == "unlocked", f"the offline code lets lab in without the factor ({r.get('result')})")
        r = signin({"op": "factor_status", "username": "lab", "surface": "console"})
        check(r.get("factor") == "none", f"for the next sign-in no factor is asked ({r.get('factor')})")
        sync_now()
        _, audit = call("GET", f"/audit?limit=200")
        items = audit.get("items", audit) if isinstance(audit, dict) else audit
        used = [x for x in items if x.get("action") == "device.event.offline_unlock.success"
                and "bypass_signin_factor" in json.dumps(x)]
        check(len(used) >= 1, "the device reported the bypass, and it is in the audit log")

    elif step == "hello":
        HKEY = r"HKLM:\SOFTWARE\MyDM\SignInFactor"
        check(vm(f"(Get-ItemProperty '{HKEY}' -ErrorAction SilentlyContinue).HideStrongSignIn") in ("", "0"),
              "with windows_hello allow, PIN and face stay")
        publish(dict(POLICY, windows_hello="require_factor"))
        sync_now()
        check(vm(f"(Get-ItemProperty '{HKEY}').HideStrongSignIn") == "1", "require_factor: HideStrongSignIn set")
        dp = vm(r"(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\PasswordLess\Device').DevicePasswordLessBuildVersion")
        check(dp == "0", f"require_factor: passwordless sign-in off (DevicePasswordLessBuildVersion {dp})")
        publish(POLICY)
        sync_now()
        check(vm(f"(Get-ItemProperty '{HKEY}' -ErrorAction SilentlyContinue).HideStrongSignIn") in ("", "0"),
              "back to allow: PIN and face come back")

    elif step == "reset":
        u = state.get("console") or {"username": "labfactors", "password": secrets.token_urlsafe(18)}
        if "console" not in state:
            s, r = call("POST", "/users", {"username": u["username"], "role": "owner", "password": u["password"]})
            check(s in (200, 201), f"a local console account for the helpdesk ({s})")
        s, r = call("POST", "/auth/login", {"username": u["username"], "password": u["password"]}, token=None)
        if "enroll" in (r or {}):
            u["totp"] = r["enroll"]["secret"]
        state["console"] = u
        save()
        code = totp(u["totp"])
        s, r2 = call("POST", "/auth/login/verify", {"challenge": r["challenge"], "kind": "totp", "code": code}, token=None)
        session = r2["token"]
        s, view = call("GET", f"/devices/{state['device']}/signin-factors", token=session)
        holders = (view or {}).get("holders", [])
        lab = [h for h in holders if "lab" in json.dumps(h).lower()]
        check(s == 200 and len(lab) == 1 and len(lab[0].get("factors", [])) >= 1,
              f"the device page lists lab's factors ({s}, {len(holders)} holders)")
        hid = lab[0]["holder_id"] if lab else None
        s, r = call("POST", f"/devices/{state['device']}/signin-factors/reset",
                    {"holder_id": hid, "reason": "lab: lost phone", "second_factor": {"kind": "totp", "code": "000000"}},
                    token=session)
        check(s in (401, 403), f"a reset without a fresh second factor is refused ({s})")
        step_code = next_window(u["totp"], code)
        s, r = call("POST", f"/devices/{state['device']}/signin-factors/reset",
                    {"holder_id": hid, "reason": "lab: lost phone", "second_factor": {"kind": "totp", "code": step_code}},
                    token=session)
        check(s == 200 and (r or {}).get("removed", 0) >= 1, f"reset with a step-up: {s} {r}")
        sync_now()
        sync_now()
        l = tray({"op": "factor_list"})
        f = l.get("factors") or {}
        # need is "none" while the bypass step's 15 minutes still run, "register" after.
        check(len(f.get("factors", [])) == 0 and f.get("need") in ("register", "none"),
              f"the device dropped the factors (need {f.get('need')})")
        r = signin({"op": "factor_check", "username": "lab", "surface": "console", "code": totp(state["secret"])})
        check(r.get("result") != "ok", f"the old app's codes no longer work ({r.get('result')})")
        _, audit = call("GET", "/audit?limit=100")
        items = audit.get("items", audit) if isinstance(audit, dict) else audit
        check(any("factors.reset" in x.get("action", "") for x in items), "the reset is in the audit log")

    elif step == "agent-stop":
        vm("Stop-ScheduledTask MyDMFactors; Get-Process mydm-agent -ErrorAction SilentlyContinue | "
           f"Where-Object {{ $_.Path -like '{DIR}*' }} | Stop-Process -Force")
        time.sleep(3)
        r = signin({"op": "factor_status", "username": "lab", "surface": "console"})
        check(r.get("result") == "pipe_error", "the sign-in pipe is gone with the agent stopped")

    elif step == "agent-start":
        vm("Start-ScheduledTask MyDMFactors")
        time.sleep(30)
        r = signin({"op": "status"})
        check(r.get("result") not in ("pipe_error", "bad_answer", None), f"the agent answers again ({r.get('result')})")

    elif step == "down":
        vm("Stop-ScheduledTask MyDMFactors -ErrorAction SilentlyContinue; "
           f"Get-Process mydm-agent -ErrorAction SilentlyContinue | Where-Object {{ $_.Path -like '{DIR}*' }} | Stop-Process -Force; "
           "Unregister-ScheduledTask MyDMFactors -Confirm:$false -ErrorAction SilentlyContinue; "
           "Set-Service MyDMAgent -StartupType Automatic; Start-Service MyDMAgent")
        print(vm("(Get-Service MyDMAgent).Status"))
    else:
        raise SystemExit("unknown step " + step)
finally:
    if tunnel:
        tunnel.terminate()
print(f"\n{step}: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
