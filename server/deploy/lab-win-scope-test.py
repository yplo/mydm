# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: apps installed for everyone, one person or the system account
(docs/design/install-scope-mismatch.md), against the branch test server of `lab.sh up scope`.

    python server/deploy/lab-win-scope-test.py <vm ip> <mdm-agent.exe> <folder of lab-scope-packages-build.sh>

A second agent copy runs its rounds as SYSTEM, like the service, through an SSH reverse tunnel. The
test MSI goes into SYSTEM's profile first and must come out for everyone, from a setting that leaves
the choice to the package. Then the lab user, signed in on the screen, installs an older copy: said
in the report, removed with `remove_user_copies`; it waits while they are signed out, and a newer
copy stays. A second part has copies installed by hand and `leave_manual_copies` (contract §73): they
stay with the option, are taken over or upgraded without it, and MyDM's own keep following. Signs the lab user in automatically for the run (the VM restarts twice) and turns that
off again. Prints PASS / FAIL lines and a total, and cleans up whatever happened.
"""
import base64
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
API, DEV = "http://127.0.0.1:24640", 24641
ip, agent, msis = sys.argv[1:4]
admin = open(os.path.join(ROOT, ".lab-scope", "admin.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
GIT = r"C:\Program Files\Git\usr\bin"
SSH = [GIT + r"\ssh.exe", *OPTS, "-o", "ServerAliveInterval=15", f"lab@{ip}"]
DIR, BIN = r"C:\ProgramData\MDM-scope", r"C:\Program Files\MDM-scope"
WL = r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
CODE = {v: open(os.path.join(msis, f"scope-{v}.txt")).read().strip() for v in ("1.0.0", "2.0.0", "3.0.0", "4.0.0")}
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what, flush=True)
    return bool(cond)


def vm(cmd, stdin=None, timeout=900):
    r = subprocess.run(SSH + [cmd], input=stdin.encode() if stdin else None, stdin=None if stdin else subprocess.DEVNULL,
                       capture_output=True, timeout=timeout)
    return (r.stdout + r.stderr).decode("utf-8", "replace").replace("\r", "").strip()


def api(path, body=None, method=None, ctype="application/json"):
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"), data=data,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": ctype})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read() or b"null")


def wait(what, check, minutes=6, every=10):
    end = time.time() + minutes * 60
    while time.time() < end:
        try:
            if v := check():
                return v
        except Exception:  # noqa: BLE001  the VM restarts
            pass
        time.sleep(every)
    print("  (timed out waiting for", what + ")", flush=True)
    return None


def run_as(who, cmd):
    """A PowerShell command as SYSTEM, or as the lab user in their session without admin rights."""
    enc = base64.b64encode(f"& {{ {cmd} }} *>&1 | Out-String -Width 400 | Set-Content -Encoding utf8 C:\\Users\\Public\\scope-out.txt".encode("utf-16-le")).decode()
    p = "-UserId SYSTEM -RunLevel Highest" if who == "SYSTEM" else "-UserId lab -LogonType Interactive -RunLevel Limited"
    return vm("Remove-Item C:\\Users\\Public\\scope-out.txt -ErrorAction SilentlyContinue; "
              f"Register-ScheduledTask -Force -TaskName MyDMScope -Principal (New-ScheduledTaskPrincipal {p}) "
              f"-Action (New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -EncodedCommand {enc}') | Out-Null; "
              "Start-ScheduledTask MyDMScope; do { Start-Sleep 1 } while ((Get-ScheduledTask MyDMScope).State -eq 'Running'); "
              "Get-Content C:\\Users\\Public\\scope-out.txt -ErrorAction SilentlyContinue; Unregister-ScheduledTask MyDMScope -Confirm:$false; "
              "Remove-Item C:\\Users\\Public\\scope-out.txt -ErrorAction SilentlyContinue")


def msi(who, op, what, *more):
    extra = "".join(f",'{m}'" for m in more)
    return run_as(who, f"(Start-Process msiexec.exe -ArgumentList '{op}','{what}','/qn','/norestart'{extra} -Wait -PassThru).ExitCode").split()[-1:]


def where():
    """Which of the three places holds a copy, by the files."""
    out = run_as("SYSTEM", "foreach ($p in 'C:\\Program Files','C:\\Users\\lab\\AppData\\Local\\Programs',"
                 "'C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Programs') "
                 "{ $f = \"$p\\MyDMScopeTest\\readme.txt\"; if (Test-Path $f) { \"$p=\" + (Get-Content $f) } }")
    names = {"C:\\Program Files": "everyone", "C:\\Users\\lab": "person", "C:\\Windows": "system"}
    return {n: line.rsplit(" ", 1)[1] for line in out.splitlines() for k, n in names.items() if line.startswith(k)}


def agent_run(args):
    return run_as("SYSTEM", f"$env:MDM_AGENT_SOCKET='\\\\.\\pipe\\MyDM.Agent.Scope'; & '{BIN}\\mdm-agent.exe' --dir '{DIR}' {args}")


def sync(what):
    agent_run("sync")
    r = api(f"/devices/{dev}/reports?limit=1")
    r = (r["items"] if isinstance(r, dict) else r)[0]
    s = next((s for s in r["settings"] if s["id"] == "scope-app"), {})
    print(f"  {what}: {s.get('state')} {s.get('detail') or ''}", flush=True)
    return s.get("state"), s.get("detail") or ""


def publish(base=None, kind="desktop.applications@1", **extra):
    v = api(f"/policies/{pol}/versions", {"settings": [{"type": kind, "id": "scope-app", "value": {**(base or setting), **extra}}]})["version"]
    api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": v, "priority": 10}]}, "PUT")


def desktop():
    return "lab" in vm("(Get-Process explorer -IncludeUserName -ErrorAction SilentlyContinue).UserName", timeout=60)


def restart(signed_in):
    before = vm("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.Ticks")
    if signed_in:
        pw = open(os.path.join(MAIN, ".lab", "win-lab.pass")).read().strip()
        vm(f"$p = [Console]::In.ReadLine(); Set-ItemProperty '{WL}' AutoAdminLogon '1'; Set-ItemProperty '{WL}' DefaultUserName 'lab'; "
           f"Set-ItemProperty '{WL}' DefaultPassword $p; Restart-Computer -Force", stdin=pw + "\n", timeout=60)
    else:
        vm(f"Set-ItemProperty '{WL}' AutoAdminLogon '0'; Remove-ItemProperty '{WL}' -Name DefaultPassword -ErrorAction SilentlyContinue; Restart-Computer -Force", timeout=60)
    stop_tunnel()
    time.sleep(25)
    wait("the restart", lambda: vm("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.Ticks", timeout=30) not in ("", before)
         and (not signed_in or desktop()), 8)
    time.sleep(15)
    start_tunnel()


tunnel = None


def start_tunnel():
    global tunnel
    tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", f"{DEV}:127.0.0.1:{DEV}", SSH[-1]])
    time.sleep(3)


def stop_tunnel():
    if tunnel:
        tunnel.terminate()


def scope_in_inventory(code):
    apps = api(f"/devices/{dev}/inventory")
    text = json.dumps(apps)
    i = text.lower().find(f'win:{code}'.lower())
    if i < 0:
        return "not listed"
    def find(x):
        if isinstance(x, dict):
            if str(x.get("app_key", "")).lower() == f"win:{code}".lower():
                return x
            x = list(x.values())
        if isinstance(x, list):
            return next((r for r in map(find, x) if r), None)
        return None
    return (find(apps) or {}).get("scope")


def enroll():
    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group})["token"]
    vm(f"$t = [Console]::In.ReadLine(); Set-Content -LiteralPath '{DIR}\\t.txt' -Value $t -NoNewline", stdin=token + "\n")
    out = agent_run(f"enroll --server http://127.0.0.1:{DEV} --allow-http --reenroll --token-file '{DIR}\\t.txt'")
    vm(f"Remove-Item '{DIR}\\t.txt' -ErrorAction SilentlyContinue")
    print("  ", out[-200:], flush=True)
    return api(f"/devices?device_group_id={group}&hide_retired=true")["items"][0]["id"]


def upload(v):
    return api("/apps/desktop?scope=package", open(os.path.join(msis, f"scope-{v}.msi"), "rb").read(), ctype="application/octet-stream")["setting"]


def by_hand(person):
    """No copy MyDM knows of: everything gone, the agent's memory too, then 2.0.0 for everyone by hand."""
    for c in CODE.values():
        msi("lab", "/x", c)
        msi("SYSTEM", "/x", c)
    vm(f"Remove-Item -Recurse -Force '{DIR}'; New-Item -ItemType Directory -Force '{DIR}' | Out-Null")
    msi("SYSTEM", "/i", r"C:\Users\Public\scope\scope-2.0.0.msi", "ALLUSERS=1")
    if person:
        msi("lab", "/i", r"C:\Users\Public\scope\scope-1.0.0.msi")
    want = {"everyone": "2.0.0", **({"person": "1.0.0"} if person else {})}
    ok(where() == want, f"installed by hand: {where()}")
    return want


def manual_copies():
    global dev
    three, four = upload("3.0.0"), upload("4.0.0")
    there = by_hand(person=True)
    publish(three, leave_manual_copies=True, remove_user_copies=True)
    dev = enroll()
    state, detail = sync("by hand, option on")
    ok(state == "compliant" and "left alone" in detail and "2.0.0 wasn't installed by MyDM (the policy has 3.0.0)" in detail, "it says what it left alone")
    ok(where() == there, f"both copies stay, though people's own copies are to be removed: {where()}")
    sync("next round")
    ok(where() == there, "and in the next round")
    publish(three, leave_manual_copies=False, remove_user_copies=True)
    sync("option off")
    ok(where().get("everyone") == "3.0.0", f"without the option it is taken over: {where()}")
    sync("next round")
    ok(where() == {"everyone": "3.0.0"}, f"and the person's older copy is removed: {where()}")
    publish(three, leave_manual_copies=True, remove_user_copies=True)
    msi("lab", "/i", r"C:\Users\Public\scope\scope-1.0.0.msi")
    sync("MyDM's copy, option on")
    ok(where() == {"everyone": "3.0.0", "person": "1.0.0"}, f"with the option a person's own copy stays beside MyDM's: {where()}")
    publish(four, leave_manual_copies=True)
    sync("new version, option on")
    ok(where() == {"everyone": "4.0.0", "person": "1.0.0"}, f"a copy MyDM installed still gets the new version: {where()}")

    there = by_hand(person=False)
    up = {k: v for k, v in three.items() if k not in ("action", "uninstall_on_removal")}
    up["detect"] = {"display_names": ["MyDM Scope Test"], "match": "prefix"}
    publish(up, "desktop.app_upgrade@1", leave_manual_copies=True)
    dev = enroll()
    state, detail = sync("upgrade only, option on")
    ok(state == "compliant" and "left alone" in detail and where() == there, f"upgrade only: the copy stays: {where()}")
    publish(up, "desktop.app_upgrade@1", leave_manual_copies=False)
    sync("upgrade only, option off")
    ok(where() == {"everyone": "3.0.0"}, f"upgrade only, without the option: upgraded: {where()}")


start_tunnel()
try:
    stamp = time.strftime("%d %H:%M:%S")
    group = api("/device-groups", {"name": f"Scope {stamp}"})["id"]
    pol = api("/policies", {"name": f"Scope {stamp}"})["id"]
    up = api("/apps/desktop?scope=package", open(os.path.join(msis, "scope-2.0.0.msi"), "rb").read(), ctype="application/octet-stream")
    setting = up["setting"]
    print("  setting:", json.dumps(setting), flush=True)
    vm(f"New-Item -ItemType Directory -Force '{DIR}','{BIN}','C:\\Users\\Public\\scope' | Out-Null")
    subprocess.run([GIT + r"\scp.exe", "-q", *OPTS, agent, *[os.path.join(msis, f"scope-{v}.msi") for v in CODE], f"lab@{ip}:C:/Users/Public/scope/"], check=True)
    vm(f"Copy-Item -Force C:\\Users\\Public\\scope\\mdm-agent.exe '{BIN}\\mdm-agent.exe'")
    ok(where() == {}, "no copy on the VM before")

    msi("SYSTEM", "/i", r"C:\Users\Public\scope\scope-2.0.0.msi")
    ok(where() == {"system": "2.0.0"}, f"an MSI built for one person lands in SYSTEM's profile: {where()}")
    dev = enroll()
    ok(scope_in_inventory(CODE["2.0.0"]) == "system", f"the inventory says so: {scope_in_inventory(CODE['2.0.0'])}")
    publish()
    state, _ = sync("policy, as the package is built")
    ok(state in ("applied", "compliant") and where() == {"everyone": "2.0.0"}, f"now it is there for everyone, and only there: {where()}")
    ok(sync("next round") == ("compliant", ""), "the next round changes nothing")

    restart(True)
    ok(desktop(), "the lab user is signed in on the screen")
    print("  person's install:", msi("lab", "/i", r"C:\Users\Public\scope\scope-1.0.0.msi"), flush=True)
    ok(where() == {"everyone": "2.0.0", "person": "1.0.0"}, f"the person has an older copy of their own: {where()}")
    state, detail = sync("option off")
    ok(state == "compliant" and "1 person's own copy is there too" in detail and "person" in where(), "it is mentioned and stays")
    dev = enroll()
    ok(scope_in_inventory(CODE["1.0.0"]) == "user" and scope_in_inventory(CODE["2.0.0"]) is None, "the inventory tells the two apart")

    publish(remove_user_copies=True)
    state, detail = sync("option on")
    ok(state == "applied" and "removed 1 person's own copy" in detail and where() == {"everyone": "2.0.0"}, f"the person's copy is gone, the other stays: {where()}")

    msi("lab", "/i", r"C:\Users\Public\scope\scope-1.0.0.msi")
    restart(False)
    state, detail = sync("signed out")
    ok(state == "compliant" and "once they sign in" in detail and "person" in where(), "signed out: it waits")
    restart(True)
    state, detail = sync("signed in again")
    ok("removed" in detail and where() == {"everyone": "2.0.0"}, "signed in again: gone at the next round")

    msi("lab", "/i", r"C:\Users\Public\scope\scope-3.0.0.msi")
    state, detail = sync("newer copy")
    ok(state == "compliant" and "newer and stays" in detail and where().get("person") == "3.0.0", f"a newer copy stays: {where()}")

    print("== copies installed by hand", flush=True)
    manual_copies()
except Exception as e:  # noqa: BLE001
    ok(False, f"the run stopped: {type(e).__name__}: {e}")
finally:
    try:
        for v, c in CODE.items():
            msi("lab", "/x", c)
            msi("SYSTEM", "/x", c)
        print("  left:", where(), flush=True)
        vm(f"Set-ItemProperty '{WL}' AutoAdminLogon '0'; Remove-ItemProperty '{WL}' -Name DefaultPassword -ErrorAction SilentlyContinue; "
           f"Remove-Item -Recurse -Force '{DIR}','{BIN}','C:\\Users\\Public\\scope' -ErrorAction SilentlyContinue")
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    stop_tunnel()
    print(f"{passed} passed, {failed} failed", flush=True)
sys.exit(1 if failed else 0)
