# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: copies of an app that MyDM didn't install stay where the setting says so
(docs/design/leave-manual-copies.md), against the branch test server of `lab.sh up manual-copies`.

    python server/deploy/lab-win-manual-copies-test.py <vm ip> <mdm-agent.exe> <folder of lab-scope-packages-build.sh>

A second agent copy runs its rounds as SYSTEM, like the service, through an SSH reverse tunnel. The
test MSI is installed by hand for everyone in an older version, with another product code than the
policy's. It stays with `leave_manual_copies` and is updated without; then it is MyDM's own and
follows the policy with the setting on too. Prints PASS / FAIL lines and a total, and cleans up.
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
API, DEV = "http://127.0.0.1:24660", 24661
ip, agent, msis = sys.argv[1:4]
admin = open(os.path.join(ROOT, ".lab-manual-copies", "admin.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
GIT = r"C:\Program Files\Git\usr\bin"
SSH = [GIT + r"\ssh.exe", *OPTS, "-o", "ServerAliveInterval=15", f"lab@{ip}"]
DIR, BIN = r"C:\ProgramData\MDM-manual", r"C:\Program Files\MDM-manual"
CODE = {v: open(os.path.join(msis, f"scope-{v}.txt")).read().strip() for v in ("1.0.0", "2.0.0", "3.0.0")}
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
    enc = base64.b64encode(f"& {{ {cmd} }} *>&1 | Out-String -Width 400 | Set-Content -Encoding utf8 C:\\Users\\Public\\manual-out.txt".encode("utf-16-le")).decode()
    p = "-UserId SYSTEM -RunLevel Highest" if who == "SYSTEM" else "-UserId lab -LogonType Interactive -RunLevel Limited"
    return vm("Remove-Item C:\\Users\\Public\\manual-out.txt -ErrorAction SilentlyContinue; "
              f"Register-ScheduledTask -Force -TaskName MyDMManual -Principal (New-ScheduledTaskPrincipal {p}) "
              f"-Action (New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -EncodedCommand {enc}') | Out-Null; "
              "Start-ScheduledTask MyDMManual; do { Start-Sleep 1 } while ((Get-ScheduledTask MyDMManual).State -eq 'Running'); "
              "Get-Content C:\\Users\\Public\\manual-out.txt -ErrorAction SilentlyContinue; Unregister-ScheduledTask MyDMManual -Confirm:$false; "
              "Remove-Item C:\\Users\\Public\\manual-out.txt -ErrorAction SilentlyContinue")


def msi(op, what):
    return run_as("SYSTEM", f"(Start-Process msiexec.exe -ArgumentList '{op}','{what}','ALLUSERS=1','/qn','/norestart' -Wait -PassThru).ExitCode").split()[-1:]


def where():
    """Which of the three places holds a copy, by the files."""
    out = run_as("SYSTEM", "foreach ($p in 'C:\\Program Files','C:\\Users\\lab\\AppData\\Local\\Programs',"
                 "'C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Programs') "
                 "{ $f = \"$p\\MyDMScopeTest\\readme.txt\"; if (Test-Path $f) { \"$p=\" + (Get-Content $f) } }")
    names = {"C:\\Program Files": "everyone", "C:\\Users\\lab": "person", "C:\\Windows": "system"}
    return {n: line.rsplit(" ", 1)[1] for line in out.splitlines() for k, n in names.items() if line.startswith(k)}


def agent_run(args):
    return run_as("SYSTEM", f"$env:MDM_AGENT_SOCKET='\\\\.\\pipe\\MyDM.Agent.Manual'; & '{BIN}\\mdm-agent.exe' --dir '{DIR}' {args}")


def sync(what):
    agent_run("sync")
    r = api(f"/devices/{dev}/reports?limit=1")
    r = (r["items"] if isinstance(r, dict) else r)[0]
    s = next((s for s in r["settings"] if s["id"] == "manual-app"), {})
    print(f"  {what}: {s.get('state')} {s.get('detail') or ''}", flush=True)
    return s.get("state"), s.get("detail") or ""


def publish(**extra):
    v = api(f"/policies/{pol}/versions", {"settings": [{"type": "desktop.applications@1", "id": "manual-app", "value": {**setting, **extra}}]})["version"]
    api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": v, "priority": 10}]}, "PUT")


tunnel = None


def start_tunnel():
    global tunnel
    tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", f"{DEV}:127.0.0.1:{DEV}", SSH[-1]])
    time.sleep(3)


def stop_tunnel():
    if tunnel:
        tunnel.terminate()


def enroll():
    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group})["token"]
    vm(f"$t = [Console]::In.ReadLine(); Set-Content -LiteralPath '{DIR}\\t.txt' -Value $t -NoNewline", stdin=token + "\n")
    out = agent_run(f"enroll --server http://127.0.0.1:{DEV} --allow-http --reenroll --token-file '{DIR}\\t.txt'")
    vm(f"Remove-Item '{DIR}\\t.txt' -ErrorAction SilentlyContinue")
    print("  ", out[-200:], flush=True)
    return api(f"/devices?device_group_id={group}&hide_retired=true")["items"][0]["id"]


start_tunnel()
try:
    stamp = time.strftime("%d %H:%M:%S")
    group = api("/device-groups", {"name": f"Manual {stamp}"})["id"]
    pol = api("/policies", {"name": f"Manual {stamp}"})["id"]
    up = api("/apps/desktop?scope=package", open(os.path.join(msis, "scope-2.0.0.msi"), "rb").read(), ctype="application/octet-stream")
    setting = up["setting"]
    print("  setting:", json.dumps(setting), flush=True)
    vm(f"New-Item -ItemType Directory -Force '{DIR}','{BIN}','C:\\Users\\Public\\manual' | Out-Null")
    subprocess.run([GIT + r"\scp.exe", "-q", *OPTS, agent, *[os.path.join(msis, f"scope-{v}.msi") for v in CODE], f"lab@{ip}:C:/Users/Public/manual/"], check=True)
    vm(f"Copy-Item -Force C:\\Users\\Public\\manual\\mdm-agent.exe '{BIN}\\mdm-agent.exe'")
    ok(where() == {}, "no copy on the VM before")

    print("  by hand:", msi("/i", r"C:\Users\Public\manual\scope-1.0.0.msi"), flush=True)
    ok(where() == {"everyone": "1.0.0"}, f"an older copy is there for everyone, installed by hand: {where()}")
    dev = enroll()
    publish(leave_manual_copies=True)
    for round_ in ("first round", "next round"):
        state, detail = sync(f"setting on, {round_}")
        ok(state == "compliant" and "1.0.0 wasn't installed by MyDM" in detail and where() == {"everyone": "1.0.0"}, f"{round_}: it stays: {where()}")

    publish()
    state, _ = sync("setting off")
    ok(state in ("applied", "compliant") and where() == {"everyone": "2.0.0"}, f"without the setting it is updated as before: {where()}")

    up = api("/apps/desktop?scope=package", open(os.path.join(msis, "scope-3.0.0.msi"), "rb").read(), ctype="application/octet-stream")
    setting = up["setting"]
    publish(leave_manual_copies=True)
    state, _ = sync("setting on, MyDM's own copy")
    ok(state in ("applied", "compliant") and where() == {"everyone": "3.0.0"}, f"MyDM's own copy follows the policy: {where()}")

    msi("/x", CODE["3.0.0"])
    state, _ = sync("setting on, app missing")
    ok(state in ("applied", "compliant") and where() == {"everyone": "3.0.0"}, f"a missing app is installed: {where()}")
except Exception as e:  # noqa: BLE001
    ok(False, f"the run stopped: {type(e).__name__}: {e}")
finally:
    try:
        for v, c in CODE.items():
            msi("/x", c)
        print("  left:", where(), flush=True)
        vm(f"Remove-Item -Recurse -Force '{DIR}','{BIN}','C:\\Users\\Public\\manual' -ErrorAction SilentlyContinue")
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    stop_tunnel()
    print(f"{passed} passed, {failed} failed", flush=True)
sys.exit(1 if failed else 0)
