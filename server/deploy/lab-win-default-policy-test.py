# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the built-in default policy per platform on a Windows VM
(docs/design/default-agent-policies.md), against the branch test server `lab.sh up defpol`.

    python server/deploy/lab-win-default-policy-test.py <vm ip> [<agent exe>]

Runs a second agent copy (the VM's installed agent unless an exe is given) with its own state
directory, through an SSH reverse tunnel to the lab's device port. Checks: the server made the four
default groups and policies; a token that names no group puts the Windows device in
"Windows (default)"; a sync applies both settings of "MyDM agent (Windows)" and reports them
compliant (the copy doesn't run as the MyDMAgent service, so the watchdog reports "nothing to
protect"); deleting the policy or the group is refused. Take a VM snapshot first and revert it
after. Prints PASS / FAIL lines and a total. Lab run on mdm-win11, 16 Dec 2026: all passed.
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-defpol")
API = "http://127.0.0.1:21140"
DEVICE_PORT = 21141
DIR = r"C:\ProgramData\MDM-defpol"
INSTALLED = r"C:\Program Files\MyDM\mydm-agent.exe"

ip = sys.argv[1]
agent = sys.argv[2] if len(sys.argv) > 2 else None
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "-o", "LogLevel=ERROR",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", f"lab@{ip}"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what, flush=True)
    else:
        failed += 1
        print("FAIL:", what, flush=True)


def vm(cmd, timeout=600):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
    return (r.stdout.strip() or r.stderr.strip())


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


A = rf'& "{DIR}\mydm-agent.exe" --dir "{DIR}"'

# 1. The server made the defaults (the setup step runs once the keys exist).
groups = {}
for _ in range(30):
    groups = {g["name"]: g for g in api("/device-groups")[1]}
    if all(f"{p} (default)" in groups for p in ("Windows", "Linux", "Android", "FreeBSD")):
        break
    time.sleep(10)
ok(all(f"{p} (default)" in groups for p in ("Windows", "Linux", "Android", "FreeBSD")), "four default groups")
pols = {p["name"]: p for p in api("/policies")[1]}
win = pols.get("MyDM agent (Windows)")
ok(win is not None and win.get("default_platform") == "windows" and win.get("latest_version") == 1,
   f"MyDM agent (Windows) published, built-in default ({win and win.get('latest_version')})")

tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", f"{DEVICE_PORT}:127.0.0.1:{DEVICE_PORT}", f"lab@{ip}"])
try:
    time.sleep(3)
    vm(f'New-Item -ItemType Directory -Force "{DIR}" | Out-Null')
    if agent:
        subprocess.run(["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR",
                        "-o", "UserKnownHostsFile=/dev/null", agent, "lab@" + ip + ":C:/Users/lab/mdm-agent-defpol.exe"], check=True)
        vm(f'Move-Item C:\\Users\\lab\\mdm-agent-defpol.exe "{DIR}\\mydm-agent.exe" -Force')
    else:
        vm(f'Copy-Item "{INSTALLED}" "{DIR}\\mydm-agent.exe" -Force')
    print("   agent:", vm(f"{A} --version"), flush=True)

    # 2. A token without a group.
    s, t = api("/enrollment-tokens", {"platform": "windows"})
    ok(s == 201 and not t.get("device_group_id"), "token without a group")
    host = vm("hostname")
    print("  ", vm(f"{A} enroll --server http://127.0.0.1:{DEVICE_PORT} --token {t['token']} --allow-http 2>&1 | Select-Object -Last 2"), flush=True)
    devs = [d for d in api("/devices?hide_retired=true")[1]["items"] if d["platform"] == "windows"]
    dev = devs[-1] if devs else {}
    ok(dev.get("device_group_id") == groups["Windows (default)"]["id"], f"enrolled into Windows (default) ({dev.get('device_group_id')})")

    # 3. A sync brings the default policy: both settings applied and compliant.
    out = vm(f'{A} sync *> "{DIR}\\sync.log"; "rc=$LASTEXITCODE"; Get-Content "{DIR}\\sync.log"')
    print("  ", out, flush=True)
    ok("mdm.agent_ui@1 [default-agent-ui]: Compliant" in out, "agent UI setting applied")
    ok("mdm.agent_protection@1 [default-agent-watchdog]: Compliant" in out, "watchdog setting applied")
    s, d = api(f"/devices/{dev.get('id')}")
    print("   device policy:", json.dumps(d.get("merged_policy_sha256") if isinstance(d, dict) else d)[:80], flush=True)

    # 4. Not deletable.
    s, _ = api(f"/policies/{win['id']}", method="DELETE")
    ok(s == 409, f"deleting MyDM agent (Windows) refused ({s})")
    s, _ = api(f"/device-groups/{groups['Windows (default)']['id']}", method="DELETE")
    ok(s == 409, f"deleting Windows (default) refused ({s})")
finally:
    vm(f'Remove-Item -Recurse -Force "{DIR}" -ErrorAction SilentlyContinue')
    tunnel.terminate()

print(f"{passed} passed, {failed} failed", flush=True)
sys.exit(1 if failed else 0)
