# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: install plans on a Linux VM (docs/contracts/v1.md §38), against the branch test
server of lab-plans-run.sh.

    python server/deploy/lab-linux-plans-test.py <vm ip> <linux agent binary> <test package dir>

Runs a second agent copy (this branch's static build) with its own state directory, through an
SSH reverse tunnel to 127.0.0.1:18801, one `sync` at a time. The test packages are
mydm-lab-app 1.0.0 and 1.1.0 (.rpm, from lab-test-packages.sh). Steps: under `require` the
policy's 1.0.0 is approved by the server and installed; the policy moves to 1.1.0, whose tracked
app's rollout is halted (rows written into the lab database, as the app-update engine would):
held, reported pending with the reason, 1.0.0 stays, also when the agent enforces offline; under
`prefer` the server's answer still holds it online, and offline it is installed. The device's
last plan is read back through `GET /api/v1/devices/{id}/install-plan`. Prints PASS / FAIL lines
and a total, and always removes the package and the agent copy.
"""
import json
import os
import subprocess
import sys
import time
import urllib.request
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-plans")
API = "http://127.0.0.1:18800"
DB = "mdm_plans_lab"
DIR = "/var/lib/mdm-plans"
BIN = "/opt/mdm-plans/mdm-agent"
TENANT = "00000000-0000-0000-0000-000000000001"

ip, agent, pkgs = sys.argv[1], sys.argv[2], sys.argv[3]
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


def vm(cmd, timeout=600, stdin=None):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout, input=stdin)
    return (r.stdout.strip() or r.stderr.strip())


def api(path, body=None, method=None, raw=None, ctype="application/json"):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if data is not None else "GET"),
                                 data=data, headers={"Authorization": f"Bearer {admin}", "Content-Type": ctype})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


def sql(q):
    for cmd in (["podman", "exec", "mdm-db", "psql", "-U", "mdm", "-d", DB, "-tAc", q],
                ["wsl", "-d", "podman-machine-default", "-u", "root", "--", "podman", "exec", "mdm-db", "psql", "-U", "mdm",
                 "-d", DB, "-tAc", q]):
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode == 0:
            return r.stdout.strip()
    raise RuntimeError(f"psql failed: {r.stderr}")


A = f"sudo {BIN} --dir {DIR}"


def sync():
    return vm(f"{A} sync > /tmp/plans-sync.log 2>&1; echo rc=$?; cat /tmp/plans-sync.log")


def line(out, sid="labapp"):
    return next((ln for ln in out.splitlines() if f"[{sid}]" in ln), "")


def installed():
    return vm("rpm -q --qf '%{VERSION}' mydm-lab-app 2>/dev/null || echo none")


tunnel = None


def tunnel_up():
    global tunnel
    tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "18801:127.0.0.1:18801", f"lab@{ip}"])
    time.sleep(3)


def tunnel_down():
    global tunnel
    if tunnel:
        tunnel.terminate()
        tunnel.wait()
        tunnel = None
        time.sleep(2)


def app(version, sha):
    return {"type": "desktop.applications@1", "id": "labapp", "value": {
        "name": "mydm-lab-app", "action": "install", "format": "rpm", "package_name": "mydm-lab-app",
        "version": version, "mdm": {"sha256": sha}}}


def assign(group, pol, settings):
    r = api(f"/policies/{pol}/versions", {"settings": settings})
    api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": r["version"], "priority": 10}]}, "PUT")


tunnel_up()
try:
    subprocess.run(["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR",
                    "-o", "UserKnownHostsFile=/dev/null", agent, f"lab@{ip}:/tmp/mdm-agent-plans"], check=True)
    vm(f"sudo mkdir -p /opt/mdm-plans && sudo install -m 0755 /tmp/mdm-agent-plans {BIN} && rm -f /tmp/mdm-agent-plans; "
       "sudo rpm -e mydm-lab-app 2>/dev/null; true")
    api("/settings", {"values": {"install_plans.max_per_device_hour": 120}}, "PATCH")
    shas = {}
    for v in ("1.0.0", "1.1.0"):
        raw = open(os.path.join(pkgs, f"mydm-lab-app-{v}-1.noarch.rpm"), "rb").read()
        shas[v] = api("/content", raw=raw, ctype="application/x-rpm")["sha256"]
    group = next((g for g in api("/device-groups") if g["name"] == "Plans lab"), None) \
        or api("/device-groups", {"name": "Plans lab"})
    token = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group["id"]})["token"]
    # The token goes in a root-only file, never on the command line (AGENTS.md).
    vm("sudo sh -c 'umask 077; cat > /root/plans-token'", stdin=token + chr(10))
    print("  ", vm(f"{A} enroll --server http://127.0.0.1:18801 --token-file /root/plans-token --allow-http 2>&1 | tail -2; "
                   "sudo rm -f /root/plans-token"), flush=True)
    dev = next(d["id"] for d in api("/devices?hide_retired=true")["items"] if d["platform"] == "linux")
    pol = next((p for p in api("/policies") if p["name"] == "Plans lab"), None) or api("/policies", {"name": "Plans lab"})
    require = {"type": "mdm.install_plan@1", "value": {"mode": "require", "approval_hours": 2}}
    prefer = {"type": "mdm.install_plan@1", "value": {"mode": "prefer", "approval_hours": 2}}

    # 1. require: the server approves 1.0.0 (uploaded by hand, named by the policy); installed.
    assign(group["id"], pol["id"], [app("1.0.0", shas["1.0.0"]), require])
    out = sync()
    print("  ", line(out), flush=True)
    ok(installed() == "1.0.0", f"require: the approved version is installed ({installed()})")
    out = sync()
    ok("Compliant" in line(out), f"and reported compliant ({line(out)})")
    plan = api(f"/devices/{dev}/install-plan")
    ok(plan and any(i["version"] == "1.0.0" for i in plan["approved"]), "the server kept the plan with 1.0.0 approved")

    # 2. 1.1.0 is a tracked version whose rollout is halted: held, pending, 1.0.0 stays.
    app_id, feed_id, source_id = (str(uuid.uuid4()) for _ in range(3))
    sql(f"INSERT INTO apps (id, tenant_id, platform, identifier, name, created_by) "
        f"VALUES ('{app_id}', '{TENANT}', 'linux', 'mydm-lab-app', 'mydm-lab-app', 'lab')")
    sql(f"INSERT INTO app_feeds (id, tenant_id, name, kind, url, created_by) "
        f"VALUES ('{feed_id}', '{TENANT}', 'Plans lab', 'rpm', 'https://example.org/repo', 'lab')")
    sql(f"INSERT INTO app_sources (id, tenant_id, feed_id, package_id, app_id, created_by, halted_at) "
        f"VALUES ('{source_id}', '{TENANT}', '{feed_id}', 'mydm-lab-app', '{app_id}', 'lab', now())")
    sql(f"INSERT INTO app_upstream_versions (tenant_id, source_id, version, status, sha256) "
        f"VALUES ('{TENANT}', '{source_id}', '1.1.0', 'approved', '{shas['1.1.0']}')")
    assign(group["id"], pol["id"], [app("1.1.0", shas["1.1.0"]), require])
    out = sync()
    ln = line(out)
    print("  ", ln, flush=True)
    ok("Pending" in ln and "halted" in ln.lower(), "require: the halted version is held and reported pending with the reason")
    ok(installed() == "1.0.0", f"the installed version stays ({installed()})")
    plan = api(f"/devices/{dev}/install-plan")
    ok(plan and any(h["reason"] == "rollout_halted" for h in plan["held"]), "the device page's plan shows rollout_halted")

    # 3. Offline, require: still held.
    tunnel_down()
    out = sync()
    ln = line(out)
    ok("enforcing the held policy offline" in out and "Pending" in ln, f"offline under require: held ({ln})")
    ok(installed() == "1.0.0", "offline under require: nothing new installed")
    tunnel_up()

    # 4. prefer, online: the server's answer still holds it.
    assign(group["id"], pol["id"], [app("1.1.0", shas["1.1.0"]), prefer])
    out = sync()
    ln = line(out)
    ok("Pending" in ln and installed() == "1.0.0", f"prefer online: the server's answer holds it ({ln})")

    # 5. prefer, offline: no answer, so the new version is installed.
    tunnel_down()
    out = sync()
    ok(installed() == "1.1.0", f"prefer offline: installed without an answer ({line(out)}, {installed()})")
    tunnel_up()
finally:
    try:
        tunnel_down()
        print(vm("grep -iE 'install plan|panick|error' /tmp/plans-sync.log | tail -8"), flush=True)
        vm(f"sudo rpm -e mydm-lab-app 2>/dev/null; sudo rm -rf {DIR} /opt/mdm-plans /tmp/plans-sync.log")
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    print(f"{passed} passed, {failed} failed")
