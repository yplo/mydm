# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: a yum/dnf repository feed end to end on a Rocky VM (PLAN.md, "Upstream updates", rpm
sources), against the branch test server of lab-rpm-run.sh.

    python server/deploy/lab-linux-rpm-test.py <vm ip> <linux agent binary> [package]

Adds EPEL 9 from its preset (the package list is unsigned, so each package's own signature is
checked), waits for staging to read it, tracks a package the VM doesn't have (default `htop`),
checks that staging downloaded it with no review notes, approves it, and puts it in a policy as a
required app. A second agent copy on the VM (its own state directory, through an SSH reverse
tunnel to 127.0.0.1:18981) installs it with dnf, which pulls its dependencies from the VM's own
repositories; dropping the setting removes it again. Prints PASS / FAIL lines and a total, and
always removes the agent copy, its files and the package.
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
LAB = os.path.join(ROOT, ".lab-rpm")
API = "http://127.0.0.1:18980"
DIR = "/var/lib/mdm-rpm"
BIN = "/opt/mdm-rpm/mdm-agent"

ip, agent = sys.argv[1], sys.argv[2]
PKG = sys.argv[3] if len(sys.argv) > 3 else "htop"
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "-o", "LogLevel=ERROR",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", f"lab@{ip}"]
A = f"sudo {BIN} --dir {DIR}"
passed = failed = 0


def ok(cond, what):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what, flush=True)
    else:
        failed += 1
        print("FAIL:", what, flush=True)


def vm(cmd, timeout=900):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
    return (r.stdout.strip() or r.stderr.strip())


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


def wait(what, check, minutes=5, every=10):
    end = time.time() + minutes * 60
    while time.time() < end:
        v = check()
        if v:
            return v
        time.sleep(every)
    print("  (timed out waiting for", what + ")", flush=True)
    return None


def assign(group, pol, settings):
    r = api(f"/policies/{pol}/versions", {"settings": settings})
    api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": r["version"], "priority": 10}]}, "PUT")


def installed():
    return vm(f"rpm -q {PKG} >/dev/null 2>&1 && echo yes || echo no") == "yes"


ok(not installed(), f"{PKG} is not installed on the VM before the test")
ok("epel" not in vm("dnf repolist 2>/dev/null"), "the VM has no EPEL repository of its own")

# The feed, from the EPEL 9 preset.
preset = next(p for p in api("/app-feeds/presets") if p["id"] == "epel-9")
ok(preset["options"].get("package_signatures") is True and preset["options"].get("signed_by"),
   "the EPEL 9 preset checks package signatures with EPEL's key")
feed = next((f for f in api("/app-feeds") if f["name"] == preset["name"]), None) \
    or api("/app-feeds", {"name": preset["name"], "kind": "rpm", "url": preset["url"], "options": preset["options"]})
api(f"/app-feeds/{feed['id']}/refresh", {})


def index():
    p = api(f"/app-feeds/{feed['id']}/packages?q={PKG}")
    return p if (p.get("index") or {}).get("packages") else None


page = wait("the EPEL index", index, minutes=10, every=15)
ok(page is not None, "staging read EPEL 9's package list")
if page:
    print(f"  {page['index']['packages']} packages, signed list: {page['index']['signed']}", flush=True)
    ok(any(p["id"] == PKG for p in page["packages"]), f"searching for {PKG} finds it")

# Track it; staging downloads it and checks its own signature.
api("/app-updates/sources/import", {"packages": [{"feed_id": feed["id"], "package_id": PKG, "name": PKG}],
                                    "track": {"approval": "manual"}})
src_id = next(s["id"] for s in api("/app-updates/sources") if s["feed_id"] == feed["id"] and s["package_id"] == PKG)


def converted():
    s = api(f"/app-updates/sources/{src_id}")
    return next((v for v in s["versions"] if v.get("setting")), None)


ver = wait("the converted package", converted, minutes=10, every=15)
ok(ver is not None, "staging downloaded and converted the .rpm")
if not ver:
    sys.exit(1)
print(f"  {PKG} {ver['version']}: review {ver['review']}, status {ver['status']}", flush=True)
ok(ver["review"] == [], "its package signature checked out: no review notes")
ok(ver["setting"]["format"] == "rpm" and ver["setting"].get("package_name") == PKG, "it becomes an rpm application setting")
api(f"/app-updates/sources/{src_id}/versions/{ver['version']}/approve", {"reason": "lab run"})

tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "18981:127.0.0.1:18981", f"lab@{ip}"])
try:
    time.sleep(3)
    subprocess.run(["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR",
                    "-o", "UserKnownHostsFile=/dev/null", agent, f"lab@{ip}:/tmp/mdm-agent-rpm"], check=True)
    vm(f"sudo mkdir -p /opt/mdm-rpm && sudo install -m 0755 /tmp/mdm-agent-rpm {BIN} && rm -f /tmp/mdm-agent-rpm")
    group = next((g for g in api("/device-groups") if g["name"] == "rpm lab"), None) or api("/device-groups", {"name": "rpm lab"})
    token = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group["id"]})["token"]
    print("  ", vm(f"{A} enroll --server http://127.0.0.1:18981 --token {token} --allow-http 2>&1 | tail -1"), flush=True)
    pol = next((p for p in api("/policies") if p["name"] == "rpm lab"), None) or api("/policies", {"name": "rpm lab"})
    value = dict(ver["setting"], action="install", uninstall_on_removal=True)
    assign(group["id"], pol["id"], [{"type": "desktop.applications@1", "value": value}])
    out = vm(f"{A} sync 2>&1 | tail -3")
    print("  ", out, flush=True)
    ok(installed(), f"the agent installed {PKG} with dnf")
    print("  ", vm(f"rpm -q {PKG} --qf '%{{NAME}} %{{VERSION}}-%{{RELEASE}} %{{ARCH}}, signed: %{{SIGPGP:pgpsig}}%{{RSAHEADER:pgpsig}}\\n'"), flush=True)
    print("  ", vm(f"sudo dnf history list {PKG} 2>/dev/null | head -3"), flush=True)
    ok(vm(f"{PKG} --version 2>&1 | head -1") != "", f"{PKG} runs")
    out = vm(f"{A} sync 2>&1 | grep 'desktop.applications'")
    print("  ", out, flush=True)
    ok("Compliant" in out, "the next round finds the setting compliant")

    # Drift: removed by hand, put back at the next round.
    vm(f"sudo dnf remove -y -q {PKG}")
    vm(f"{A} sync >/dev/null 2>&1")
    ok(installed(), f"{PKG} removed by hand is put back")

    if os.environ.get("KEEP") == "1":
        # Screenshots: leave the app installed and reported; run again without KEEP to clean up.
        print("KEEP=1: left installed; the agent copy stays in", DIR, flush=True)
        sys.exit(0)

    # Dropped from the policy: removed again.
    assign(group["id"], pol["id"], [])
    vm(f"{A} sync >/dev/null 2>&1")
    ok(not installed(), f"dropping the setting removes {PKG}")
finally:
    try:
        if os.environ.get("KEEP") != "1":
            vm(f"sudo rm -rf {DIR} /opt/mdm-rpm; "
           f"rpm -q {PKG} >/dev/null 2>&1 && sudo dnf remove -y -q {PKG}; true")
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed")
