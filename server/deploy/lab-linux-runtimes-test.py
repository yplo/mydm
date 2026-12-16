# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the .NET runtime template on the Ubuntu 24.04 VM (docs/design/runtime-templates.md),
against the branch test server of `lab.sh up runtimes`.

    python server/deploy/lab-linux-runtimes-test.py <vm ip> <static linux agent> [--keep]

Adds the Ubuntu 24.04 feeds from their presets and applies the application template ".NET runtimes
(latest)" (.NET 10 only, Linux only) to a group, without quarantine. Staging converts the apt package
and its package set, and MyDM puts them into the group's template policy as `desktop.runtime@1`
settings. A second agent copy (with its own state folder and socket) enrolls through an SSH reverse
tunnel. Checks that the VM has no .NET 10 before, that one round installs it and reports the settings
for other distributions unsupported, that `dotnet --list-runtimes` lists it, that the next round
changes nothing, and that dropping the policy leaves it in place. Prints PASS / FAIL lines and a
total, and always purges the packages the run added (unless --keep) and removes the agent copy.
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
LAB = os.path.join(ROOT, ".lab-runtimes")
API = "http://127.0.0.1:19580"
DEV_PORT = 19581
DIR = "/var/lib/mdm-runtimes"
BIN = "/opt/mdm-runtimes/mdm-agent"
SOCK = "/run/mdm-runtimes.sock"
PKG = "dotnet-runtime-10.0"
GROUP = time.strftime("runtimes linux %H%M%S")  # a new group per run: the last step drops its policies

ip, agent = sys.argv[1], sys.argv[2]
keep = "--keep" in sys.argv
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
SSH = ["ssh", *OPTS, "-o", "ServerAliveInterval=15", f"lab@{ip}"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what, flush=True)
    else:
        failed += 1
        print("FAIL:", what, flush=True)
    return bool(cond)


def vm(cmd, timeout=1800, stdin=None):
    r = subprocess.run(SSH + [cmd], input=stdin, capture_output=True, text=True, timeout=timeout,
                       encoding="utf-8", errors="replace")
    return r.returncode, (r.stdout + r.stderr).strip()


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


def wait(what, check, minutes=10, every=15):
    end = time.time() + minutes * 60
    while time.time() < end:
        try:
            v = check()
        except Exception as e:  # noqa: BLE001
            print("  (", what, ":", e, ")", flush=True)
            v = None
        if v:
            return v
        time.sleep(every)
    print("  (timed out waiting for", what + ")", flush=True)
    return None


def feed(pid):
    p = next(p for p in api("/app-feeds/presets") if p["id"] == pid)
    return next((f for f in api("/app-feeds") if f["name"] == p["name"]), None) \
        or api("/app-feeds", {"name": p["name"], "kind": p["kind"], "url": p["url"], "options": p.get("options") or {}})


def packages():
    return set(vm("dpkg-query -W -f='${db:Status-Status} ${Package}\\n' | awk '$1==\"installed\"{print $2}'")[1].split())


def has(pkg):
    return pkg in packages()


def sync():
    return vm(f"sudo MDM_AGENT_SOCKET={SOCK} {BIN} --dir {DIR} sync 2>&1")[1]


def runtime_lines(out):
    return [line.strip() for line in out.splitlines() if "runtime" in line.lower()]


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", f"{DEV_PORT}:127.0.0.1:{DEV_PORT}", f"lab@{ip}"])
before = set()
try:
    time.sleep(3)
    print("  ", vm("grep PRETTY_NAME /etc/os-release")[1], flush=True)
    before = packages()
    ok(PKG not in before, f"the VM has no {PKG}")

    for pid in ("ubuntu-24.04-updates", "ubuntu-24.04"):
        feed(pid)
    group = next((g for g in api("/device-groups") if g["name"] == GROUP), None) or api("/device-groups", {"name": GROUP})
    body = {"group_id": group["id"], "apps": ["dotnet-10"], "platforms": ["linux"], "quarantine_days": 0, "min_watch_hours": 0}
    print("   preview:", json.dumps(api("/app-templates/dotnet/apply", dict(body, dry_run=True))["outcomes"]), flush=True)
    applied = api("/app-templates/dotnet/apply", body)
    print("   applied:", json.dumps(applied["outcomes"]), flush=True)
    if not ok(applied.get("policy_id"), "the template made its policy"):
        raise SystemExit

    def runtime_settings():
        vers = [v["version"] for v in api(f"/policies/{applied['policy_id']}")["versions"]]
        if not vers:
            return None
        pv = api(f"/policies/{applied['policy_id']}/versions/{max(vers)}")
        found = {s.get("id"): s["value"] for s in pv["policy"]["settings"] if s["type"] == "desktop.runtime@1"}
        return found if any("ubuntu-24.04" in k for k in found) else None
    settings = wait("staging to convert .NET 10 for Ubuntu 24.04", runtime_settings, minutes=90, every=30)
    if not ok(settings, f"the policy carries the runtime: {sorted(settings or {})}"):
        raise SystemExit
    for sid, v in sorted(settings.items()):
        sets = (v.get("mdm") or {}).get("package_sets") or []
        print(f"   {sid}: {v['runtime']} {v['arch']} {v.get('version')} os={json.dumps(v.get('os'))} "
              f"set={[ (s['release'], len(s['packages'])) for s in sets]}", flush=True)

    subprocess.run(["scp", "-q", *OPTS, agent, f"lab@{ip}:/tmp/mdm-agent-runtimes"], check=True)
    vm(f"sudo install -D -m 0755 /tmp/mdm-agent-runtimes {BIN} && rm /tmp/mdm-agent-runtimes && sudo mkdir -p {DIR}")
    token = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group["id"]})["token"]
    rc, out = vm(f"sudo MDM_AGENT_SOCKET={SOCK} {BIN} --dir {DIR} enroll --server http://127.0.0.1:{DEV_PORT} "
                 "--token-file /dev/stdin --allow-http 2>&1 | tail -2", stdin=token)
    print("  ", out[-300:], flush=True)
    dev = next((d["id"] for d in api(f"/devices?device_group_id={group['id']}")["items"]), None)
    if not ok(dev, "the second agent enrolled"):
        raise SystemExit

    t0 = time.time()
    out = sync()
    lines = runtime_lines(out)
    print("   " + "\n   ".join(lines)[:3000], flush=True)
    print(f"   round took {int(time.time() - t0)} s", flush=True)
    ok(has(PKG), f"{PKG} is installed")
    lst = vm("dotnet --list-runtimes 2>&1")[1]
    ok("Microsoft.NETCore.App 10." in lst, f"dotnet --list-runtimes lists it: {lst.splitlines()[-1:]}")
    # Only the Ubuntu 24.04 feeds are added: the other distributions' runtimes are left out of the
    # policy (no_feed), never sent to the device.
    ok(applied["outcomes"].get("no_feed") == 3 and len(settings) == 1,
       "the runtimes for other distributions stay out of the policy (no feed)")
    ok(not any("failed" in line.lower() for line in lines), "no runtime failed")

    after = packages()
    out = sync()
    lines = runtime_lines(out)
    ok(lines and not any("applied" in line.lower() or "failed" in line.lower() for line in lines)
       and packages() == after, "the next round changes nothing")

    api(f"/device-groups/{group['id']}/policies", {"assignments": []}, "PUT")
    sync()
    ok(has(PKG), "dropping the policy leaves the runtime in place")
finally:
    try:
        vm(f"sudo pkill -f '^{BIN}'; sudo rm -rf {DIR} /opt/mdm-runtimes {SOCK}")  # ^: not this shell
        if not keep and before:
            added = sorted(packages() - before)
            if added:
                print("   purging", " ".join(added), flush=True)
                vm("sudo DEBIAN_FRONTEND=noninteractive apt-get purge -y -q " + " ".join(added))
        print("  left after cleanup:", PKG if has(PKG) else "-", flush=True)
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
