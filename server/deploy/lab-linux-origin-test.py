# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: catalog apps approved by install origin on a Linux VM (docs/design/app-provenance-tracing.md,
"As built"), against the branch test server of lab-appctl-run.sh.

    python server/deploy/lab-linux-origin-test.py <vm ip> <linux agent binary>

Runs a second agent copy beside the VM's own (own state folder and socket, SSH reverse tunnel to
127.0.0.1:18781). An empty allow list is enforced, then an app is added to the catalog: the server
approves it, publishes the list and moves the policy. The agent installs the app's unsigned .deb
and its program runs; a copy of it under the same name, and the program of a .deb installed by
hand, are refused. The device's app list names the feed and the catalog app. Without the approval
the program is refused, approved again it runs, and changed on disk it is refused. Prints PASS /
FAIL lines and a total, and always removes the copy, the packages and its files.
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
LAB = os.path.join(ROOT, ".lab-appctl")
API = "http://127.0.0.1:18780"
DIR = "/var/lib/mdm-origin"
BIN = "/opt/mdm-origin/mdm-agent"
SOCK = "/run/mdm-origin.sock"
APP, HAND = "mydm-origin-tool", "mydm-origin-hand"
COPY = f"/home/lab/Downloads/{APP}"

ip, agent = sys.argv[1], sys.argv[2]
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


def vm(cmd, timeout=600):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip() or r.stderr.strip()


def scp(src, dst):
    subprocess.run(["scp", "-q", *OPTS, src, dst], check=True)


def call(path, data=None, method=None, kind="application/json"):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if data is not None else "GET"),
                                 data=data, headers={"Authorization": f"Bearer {admin}", "Content-Type": kind})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


def api(path, body=None, method=None):
    return call(path, json.dumps(body).encode() if body is not None else None, method)


def wait(what, check, minutes=4, every=10):
    end = time.time() + minutes * 60
    while time.time() < end:
        v = check()
        if v:
            return v
        time.sleep(every)
    print("  (timed out waiting for", what + ")", flush=True)
    return None


def run(path):
    return vm(f"{path} >/dev/null 2>&1; echo rc=$?")


def refused(path):
    return run(path) == "rc=126"


def deb(name):
    """A .deb with one program of its own (a changed copy of /usr/bin/true), made on the VM."""
    vm(f"rm -rf /tmp/{name} && mkdir -p /tmp/{name}/DEBIAN /tmp/{name}/usr/bin && cp /usr/bin/true /tmp/{name}/usr/bin/{name} && "
       f"head -c 64 /dev/urandom >> /tmp/{name}/usr/bin/{name} && chmod 755 /tmp/{name}/usr/bin/{name} && "
       f"printf 'Package: {name}\\nVersion: 1.0\\nArchitecture: amd64\\nMaintainer: lab <lab@example.org>\\nDescription: lab\\n' > /tmp/{name}/DEBIAN/control && "
       f"dpkg-deb --root-owner-group -b /tmp/{name} /tmp/{name}.deb && rm -rf /tmp/{name}")


def start():
    return subprocess.Popen(SSH + [f"sudo MDM_AGENT_SOCKET={SOCK} MDM_LOG=info {BIN} --dir {DIR} run >> /tmp/origin-run.log 2>&1"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def stop():
    # The bracket keeps pkill from matching this very command line.
    vm("sudo pkill -f '[/]opt/mdm-origin/mdm-agent'; sleep 2")


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "18781:127.0.0.1:18781", f"lab@{ip}"])
run_id = str(int(time.time()))
try:
    time.sleep(3)
    scp(agent, f"lab@{ip}:/tmp/mdm-agent-origin")
    vm(f"sudo mkdir -p /opt/mdm-origin && sudo install -m 0755 /tmp/mdm-agent-origin {BIN} && rm -f /tmp/mdm-agent-origin; mkdir -p /home/lab/Downloads")
    deb(APP)
    deb(HAND)
    local = os.path.join(LAB, f"{APP}.deb")
    scp(f"lab@{ip}:/tmp/{APP}.deb", local)

    group = api("/device-groups", {"name": f"Origin {run_id}"})["id"]
    pol = api("/policies", {"name": f"Origin {run_id}"})["id"]
    lst = api("/app-lists", {"name": f"Origin {run_id}", "platform": "linux", "kind": "allow"})["id"]
    api(f"/app-lists/{lst}/publish", {})
    base = [{"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 60}},
            {"type": "desktop.app_control@1", "value": {"mode": "enforce", "list_kind": "allow", "lists": [{"id": lst}]}}]

    def assign(settings):
        v = api(f"/policies/{pol}/versions", {"settings": settings})["version"]
        api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": v, "priority": 10}]}, "PUT")

    def assigned():
        return api(f"/device-groups/{group}/policies")["assignments"][0]["version"]
    assign(base)
    token = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group})["token"]
    subprocess.run(SSH + [f"sudo {BIN} --dir {DIR} enroll --server http://127.0.0.1:18781 --token-file /dev/stdin --allow-http 2>&1 | tail -2"],
                   input=token, text=True, timeout=300)
    dev = next(d["id"] for d in api(f"/devices?device_group_id={group}")["items"])
    start()

    # Installed by hand: refused under the enforced list.
    vm(f"sudo dpkg -i /tmp/{HAND}.deb")
    ok(wait("enforcement", lambda: refused(f"/usr/bin/{HAND}")) is not None, "a program from a package installed by hand is refused")

    # Adding the app approves it and moves the policy.
    # One of the feeds a new server starts with; nothing asks it here (no staging).
    feed = next(f for f in api("/app-feeds") if f["kind"] == "apt")
    before = assigned()
    app = api("/app-updates/sources", {"feed_id": feed["id"], "package_id": APP, "name": APP, "approval": "manual"})["app_id"]
    a = api(f"/apps/{app}")
    ok(len(a["approved"]) == 1 and a["approved"][0]["published"] and assigned() > before,
       "adding the app approves it on the list and moves the policy")

    up = call("/apps/desktop", open(local, "rb").read(), kind="application/octet-stream")["setting"]
    up["mdm"]["app_id"] = app
    install = {"type": "desktop.applications@1", "value": up}
    assign(base + [install])
    ok(wait("the install", lambda: vm(f"test -x /usr/bin/{APP} && echo yes") == "yes") is not None, "the agent installs the app while the list is enforced")
    ok(wait("the program", lambda: run(f"/usr/bin/{APP}") == "rc=0", minutes=3) is not None, "the installed program runs")
    vm(f"cp /usr/bin/{APP} {COPY}")
    ok(refused(COPY), "a copy with the same name elsewhere is refused")
    ok(refused(f"/usr/bin/{HAND}"), "the package installed by hand is still refused")

    # The chain in the device's app list: the inventory goes out again after a restart.
    stop()
    vm(f"sudo python3 -c \"import json,glob\nfor f in glob.glob('{DIR}/*.json'):\n"
       "    d=json.load(open(f))\n    if isinstance(d,dict) and 'inventory_at' in d:\n"
       "        d['inventory_at']=None; json.dump(d,open(f,'w'))\"")
    start()

    def listed():
        return next((x for x in api(f"/devices/{dev}/apps") if x["name"] == APP and x.get("origin")), None)
    row = wait("the app list", listed)
    ok(bool(row) and row["origin"] == "mdm" and row["catalog_app_id"] == app and row["feed_name"] == feed["name"],
       "the device's app list names MyDM, the catalog app and the feed")
    hand = next((x for x in api(f"/devices/{dev}/apps") if x["name"] == HAND), {})
    ok(hand.get("origin") != "mdm", "the app installed by hand is not listed as MyDM's")

    # Removed and approved again.
    api(f"/apps/{app}/approve", method="DELETE")
    ok(wait("the removal", lambda: refused(f"/usr/bin/{APP}")) is not None, "without the approval the program is refused")
    api(f"/apps/{app}/approve", {})
    ok(wait("the approval", lambda: run(f"/usr/bin/{APP}") == "rc=0") is not None, "approved again, the program runs")
    vm(f"sudo sh -c 'echo x >> /usr/bin/{APP}'")
    ok(refused(f"/usr/bin/{APP}"), "the program changed on disk is refused")

    assign(base[:1])
    ok(wait("the end of enforcement", lambda: run(f"/usr/bin/{HAND}") == "rc=0") is not None, "without app control every program runs")
finally:
    try:
        print(vm("grep -iE 'app control|origin|panick|error|warn' /tmp/origin-run.log | tail -25"), flush=True)
        stop()
        vm(f"sudo dpkg -P {APP} {HAND} >/dev/null 2>&1; sudo rm -rf {DIR} /opt/mdm-origin {COPY} /tmp/origin-run.log {SOCK} /tmp/{APP}.deb /tmp/{HAND}.deb")
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed")
