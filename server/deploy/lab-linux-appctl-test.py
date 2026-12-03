# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: app control on a Linux VM (PLAN.md, "Application allow and block lists (app control)"),
against the branch test server of lab-appctl-run.sh.

    python server/deploy/lab-linux-appctl-test.py <vm ip> <linux agent binary>

Runs a second agent copy (this branch's build for Linux) beside the VM's own, with its own state
directory and local socket, through an SSH reverse tunnel to 127.0.0.1:18781, as `run` (so its
fanotify watcher is on). Steps: training sees a program in the user's Downloads folder (not from a
package) and suggests a hash rule flagged unsigned / user-writable; audit reports it as
would-block and lets it run; enforce refuses it (EPERM) while distribution programs run and the
block reaches the server; approved on the list it runs again; a block list pins a package so apt
can't install it; dropping the settings removes the pin and the program runs. Prints PASS / FAIL
lines and a total, and always removes the copy, its files and the pin.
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
DIR = "/var/lib/mdm-appctl"
BIN = "/opt/mdm-appctl/mdm-agent"
SOCK = "/run/mdm-appctl.sock"
TOOL = "/home/lab/Downloads/appctl-tool"
PKG = "cowsay"

ip, agent = sys.argv[1], sys.argv[2]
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


A = f"sudo {BIN} --dir {DIR}"


def run_tool():
    return vm(f"{TOOL} >/dev/null 2>&1; echo rc=$?")


def assign(group, pol, settings):
    r = api(f"/policies/{pol}/versions", {"settings": settings})
    api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": r["version"], "priority": 10}]}, "PUT")


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "18781:127.0.0.1:18781", f"lab@{ip}"])
runner = None
try:
    time.sleep(3)
    subprocess.run(["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR",
                    "-o", "UserKnownHostsFile=/dev/null", agent, f"lab@{ip}:/tmp/mdm-agent-appctl"], check=True)
    vm(f"sudo mkdir -p /opt/mdm-appctl && sudo install -m 0755 /tmp/mdm-agent-appctl {BIN} && rm -f /tmp/mdm-agent-appctl; "
       f"mkdir -p /home/lab/Downloads && cp /usr/bin/true {TOOL} && head -c 64 /dev/urandom >> {TOOL} && chmod 755 {TOOL}")
    ok(run_tool() == "rc=0", "the test program runs before app control")

    group = next((g for g in api("/device-groups") if g["name"] == "App control lab"), None) \
        or api("/device-groups", {"name": "App control lab"})
    token = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group["id"]})["token"]
    print("  ", vm(f"{A} enroll --server http://127.0.0.1:18781 --token {token} --allow-http 2>&1 | tail -2"), flush=True)
    dev = next(d["id"] for d in api("/devices?hide_retired=true")["items"] if d["platform"] == "linux")
    pol = next((p for p in api("/policies") if p["name"] == "App control lab"), None) \
        or api("/policies", {"name": "App control lab"})
    timing = {"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 60}}
    assign(group["id"], pol["id"], [timing, {"type": "desktop.app_control@1", "value": {"mode": "train", "list_kind": "allow", "training": {"duration_days": 1}}}])
    vm(f"{A} sync >/dev/null 2>&1")
    runner = subprocess.Popen(SSH + [f"sudo MDM_AGENT_SOCKET={SOCK} MDM_LOG=info {BIN} --dir {DIR} run > /tmp/appctl-run.log 2>&1"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(10)
    for _ in range(3):
        run_tool()
        time.sleep(2)
    lst = next((l for l in api("/app-lists") if l["name"] == "Lab Linux allow"), None) \
        or api("/app-lists", {"name": "Lab Linux allow", "platform": "linux", "kind": "allow"})

    def seen():
        s = api(f"/app-control/suggest?list_id={lst['id']}&days=1")["suggestions"]
        return next((x for x in s if TOOL in " ".join(x["paths"])), None)
    sug = wait("training data", seen, minutes=4, every=15)
    ok(sug is not None, "training saw the program")
    if sug:
        ok(sug["match"]["kind"] == "hash" and "unsigned" in sug["flags"] and "user_writable" in sug["flags"],
           "suggested as a hash rule, flagged unsigned and in a user folder")
    api(f"/app-lists/{lst['id']}/publish", {"note": "empty allow list"})

    # Audit: runs, reported as would-block.
    assign(group["id"], pol["id"], [timing, {"type": "desktop.app_control@1", "value": {"mode": "audit", "list_kind": "allow", "lists": [{"id": lst["id"]}]}}])
    time.sleep(70)
    ok(run_tool() == "rc=0", "in audit mode the program still runs")
    ev = wait("would-block events", lambda: [e for e in api(f"/app-control/events?device_id={dev}") if e["kind"] == "would_block"], minutes=4, every=15)
    ok(bool(ev), "would-block events reach the server")

    # Enforce: refused by the kernel; distribution programs run.
    assign(group["id"], pol["id"], [timing, {"type": "desktop.app_control@1", "value": {"mode": "enforce", "list_kind": "allow", "lists": [{"id": lst["id"]}]}}])
    blocked = wait("enforcement", lambda: (lambda r: r if r != "rc=0" else None)(run_tool()), minutes=4, every=15)
    print("  program start in enforce mode:", blocked, vm(f"{TOOL} 2>&1 | head -1"), flush=True)
    ok(blocked is not None, "in enforce mode the kernel refuses the program")
    ok(vm("ls /etc/hostname && uname -s") .endswith("Linux"), "distribution programs still run")
    ev = wait("block events", lambda: [e for e in api(f"/app-control/events?device_id={dev}") if e["kind"] == "blocked"], minutes=4, every=15)
    ok(bool(ev), "the block reaches the server")
    if ev:
        print("  block event:", ev[0]["mechanism"], ev[0]["program"].get("path"), ev[0].get("user_name"), flush=True)

    # Approved from the suggestions: runs again under the enforced allow list.
    if sug:
        api(f"/app-lists/{lst['id']}/decisions", {"keys": [sug["key"]], "state": "approved"})
        api(f"/app-lists/{lst['id']}/publish", {"note": "the test program approved"})
        assign(group["id"], pol["id"], [timing, {"type": "desktop.app_control@1", "value": {"mode": "enforce", "list_kind": "allow", "lists": [{"id": lst["id"]}]}}])
        ok(wait("the approval", lambda: run_tool() == "rc=0", minutes=4, every=15) is not None,
           "approved on the list, the program runs while the allow list is enforced")

    # A block list pins a package.
    bl = next((l for l in api("/app-lists") if l["name"] == "Lab Linux block"), None) \
        or api("/app-lists", {"name": "Lab Linux block", "platform": "linux", "kind": "block"})
    api(f"/app-lists/{bl['id']}/entries", {"match": {"kind": "package", "package": PKG}})
    api(f"/app-lists/{bl['id']}/publish", {})
    assign(group["id"], pol["id"], [timing, {"type": "desktop.app_control@1", "id": "allow", "value": {"mode": "enforce", "list_kind": "allow", "lists": [{"id": lst["id"]}]}},
                                    {"type": "desktop.app_control@1", "id": "block", "value": {"mode": "enforce", "list_kind": "block", "lists": [{"id": bl["id"]}]}}])
    pinned = wait("the pin", lambda: "Pin-Priority: -1" in vm("cat /etc/apt/preferences.d/mydm-app-control 2>/dev/null"), minutes=4, every=15)
    ok(pinned is not None, "the blocked package is pinned")
    print("  apt-cache policy:", vm(f"apt-cache policy {PKG} | head -3 | tr '\\n' ' '"), flush=True)
    ok("Candidate: (none)" in vm(f"apt-cache policy {PKG}"), "apt can't install the blocked package")

    # Dropping the settings removes the pin; the program runs.
    assign(group["id"], pol["id"], [timing])
    unpinned = wait("the pin removal", lambda: vm("test -e /etc/apt/preferences.d/mydm-app-control && echo yes || echo no") == "no", minutes=4, every=15)
    ok(unpinned is not None, "the pin is removed when the setting goes")
    ok(run_tool() == "rc=0", "the program runs")
finally:
    try:
        print(vm("grep -iE 'app control|panick|error' /tmp/appctl-run.log | tail -15"), flush=True)
        if runner:
            runner.terminate()
        # The bracket keeps pkill from matching this very command line.
        vm("sudo pkill -f '[/]opt/mdm-appctl/mdm-agent'; sleep 2; "
           f"sudo rm -rf {DIR} /opt/mdm-appctl {TOOL} /tmp/appctl-run.log {SOCK} /etc/apt/preferences.d/mydm-app-control")
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed")
