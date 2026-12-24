#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: MyDM connection through pf on a FreeBSD lab VM (docs/design/server-access-policy.md), with
the untrusted device template's FreeBSD pieces (docs/STACKED-POLICIES.md).

Needs the branch test server of lab-linux-netcheck-test.py (`python server/deploy/lab-linux-netcheck-test.py
serve`, removed with `--down`) and an agent package built from this branch. A second agent copy (program
in /usr/local/lib/mdm-netcheck, state in /var/db/mdm-netcheck) enrolls over an SSH reverse tunnel, so its
server is http://127.0.0.1:18899; the server pins that address in MyDM connection (Settings, Devices:
reaching MyDM). Checks:

1. before any policy of ours: MyDM connection on the device, compliant;
2. the untrusted template's FreeBSD pieces, with a pf rule on top that blocks every connection out
   to MyDM's port: pf loads the anchor, MyDM connection's pass rules come before that block, and the
   device keeps syncing (only MyDM connection lets it through);
3. `mydm-agent netcheck` finds the connection and the firewall fine;
4. the pieces dropped: the agent's pf rules gone again, the device still syncs.
At the end the copy unenrolls and is removed.

  python server/deploy/lab-freebsd-netcheck-test.py --vm <ip> --agent <mydm-agent-<v>-freebsd-x86_64.pkg>
"""
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
p = argparse.ArgumentParser()
p.add_argument("--vm", required=True)
p.add_argument("--agent", required=True, help="the agent's .pkg built from this branch")
p.add_argument("--api", default="http://127.0.0.1:18898/api/v1")
p.add_argument("--device-port", type=int, default=18899)
p.add_argument("--lab", default=os.path.join(ROOT, ".lab-netcheck"))
p.add_argument("--key", default=os.path.join(MAIN, ".lab", "vm_ed25519"))
a = p.parse_args()

ADMIN = open(os.path.join(a.lab, "admin.txt")).read().strip()
BIN, DIR = "/usr/local/lib/mdm-netcheck/mydm-agent", "/var/db/mdm-netcheck"
SSH = ["ssh", "-i", a.key, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15", "-o", "LogLevel=ERROR",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
passed = failed = 0


def check(cond, msg):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", msg, flush=True)
    return cond


def api(method, path, body=None):
    req = urllib.request.Request(a.api + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + ADMIN, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        print("  API", method, path, e.code, e.read()[:800].decode(errors="replace"), flush=True)
        raise


def items(answer):
    return answer.get("items", []) if isinstance(answer, dict) else answer


def vm(cmd, stdin=None, timeout=900):
    # Bytes: on Windows a text pipe would turn "\n" into "\r\n", and sh then sees "\r".
    r = subprocess.run([*SSH, "lab@" + a.vm, cmd], input=stdin, capture_output=True, timeout=timeout)
    return (r.stdout.decode(errors="replace").strip() or r.stderr.decode(errors="replace").strip())


def sync():
    out = vm("o=$(sudo %s --dir %s sync 2>&1); r=$?; printf '%%s\\n' \"$o\" | tail -n 60; echo EXIT=$r" % (BIN, DIR))
    return out.rstrip().endswith("EXIT=0"), out


def anchor():
    return vm("sudo pfctl -a mydm -s rules 2>&1")


def netcheck():
    out = vm("sudo %s --dir %s netcheck --json 2>/dev/null" % (BIN, DIR))
    try:
        return json.loads(out[out.index("{"):])
    except ValueError:
        return {"raw": out[-300:]}


def result(rep, name):
    return next((c for c in rep.get("checks", []) if c.get("check") == name), {})


if vm("echo ok") != "ok":
    sys.exit("no SSH to lab@%s: nothing tested" % a.vm)
print("==", vm("freebsd-version -ku | tr '\\n' ' '"), "at", a.vm)
# The device reaches the server through the tunnel at 127.0.0.1: an admin pins that address.
api("PATCH", "/settings", {"values": {"server_access.mode": "both", "server_access.pinned": "127.0.0.1"}})
stamp = time.strftime("%H%M%S")
group = api("POST", "/device-groups", {"name": "FreeBSD connection lab " + stamp})
pol = api("POST", "/policies", {"name": "FreeBSD connection lab " + stamp})
tok = api("POST", "/enrollment-tokens", {"device_group_id": group["id"], "platform": "freebsd", "description": "FreeBSD connection lab"})
tunnel = subprocess.Popen([*SSH, "-N", "-o", "ExitOnForwardFailure=yes", "-R", "%d:127.0.0.1:%d" % (a.device_port, a.device_port), "lab@" + a.vm],
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
time.sleep(3)

template = json.load(open(os.path.join(ROOT, "schema", "templates", "untrusted-device.json"), encoding="utf-8"))
pieces = [s for s in template["settings"] if s["id"].startswith("untrusted-freebsd-") or s["id"] == "untrusted-checks-freebsd"]
# On top of the template's pf rules: nothing may connect out to MyDM's port. MyDM connection's own pass
# rules come first in the anchor, so they alone keep the agent in touch.
fw = next(s for s in pieces if s["type"] == "freebsd.pf@1")
fw["value"] = dict(fw["value"], rules="block out quick proto tcp to any port %d\n" % a.device_port + fw["value"]["rules"])


def publish(settings):
    v = api("POST", "/policies/%s/versions" % pol["id"], {"settings": settings})
    api("PUT", "/device-groups/%s/policies" % group["id"], {"assignments": [{"policy_id": pol["id"], "version": v["version"], "priority": 10}]})


try:
    publish([])
    vm("sudo rm -rf %s /usr/local/lib/mdm-netcheck && sudo install -d -m 0755 /usr/local/lib/mdm-netcheck && cat > /tmp/mdm-netcheck.pkg" % DIR,
       stdin=open(a.agent, "rb").read())
    print(vm("cd /tmp && rm -rf mdm-nc && mkdir mdm-nc && tar -xf mdm-netcheck.pkg -C mdm-nc && sudo install -m 0755 $(find mdm-nc -type f -name mydm-agent | grep bin/) %s "
             "&& rm -rf mdm-nc mdm-netcheck.pkg; %s --version" % (BIN, BIN)))
    print(vm("sudo sh -c 'umask 077; cat > /root/mdm-netcheck.tok'; sudo %s --dir %s enroll --server http://127.0.0.1:%d --token-file /root/mdm-netcheck.tok --allow-http 2>&1 | tail -n 2; "
             "sudo rm -f /root/mdm-netcheck.tok" % (BIN, DIR, a.device_port), stdin=tok["token"].encode()))

    # 1. MyDM connection alone
    worked, out = sync()
    check(worked and "mdm.server_access@1" in out, "MyDM connection reaches the device (%s)" % out[-200:])
    check("mdm.server_access@1 [mydm-connection-freebsd]: Compliant" in out or "mdm.server_access@1 [mydm-connection-freebsd]: Applied" in out,
          "and applies")

    # 2. the untrusted pieces with MyDM's port blocked out
    publish(pieces)
    worked, out = sync()
    check(worked, "the untrusted FreeBSD pieces apply (%s)" % out[-300:])
    rules = anchor()
    lines = [l for l in rules.splitlines() if l.strip()]
    first_block = next((i for i, l in enumerate(lines) if l.startswith("block")), None)
    passes = [i for i, l in enumerate(lines) if l.startswith("pass out quick") and "127.0.0.1" in l and str(a.device_port) in l]
    check(vm("sudo pfctl -s info 2>/dev/null | grep -q 'Status: Enabled' && echo on") == "on", "pf is on")
    check(passes and first_block is not None and passes[0] < first_block,
          "MyDM connection's pass rule comes before the block to its port:\n    " + "\n    ".join(lines[:6]))
    worked, out = sync()
    check(worked, "the device still syncs through pf (%s)" % out[-200:])
    check("freebsd.pf@1 [untrusted-freebsd-firewall]: Compliant" in out, "the firewall piece is compliant")

    # 3. netcheck
    rep = netcheck()
    check(result(rep, "connection").get("outcome") == "ok", "netcheck: the connection is fine %s" % result(rep, "connection"))
    check(result(rep, "firewall").get("outcome") == "ok", "netcheck: the firewall is fine %s" % result(rep, "firewall"))
    check(not rep.get("steps"), "netcheck relaxes nothing")

    # 4. dropped again
    publish([])
    worked, out = sync()
    check(worked, "the device syncs after the pieces are dropped")
    check("block out quick proto tcp" not in anchor(), "the block rule is gone with them")
finally:
    try:
        publish([])
        for d in items(api("GET", "/devices?limit=200")):
            if d.get("device_group_id") == group["id"] and d.get("status") != "retired":
                api("POST", "/devices/%s/commands" % d["id"], {"type": "unenroll", "params": {"keep_agent": True}})
        print(sync()[1][-300:])
    finally:
        vm("sudo rm -rf %s /usr/local/lib/mdm-netcheck" % DIR)
        tunnel.kill()
print("\n== FreeBSD connection: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
