#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the policy templates for FreeBSD (docs/CIS-HARDENING.md "FreeBSD templates") on a FreeBSD lab VM.

A second agent copy (program in /usr/local/lib/mdm-cis, state in /var/db/mdm-cis) enrolls over an SSH
reverse tunnel into a group of its own on the lab server (default the shared one on 8080/8081). The
templates come from this checkout, so the server needs no branch build: the setting types are released.

For each template:
  1. the values it sets are recorded on the VM, the template is published and assigned, two syncs;
  2. every setting reports compliant, every rule with a fix passes, no rule ends in an error;
     report-only failures are listed, not counted; template-specific checks on the VM itself;
  3. the settings are dropped: every recorded value and service state must be back.
At the end the copy unenrolls and the group and policies are deleted.

  python server/deploy/lab-freebsd-cis-test.py --vm <ip> --agent <mydm-agent-<v>-freebsd-x86_64.pkg> [template ...]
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
ALL = ["freebsd-compliance-baseline", "freebsd-hardening", "freebsd-firewall", "cis-freebsd14-l1", "cis-freebsd14-l2",
       "nist-800-53r5-freebsd14", "pci-dss-4-freebsd14"]
p = argparse.ArgumentParser()
p.add_argument("templates", nargs="*", default=ALL)
p.add_argument("--vm", required=True)
p.add_argument("--agent", required=True, help="the agent's .pkg for the VM's processor, or vm: copy the agent installed on the VM")
p.add_argument("--api", default="http://127.0.0.1:8080/api/v1")
p.add_argument("--device-port", type=int, default=8081)
p.add_argument("--lab", default=os.path.join(MAIN, ".lab-demo"))
p.add_argument("--key", default=os.path.join(MAIN, ".lab", "vm_ed25519"))
a = p.parse_args()

ADMIN = open(os.path.join(a.lab, "admin.txt")).read().strip()
BIN, DIR = "/usr/local/lib/mdm-cis/mydm-agent", "/var/db/mdm-cis"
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


def vm(cmd, stdin=None, timeout=900):
    # Bytes: on Windows a text pipe would turn "\n" into "\r\n", and sh then sees "\r".
    r = subprocess.run([*SSH, "lab@" + a.vm, cmd], input=stdin, capture_output=True, timeout=timeout)
    return (r.stdout.decode(errors="replace").strip() or r.stderr.decode(errors="replace").strip())


def sync():
    return vm("sudo %s --dir %s sync 2>&1 | tail -n 40" % (BIN, DIR))


def probes(settings):
    """Shell commands that read what the settings change: values, services, files."""
    out = {}
    for s in settings:
        v = s["value"]
        if s["type"] == "freebsd.sysctl@1":
            out.update({"sysctl " + k: "sysctl -n " + k for k in v["values"]})
        elif s["type"] == "freebsd.rc_conf@1":
            names = list(v.get("variables", {})) + [n + "_enable" for n in v.get("services", {})]
            out.update({"rc.conf " + n: "sysrc -n %s 2>/dev/null || echo unset" % n for n in names})
            out.update({"service " + n: "sudo service %s status >/dev/null 2>&1 && echo running || echo stopped" % n for n in v.get("services", {})})
        elif s["type"] == "desktop.password@1":
            # The agent may leave an old value on a line of its own, so the effective value counts.
            out["passwordtime"] = "grep -o '^[^#]*passwordtime=[^:]*' /etc/login.conf | sed 's/.*passwordtime=//' | sort -u"
        elif s["type"] == "freebsd.pf@1":
            # pf loaded but disabled is the same as not loaded: the agent loads the module to check rules.
            out["pf"] = "sudo pfctl -s info 2>/dev/null | grep -q 'Status: Enabled' && echo on || echo off"
            out["pf_enable"] = "sysrc -n pf_enable 2>/dev/null || echo unset"
            out["pf.conf"] = "sudo sha256 -q /etc/pf.conf 2>/dev/null || echo none"
    return out


def read(cmds):
    """All probes in one SSH call; one line of output each."""
    script = "\n".join("printf '%%s\\n' \"$(%s | tr '\\n' ' ')\"" % c for c in cmds.values()) + "\n"
    return dict(zip(cmds, (ln.strip() for ln in vm("sh -s", stdin=script.encode()).splitlines())))


if vm("echo ok") != "ok":
    sys.exit("no SSH to lab@%s: nothing tested" % a.vm)
print("==", vm("freebsd-version -ku | tr '\\n' ' '"), "at", a.vm)
stamp = time.strftime("%H%M%S")
group = api("POST", "/device-groups", {"name": "FreeBSD templates lab " + stamp})
pol = api("POST", "/policies", {"name": "FreeBSD templates lab " + stamp})
api("POST", "/policies/%s/versions" % pol["id"], {"settings": []})
tok = api("POST", "/enrollment-tokens", {"device_group_id": group["id"], "platform": "freebsd", "description": "FreeBSD templates lab"})
tunnel = subprocess.Popen([*SSH, "-N", "-o", "ExitOnForwardFailure=yes", "-R", "%d:127.0.0.1:%d" % (a.device_port, a.device_port), "lab@" + a.vm],
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def publish(settings):
    v = api("POST", "/policies/%s/versions" % pol["id"], {"settings": settings})
    api("PUT", "/device-groups/%s/policies" % group["id"], {"assignments": [{"policy_id": pol["id"], "version": v["version"], "priority": 10}]})


def run(tid):
    t = json.load(open(os.path.join(ROOT, "schema", "templates", tid + ".json"), encoding="utf-8"))
    settings = t["settings"]
    comp = next((s for s in settings if s["type"] == "desktop.compliance_profile@1"), None)
    print("\n== %s" % tid, flush=True)
    cmds = probes(settings)
    before = read(cmds)
    print("before:", before)
    publish(settings)
    for i in (1, 2):
        t0 = time.time()
        out = sync()
        print("sync %d took %.0f s" % (i, time.time() - t0))
    print(out)
    check(vm("echo ok") == "ok", tid + ": SSH still works")
    for s in settings:
        # "freebsd.sysctl@1 [cis-sysctl]: Compliant"; the profile itself is judged by its rules below.
        if s["type"] == "desktop.compliance_profile@1":
            continue
        line = next((ln for ln in out.splitlines() if ln.startswith("%s [%s]" % (s["type"], s["id"]))), "no line")
        # A note may follow, e.g. "Compliant (password age applies to passwords set from now on)".
        check(": Compliant" in line, "%s: %s" % (tid, line))
    now = read(cmds)
    print("applied:", now)
    for s in settings:
        v = s["value"]
        if s["type"] == "freebsd.sysctl@1":
            bad = {k: now["sysctl " + k] for k, x in v["values"].items() if now["sysctl " + k] != str(x)}
            check(not bad, "%s: %d kernel parameters hold %s" % (tid, len(v["values"]), bad or ""))
        elif s["type"] == "freebsd.rc_conf@1" and v.get("services"):
            # savecore runs once and stops, so it never counts as running.
            bad = {n: now["service " + n] for n, x in v["services"].items() if now["service " + n] != ("running" if x["enable"] else "stopped")}
            check(not bad, "%s: %d services are as set %s" % (tid, len(v["services"]), bad or ""))
        elif s["type"] == "freebsd.pf@1":
            check(now["pf"] == "on", tid + ": pf is on")
            check("block drop in quick all" in vm("sudo pfctl -a mydm -sr"), tid + ": the rules are loaded")
            vm("sudo sh -c 'nc -l 2222 >/dev/null 2>&1 & sleep 1'")
            r = subprocess.run(["curl", "-s", "-m", "5", "http://%s:2222/" % a.vm], capture_output=True)
            check(r.returncode == 28, tid + ": a connection to port 2222 gets no answer (curl %d)" % r.returncode)
            vm("sudo pkill -f 'nc -l 2222'")
            check("ok" in vm("drill freebsd.org >/dev/null 2>&1 && echo ok"), tid + ": DNS works from the device")
            check(subprocess.run(["ping", "-n" if os.name == "nt" else "-c", "1", a.vm], capture_output=True).returncode == 0, tid + ": ping is answered")
    if comp:
        dev = next(d for d in api("GET", "/devices?limit=200")["items"] if d.get("device_group_id") == group["id"] and d.get("status") != "retired")
        profile = comp["value"]["profile"]
        res = api("GET", "/compliance/results?device_id=%s&setting_id=%s" % (dev["id"], comp["id"]))
        rules = {r["rule_id"]: r for r in res.get("rules") or []}
        check(len(rules) == len(profile["rules"]), "%s: results for all %d rules (%d)" % (tid, len(profile["rules"]), len(rules)))
        # Audit only (the baseline) enforces nothing: its fixes don't have to hold.
        enforced = {r["id"] for r in profile["rules"] if r.get("remediation")} if len(settings) > 1 else set()
        bad = {i: (rules.get(i, {}).get("outcome"), rules.get(i, {}).get("detail")) for i in enforced if rules.get(i, {}).get("outcome") != "pass"}
        check(not bad, "%s: all %d enforced rules pass %s" % (tid, len(enforced), bad or ""))
        errors = {i: r.get("detail") for i, r in rules.items() if r["outcome"] not in ("pass", "fail")}
        check(not errors, "%s: every rule could be tested %s" % (tid, errors or ""))
        for i, r in sorted(rules.items()):
            if r["outcome"] == "fail" and i not in enforced:
                print("  report-only, fails: %s actual=%r" % (i, r.get("actual")))
    publish([])
    sync()
    back = read(cmds)
    differs = {k: (before[k], back.get(k)) for k in before if back.get(k) != before[k]}
    check(not differs, "%s: all %d values are back %s" % (tid, len(before), differs or ""))


try:
    for _ in range(60):
        if tunnel.poll() is not None:
            sys.exit("the SSH tunnel closed: " + tunnel.stderr.read().decode(errors="replace").strip())
        if vm("nc -z -w 2 127.0.0.1 %d && echo open" % a.device_port).endswith("open"):
            break
        time.sleep(1)
    if a.agent == "vm":
        # The VM's own installed agent, copied: no package to fetch or build.
        print(vm("sudo rm -rf %s /usr/local/lib/mdm-cis && sudo install -d -m 0755 /usr/local/lib/mdm-cis && "
                 "sudo install -m 0755 $(command -v mydm-agent || echo /usr/local/sbin/mydm-agent) %s; %s --version" % (DIR, BIN, BIN)))
    else:
        vm("sudo rm -rf %s /usr/local/lib/mdm-cis && sudo install -d -m 0755 /usr/local/lib/mdm-cis && cat > /tmp/mdm-cis.pkg" % DIR,
           stdin=open(a.agent, "rb").read())
        print(vm("cd /tmp && rm -rf mdm-cis && mkdir mdm-cis && tar -xf mdm-cis.pkg -C mdm-cis && sudo install -m 0755 $(find mdm-cis -type f -name mydm-agent | grep bin/) %s "
                 "&& rm -rf mdm-cis mdm-cis.pkg; %s --version" % (BIN, BIN)))
    print(vm("sudo sh -c 'umask 077; cat > /root/mdm-cis.tok'; sudo %s --dir %s enroll --server http://127.0.0.1:%d --token-file /root/mdm-cis.tok --allow-http 2>&1 | tail -n 2; "
             "sudo rm -f /root/mdm-cis.tok" % (BIN, DIR, a.device_port), stdin=tok["token"].encode()))
    for tid in a.templates or ALL:
        run(tid)
finally:
    try:
        publish([])
        for d in api("GET", "/devices?limit=200")["items"]:
            if d.get("device_group_id") == group["id"] and d.get("status") != "retired":
                api("POST", "/devices/%s/commands" % d["id"], {"type": "unenroll", "params": {"keep_agent": True}})
        print(sync())
    finally:
        vm("sudo rm -rf %s /usr/local/lib/mdm-cis" % DIR)
        tunnel.kill()
        for path in ("/device-groups/%s" % group["id"], "/policies/%s" % pol["id"]):
            try:
                api("DELETE", path)
            except urllib.error.HTTPError:
                print("  left on the lab server:", path)
print("\n== FreeBSD templates: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
