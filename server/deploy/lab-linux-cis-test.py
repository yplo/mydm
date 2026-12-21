#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: a Linux CIS hardening template (docs/CIS-HARDENING.md) on a Linux lab VM.

Same pattern as lab-compliance-test.sh: a second agent copy (binary in /usr/local/lib/mdm-cis,
state in /var/lib/mdm-cis) runs beside the VM's own over an SSH reverse tunnel to a test server
built from this branch (default API http://127.0.0.1:8180, device API 127.0.0.1:8181, signing set
up with lab-setup.sh), so the shared lab server isn't touched.

  1. publishes the template the way the console does (summary, then the template by id);
  2. installs nginx (so there is a service to turn off), records a few values and the state of every
     service the template sets, enrolls the second copy and syncs twice (the compliance profile tests
     after the policy change);
  3. every rule with a remediation and every rule of a service the template sets must pass, and
     systemd must say the same; report-only failures are listed, not counted;
  4. publishes an empty version: the recorded values and services must come back; then unenrolls
     and removes nginx if the script installed it.

  python server/deploy/lab-linux-cis-test.py [--template cis-ubuntu-server-l1] [--vm 192.168.243.130]
      [--agent agent/dist/mdm-agent-<version>-x86_64]
"""
import argparse
import glob
import json
import os
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
p = argparse.ArgumentParser()
p.add_argument("--template", default="cis-ubuntu-server-l1")
p.add_argument("--vm", default="192.168.243.130")
p.add_argument("--api", default="http://127.0.0.1:8180/api/v1")
p.add_argument("--device-port", type=int, default=8181)
p.add_argument("--lab", default=os.path.join(ROOT, ".lab"))
p.add_argument("--key", default=None)
p.add_argument("--agent", default=None)
a = p.parse_args()

ADMIN = open(os.path.join(a.lab, "admin.txt")).read().strip()
KEY = a.key or os.path.join(ROOT, ".lab", "vm_ed25519")
if not os.path.exists(KEY):
    KEY = os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519")
AGENT = a.agent or sorted(x for x in glob.glob(os.path.join(ROOT, "agent", "dist", "mdm-agent-*-x86_64")) if not x.endswith(".exe"))[-1]
BIN = "/usr/local/lib/mdm-cis/mdm-agent"
DIR = "/var/lib/mdm-cis"
passed = failed = 0


def check(cond, msg):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", msg)
    else:
        failed += 1
        print("FAIL:", msg)


def api(method, path, body=None):
    req = urllib.request.Request(a.api + path, method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + ADMIN, "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        t = r.read()
        return json.loads(t) if t else None


# The lab's own list of host keys: lab VMs are rebuilt and reuse addresses, and ssh silently refuses
# the tunnel when the address has another key in the user's known_hosts.
KNOWN = os.path.abspath(os.path.join(a.lab, "known_hosts-" + a.vm)).replace("\\", "/")
if os.path.exists(KNOWN):
    os.remove(KNOWN)
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=" + KNOWN]


def vm(cmd, stdin=None, timeout=1800):
    r = subprocess.run([*SSH, "lab@" + a.vm, cmd], input=stdin, capture_output=True, timeout=timeout)
    return r.stdout.decode(errors="replace").strip()


def stop(why):
    """The run can't go on: leave the VM as it was found."""
    tunnel.kill()
    remove_nginx()
    vm("sudo rm -rf %s /usr/local/lib/mdm-cis" % DIR)
    sys.exit("nothing tested: " + why)


def remove_nginx():
    if units and not NGINX_BEFORE:
        vm("if command -v apt-get >/dev/null; then sudo DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq nginx nginx-common; sudo apt-get autoremove -y -qq; else sudo dnf -y -q remove nginx; fi")


def sync():
    return vm("sudo %s --dir %s sync 2>&1 | tail -n 40" % (BIN, DIR))


if vm("echo ok") != "ok":
    sys.exit("no SSH to lab@%s: nothing tested" % a.vm)

# ---- 1. the template ----
summary = {t["id"]: t for t in api("GET", "/policy-templates?summary=true")["items"]}
check(a.template in summary and "settings" not in summary[a.template], "summary lists %s without settings" % a.template)
t = api("GET", "/policy-templates/" + a.template)
compliance = next(s for s in t["settings"] if s["type"] == "desktop.compliance_profile@1")
profile = compliance["value"]["profile"]
max_age = next(s["value"]["max_age_days"] for s in t["settings"] if s["type"] == "desktop.password@1")
enforced = {r["id"] for r in profile["rules"] if r.get("remediation")}
units = {s["id"]: s["value"] for s in t["settings"] if s["type"] == "linux.systemd_unit@1"}


def unit_of(rule):
    """The unit a service rule tests, if the template has a setting for it."""
    c = rule["check"]
    n = c.get("name", "") if c["type"] == "service" else ""
    n = n if "." in n else n + ".service"
    return n if n in units else None


service_rules = {r["id"]: unit_of(r) for r in profile["rules"] if unit_of(r)}
print("%s: %d rules, %d enforced" % (a.template, len(profile["rules"]), len(enforced)))
stamp = time.strftime("%H%M%S")
group = api("POST", "/device-groups", {"name": "CIS Linux lab " + stamp})
pol = api("POST", "/policies", {"name": t["name"] + " " + stamp, "description": t.get("description")})
v1 = api("POST", "/policies/%s/versions" % pol["id"], {"settings": t["settings"]})
check(v1["version"] == 1, "template published as v1")
api("PUT", "/device-groups/%s/policies" % group["id"], {"assignments": [{"policy_id": pol["id"], "version": 1, "priority": 10}]})
tok = api("POST", "/enrollment-tokens", {"device_group_id": group["id"], "platform": "linux", "description": "CIS Linux lab test"})

# ---- 2. values before, second agent ----
print("==", vm(". /etc/os-release; echo $PRETTY_NAME"), "at", a.vm)
PROBES = {
    "send_redirects": "sysctl -n net.ipv4.conf.all.send_redirects",
    "accept_redirects": "sysctl -n net.ipv4.conf.all.accept_redirects",
    "log_martians": "sysctl -n net.ipv4.conf.all.log_martians",
    "PASS_MAX_DAYS": "grep -E '^\\s*PASS_MAX_DAYS' /etc/login.defs",
    "pwquality drop-in": "test -f /etc/security/pwquality.conf.d/90-mydm.conf && echo present || echo absent",
}
NGINX_BEFORE = vm("systemctl cat nginx.service >/dev/null 2>&1 && echo yes || echo no") == "yes"
if units and not NGINX_BEFORE:
    vm("if command -v apt-get >/dev/null; then sudo apt-get update -qq; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx; else sudo dnf -y -q install nginx; fi")
    vm("sudo systemctl enable --now nginx")


def unit_states():
    """{unit: (installed, start at boot, active)} of every unit the template sets."""
    out = vm("for u in %s; do systemctl show --property=LoadState,UnitFileState,ActiveState --value -- $u | tr '\\n' ' '; echo $u; done" % " ".join(units)) if units else ""
    got = {}
    for line in out.splitlines():
        *props, name = line.split()
        # not-found units have an empty UnitFileState, so only the first and last are there
        got[name] = (props[0] != "not-found", props[2] if len(props) == 3 else "", props[1] if len(props) >= 2 else "")
    return got


units_before = unit_states()
installed = {u for u, s in units_before.items() if s[0]}
print("services installed here:", {u: units_before[u][1:] for u in sorted(installed)})
if units:
    check(units_before.get("nginx.service", (False,))[0] and "active" in units_before["nginx.service"], "nginx runs before the template")
before = {k: vm(c) for k, c in PROBES.items()}
print("before:", before)
tunnel = subprocess.Popen([*SSH, "-N", "-o", "ExitOnForwardFailure=yes", "-R", "%d:127.0.0.1:%d" % (a.device_port, a.device_port), "lab@" + a.vm],
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
for _ in range(60):
    if tunnel.poll() is not None:
        stop("the SSH tunnel closed: " + tunnel.stderr.read().decode(errors="replace").strip())
    if vm("timeout 3 bash -c '</dev/tcp/127.0.0.1/%d' 2>/dev/null && echo open" % a.device_port) == "open":
        break
    time.sleep(1)
else:
    stop("the test server doesn't answer through the SSH tunnel")
vm("sudo rm -rf %s && sudo install -d -m 0755 /usr/local/lib/mdm-cis && sudo tee %s >/dev/null && sudo chmod 0755 %s" % (DIR, BIN, BIN), stdin=open(AGENT, "rb").read())
out = vm("sudo %s --dir %s enroll --server http://127.0.0.1:%d --token %s --allow-http 2>&1 | tail -n 2" % (BIN, DIR, a.device_port, tok["token"]))
print(out)
for i in (1, 2):
    t0 = time.time()
    out = sync()
    print("sync %d took %.0f s" % (i, time.time() - t0))
print(out)
check(vm("true; echo ok") == "ok", "SSH still works after hardening")

# ---- 3. compliance result ----
devs = [d for d in api("GET", "/devices?limit=200")["items"] if d.get("device_group_id") == group["id"] and d.get("status") != "retired"]
if len(devs) != 1:
    stop("the test device didn't enroll")
check(True, "test device enrolled")
res = api("GET", "/compliance/results?device_id=%s&setting_id=%s" % (devs[0]["id"], compliance["id"]))
rules = {r["rule_id"]: r for r in res.get("rules") or []}
check(len(rules) == len(profile["rules"]), "compliance result has all %d rules (%d)" % (len(profile["rules"]), len(rules)))
counts = {}
for r in rules.values():
    counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
print("outcomes:", counts)
bad = [r for rid, r in rules.items() if rid in enforced and r["outcome"] != "pass"]
missing = sorted(enforced - set(rules))
for r in bad:
    print("   enforced but not passing: %s %s actual=%r detail=%r" % (r["rule_id"], r["outcome"], r.get("actual"), r.get("detail")))
check(not bad and not missing, "every enforced rule passes (%d of %d)%s" % (len(enforced) - len(bad) - len(missing), len(enforced), " no result: %s" % missing if missing else ""))
if units:
    states = unit_states()
    wrong = {}
    for u, v in units.items():
        if u in installed:
            want_on = v["startup"] == "enabled"
            props = states[u][1:]
            if ("active" in props) != want_on or ("enabled" in props) != want_on:
                wrong[u] = props
    check(not wrong, "systemd agrees for the %d installed services %s" % (len(installed), wrong or ""))
    lost = {rid: rules.get(rid, {}).get("outcome") for rid, u in service_rules.items()
            if rules.get(rid, {}).get("outcome") != "pass" and (u in installed or units[u]["startup"] != "enabled")}
    check(not lost, "every service rule passes (%d rules) %s" % (len(service_rules), lost or ""))
    print("services to keep on that aren't installed:", sorted(u for u in units if units[u]["startup"] == "enabled" and u not in installed) or "none")
errors = [rid for rid, r in rules.items() if r["outcome"] == "error"]
print("rules the agent couldn't test: %s" % (", ".join(sorted(errors)) or "none"))
report_only = [rid for rid, r in rules.items() if rid not in enforced and rid not in service_rules and r["outcome"] == "fail"]
print("report-only rules failing (expected, fix by hand): %s" % (", ".join(sorted(report_only)) or "none"))
after = {k: vm(c) for k, c in PROBES.items()}
print("applied:", after)
check(after["send_redirects"] == "0" and after["accept_redirects"] == "0" and after["log_martians"] == "1", "kernel parameters set")
check(after["PASS_MAX_DAYS"].split()[-1:] == [str(max_age)], "PASS_MAX_DAYS %d" % max_age)
check(after["pwquality drop-in"] == "present", "pwquality drop-in written")

# ---- 4. dropped: values come back, then unenroll ----
api("POST", "/policies/%s/versions" % pol["id"], {"settings": []})
api("PUT", "/device-groups/%s/policies" % group["id"], {"assignments": [{"policy_id": pol["id"], "version": 2, "priority": 10}]})
sync()
restored = {k: vm(c) for k, c in PROBES.items()}
for k in PROBES:
    check(restored[k] == before[k], "%s back to %r (is %r)" % (k, before[k], restored[k]))
if units:
    back = unit_states()
    differs = {u: (units_before[u], back.get(u)) for u in installed if back.get(u) != units_before[u]}
    check(not differs, "every service is as it was before %s" % (differs or ""))
    remove_nginx()
api("POST", "/devices/%s/commands" % devs[0]["id"], {"type": "unenroll", "params": {"keep_agent": True}})
sync()
vm("sudo rm -rf %s /usr/local/lib/mdm-cis" % DIR)
tunnel.kill()
print("== CIS template %s: %d passed, %d failed" % (a.template, passed, failed))
sys.exit(1 if failed else 0)
