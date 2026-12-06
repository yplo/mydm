#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: a CIS hardening template or a Microsoft security baseline template (ms-baseline-*,
docs/CIS-HARDENING.md) on the Windows 11 lab VM.

Uses its own test server (default API http://127.0.0.1:8180, device API :8181; e.g. lab-run.sh
with LAB=<worktree>/.lab and its own database) and a second agent instance on the VM with its own
state directory, run as LocalSystem through a scheduled task, so the VM's real enrollment is left
alone (its service is stopped during the run).

  1. publishes the template the way the console does (summary, then the template by id), with lab
     tailoring that keeps SSH working: local accounts keep network sign-in, and local firewall
     rules keep applying on the Public profile (the VM's NAT network is Public);
  2. records a few values, enrolls the second instance and syncs twice (the compliance profile
     tests after the policy change);
  3. reads the compliance result: every rule with a remediation (enforced by the template's
     settings) must pass; report-only failures are listed, not counted;
  4. publishes an empty version: the recorded values must come back.

  python server/deploy/lab-win-cis-test.py [--template cis-windows11-l1] [--vm 192.168.243.132]
      [--agent path\\to\\mdm-agent.exe]
"""
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
p = argparse.ArgumentParser()
p.add_argument("--template", default="cis-windows11-l1")
p.add_argument("--vm", default="192.168.243.132")
p.add_argument("--api", default="http://127.0.0.1:8180/api/v1")
p.add_argument("--server", default="http://127.0.0.1:18181", help="device API as the VM sees it (through ssh -R)")
p.add_argument("--device-port", type=int, default=8181)
p.add_argument("--lab", default=os.path.join(ROOT, ".lab"))
p.add_argument("--key", default=None)
p.add_argument("--agent", default=os.path.join(ROOT, "server", "target", "release", "mdm-agent.exe"))
a = p.parse_args()

ADMIN = open(os.path.join(a.lab, "admin.txt")).read().strip()
KEY = a.key or os.path.join(ROOT, ".lab", "vm_ed25519")
if not os.path.exists(KEY):
    KEY = os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519")
DIR = r"C:\ProgramData\MDM-cis"
EXE = r"C:\Users\lab\mdm-agent-cis.exe"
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


def ssh_args():
    return ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no"]


def vm(script, timeout=1800):
    r = subprocess.run(["ssh", *ssh_args(), "lab@" + a.vm, script], capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip()


def agent_sync():
    log = r"C:\ProgramData\MDM-cis-sync.log"
    return vm("$a = New-ScheduledTaskAction -Execute cmd.exe -Argument '/c \"\"%s\" --dir \"%s\" sync > \"%s\" 2>&1\"'; "
              "Register-ScheduledTask -TaskName MyDMCisSync -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null; "
              "Start-ScheduledTask MyDMCisSync; Start-Sleep 2; "
              "while ((Get-ScheduledTask MyDMCisSync).State -eq 'Running') { Start-Sleep 2 }; "
              "Unregister-ScheduledTask MyDMCisSync -Confirm:$false; Get-Content '%s' -Raw; Remove-Item '%s'"
              % (EXE, DIR, log, log, log), timeout=3600)


def reg(key, name):
    return vm("(Get-ItemProperty -Path 'Registry::HKEY_LOCAL_MACHINE\\%s' -Name '%s' -ErrorAction SilentlyContinue).'%s'" % (key, name, name))


def secpol(key):
    return vm("secedit /export /cfg C:\\Windows\\Temp\\cis.inf /quiet | Out-Null; "
              "(Get-Content C:\\Windows\\Temp\\cis.inf | Select-String '^%s\\s*=').Line; Remove-Item C:\\Windows\\Temp\\cis.inf" % key)


# ---- 1. the template, with lab tailoring ----
summary = {t["id"]: t for t in api("GET", "/policy-templates?summary=true")["items"]}
check(a.template in summary and "settings" not in summary[a.template], "summary lists %s without settings" % a.template)
t = api("GET", "/policy-templates/" + a.template)
settings = t["settings"]
LAB_OFF = {
    "ur-deny-network": "lab: SSH to the VM signs in with a local account",
    "fw-public-local-rules": "lab: the VM's NAT network is Public and SSH is allowed by a local firewall rule",
    "fw-public-local-ipsec": "lab: as above",
    # The same three in the Microsoft security baseline templates (ms-baseline-*).
    "secedit:privilege rights:sedenynetworklogonright": "lab: SSH to the VM signs in with a local account",
    "reg:software\\policies\\microsoft\\windowsfirewall\\publicprofile\\allowlocalpolicymerge": "lab: the VM's NAT network is Public and SSH is allowed by a local firewall rule",
    "reg:software\\policies\\microsoft\\windowsfirewall\\publicprofile\\allowlocalipsecpolicymerge": "lab: as above",
}
for s in settings:
    v = s["value"]
    if s["type"] == "windows.security_policy@1":
        v["user_rights"] = [r for r in v.get("user_rights", []) if r["right"] != "SeDenyNetworkLogonRight"]
    if s["type"] == "windows.group_policy@1" and v.get("scope", "machine") == "machine":
        v["values"] = [x for x in v["values"] if x["name"] not in ("AllowLocalPolicyMerge", "AllowLocalIPsecPolicyMerge")]
    if s["type"] == "desktop.compliance_profile@1":
        ids = {r["id"] for r in v["profile"]["rules"]}
        v["profile"]["tailoring"] = [{"rule_id": r, "enabled": False, "reason": why} for r, why in LAB_OFF.items() if r in ids]
profile_setting = next(s for s in settings if s["type"] == "desktop.compliance_profile@1")
profile = profile_setting["value"]["profile"]
enforced = {r["id"] for r in profile["rules"] if r.get("remediation") and r["id"] not in LAB_OFF}
print("%s: %d rules, %d enforced" % (a.template, len(profile["rules"]), len(enforced)))

stamp = time.strftime("%H%M%S")
group = api("POST", "/device-groups", {"name": "CIS lab " + stamp})
pol = api("POST", "/policies", {"name": t["name"] + " " + stamp, "description": t.get("description")})
v1 = api("POST", "/policies/%s/versions" % pol["id"], {"settings": settings})
check(v1["version"] == 1, "template published as v1")
api("PUT", "/device-groups/%s/policies" % group["id"], {"assignments": [{"policy_id": pol["id"], "version": 1, "priority": 10}]})
tok = api("POST", "/enrollment-tokens", {"device_group_id": group["id"], "platform": "windows", "description": "CIS lab test"})

# ---- 2. values before, second agent ----
PROBES = {
    "LmCompatibilityLevel": lambda: reg(r"SYSTEM\CurrentControlSet\Control\Lsa", "LmCompatibilityLevel"),
    "InactivityTimeoutSecs": lambda: reg(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "InactivityTimeoutSecs"),
    "NoDriveTypeAutoRun": lambda: reg(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun"),
    "MinimumPasswordLength": lambda: secpol("MinimumPasswordLength"),
    "SeDebugPrivilege": lambda: secpol("SeDebugPrivilege"),
    "XblGameSave start": lambda: reg(r"SYSTEM\CurrentControlSet\Services\XblGameSave", "Start"),
}
before = {k: f() for k, f in PROBES.items()}
print("before:", before)

subprocess.Popen(["ssh", *ssh_args(), "-o", "ExitOnForwardFailure=yes", "-N", "-R",
                  "18181:127.0.0.1:%d" % a.device_port, "lab@" + a.vm], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(5)
vm("Stop-Service MyDMAgent -ErrorAction SilentlyContinue")
subprocess.run(["scp", "-q", *ssh_args(), a.agent, "lab@%s:C:/Users/lab/mdm-agent-cis.exe" % a.vm], check=True)
out = vm("& '%s' --dir '%s' enroll --server %s --token %s --allow-http --reenroll 2>&1" % (EXE, DIR, a.server, tok["token"]))
print(out.splitlines()[-1] if out else "(no output)")
for i in (1, 2):
    t0 = time.time()
    out = agent_sync()
    print("sync %d took %.0f s" % (i, time.time() - t0))
print("\n".join(out.splitlines()[-25:]))
check(vm("whoami") != "", "SSH still works after hardening")

# ---- 3. compliance result ----
devs = [d for d in api("GET", "/devices?limit=200")["items"] if d.get("device_group_id") == group["id"] and d.get("status") != "retired"]
check(len(devs) == 1, "test device enrolled")
res = api("GET", "/compliance/results?device_id=%s&setting_id=%s" % (devs[0]["id"], profile_setting["id"])) if devs else {"rules": []}
rules = {r["rule_id"]: r for r in res.get("rules", [])}
check(len(rules) >= len(enforced), "compliance result has %d rules" % len(rules))
counts = {}
for r in rules.values():
    counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
print("outcomes:", counts)
bad = [r for rid, r in rules.items() if rid in enforced and r["outcome"] != "pass"]
for r in bad:
    print("   enforced but not passing: %s %s actual=%r detail=%r" % (r["rule_id"], r["outcome"], r.get("actual"), r.get("detail")))
check(not bad, "every enforced rule passes (%d of %d)" % (len(enforced) - len(bad), len(enforced)))
report_only = [rid for rid, r in rules.items() if rid not in enforced and r["outcome"] == "fail"]
print("report-only rules failing (expected, fix by hand): %s" % (", ".join(sorted(report_only)) or "none"))
after = {k: f() for k, f in PROBES.items()}
print("applied:", after)
check(after["LmCompatibilityLevel"] == "5", "NTLMv2 only")
check(after["InactivityTimeoutSecs"] == "900", "inactivity lock 900 s")
check(after["NoDriveTypeAutoRun"] == "255", "AutoPlay off")
check("14" in (after["MinimumPasswordLength"] or ""), "password length 14")

# ---- 4. dropped: values come back ----
api("POST", "/policies/%s/versions" % pol["id"], {"settings": []})
api("PUT", "/device-groups/%s/policies" % group["id"], {"assignments": [{"policy_id": pol["id"], "version": 2, "priority": 10}]})
agent_sync()
restored = {k: f() for k, f in PROBES.items()}
for k in PROBES:
    check(restored[k] == before[k], "%s back to %r (is %r)" % (k, before[k], restored[k]))

vm("Remove-Item -Recurse -Force '%s','%s' -ErrorAction SilentlyContinue; Start-Service MyDMAgent -ErrorAction SilentlyContinue" % (DIR, EXE))
print("== CIS template %s: %d passed, %d failed" % (a.template, passed, failed))
sys.exit(1 if failed else 0)
