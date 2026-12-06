#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: Windows service hardening (contract §26, docs/SERVICE-HARDENING.md) on the Windows 11
lab VM, the exit tests of docs/design/windows-service-hardening.md that a second agent can run.
Uses its own test server (default API http://127.0.0.1:8180, device API :8181, as for
lab-win-cis-test.py) and a second agent instance on the VM with its own state directory, run as
LocalSystem: the VM's MyDMAgent service is pointed at the test agent and its state folder for
the run (only the real service protects itself, so the lock and the watchdog act on it) and put
back afterwards; rounds on demand run through a scheduled task.
  1. publishing a policy that disables Dnscache is refused (critical service);
  2. the workstation template (services off, agent protection on) plus Print Spooler off and
     Security Center (protected by Windows) to automatic start, and a higher-priority policy that
     keeps Print Spooler on; enroll, sync twice;
  3. the template's services are disabled and stopped at once, Print Spooler keeps running;
  4. a service started by hand is stopped and disabled again at the next round;
  5. agent protection: an administrator can't reconfigure MyDMAgent, the watchdog task exists;
  6. with --reboot: the VM restarts, and settings that waited for it (pending_reboot) are
     compliant afterwards;
  7. with --kill: the agent's process killed by an administrator is back within two minutes;
  8. with --safe-apply: with the server cut off right after a service change, the agent puts the
     service back once safe apply's time (1 minute here) has passed, and reports it rolled back;
  9. both policies dropped: start types, the service permissions and the task are back.
  --template windows-services-server --vm <server VM> runs the same on Windows Server.
  python server/deploy/lab-win-services-test.py [--vm 192.168.243.132] [--agent path\\to\\mdm-agent.exe] [--reboot]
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
p = argparse.ArgumentParser()
p.add_argument("--vm", default="192.168.243.132")
p.add_argument("--api", default="http://127.0.0.1:8180/api/v1")
p.add_argument("--server", default="http://127.0.0.1:18181", help="device API as the VM sees it (through ssh -R)")
p.add_argument("--device-port", type=int, default=8181)
p.add_argument("--lab", default=os.path.join(ROOT, ".lab"))
p.add_argument("--key", default=None)
p.add_argument("--agent", default=os.path.join(ROOT, "server", "target", "release", "mdm-agent.exe"))
p.add_argument("--reboot", action="store_true", help="restart the VM to check settings that wait for it")
p.add_argument("--kill", action="store_true", help="kill the agent's process and check it comes back")
p.add_argument("--safe-apply", action="store_true", help="cut the server off after a change and check it is undone")
p.add_argument("--template", default="windows-services-workstation")
a = p.parse_args()
ADMIN = open(os.path.join(a.lab, "admin.txt")).read().strip()
KEY = a.key or os.path.join(ROOT, ".lab", "vm_ed25519")
if not os.path.exists(KEY):
    KEY = os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519")
DIR = r"C:\ProgramData\MDM-svc"
EXE = r"C:\Users\lab\mdm-agent-svc.exe"
TEMPLATE = a.template
PROBES = ["RemoteRegistry", "SSDPSRV", "XblGameSave", "lltdsvc", "Spooler", "wscsvc", "TapiSrv"]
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


def api_status(method, path, body=None):
    try:
        return 200, api(method, path, body)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def ssh_args():
    return ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no"]


def vm(script, timeout=1800):
    r = subprocess.run(["ssh", *ssh_args(), "lab@" + a.vm, script], capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip()


def tunnel():
    return subprocess.Popen(["ssh", *ssh_args(), "-o", "ExitOnForwardFailure=yes", "-N", "-R",
                             "18181:127.0.0.1:%d" % a.device_port, "lab@" + a.vm],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def agent_sync():
    log = r"C:\ProgramData\MDM-svc-sync.log"
    return vm("$a = New-ScheduledTaskAction -Execute cmd.exe -Argument '/c \"\"%s\" --dir \"%s\" sync > \"%s\" 2>&1\"'; "
              "Register-ScheduledTask -TaskName MyDMSvcSync -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null; "
              "Start-ScheduledTask MyDMSvcSync; Start-Sleep 2; "
              "while ((Get-ScheduledTask MyDMSvcSync).State -eq 'Running') { Start-Sleep 2 }; "
              "Unregister-ScheduledTask MyDMSvcSync -Confirm:$false; Get-Content '%s' -Raw; Remove-Item '%s'"
              % (EXE, DIR, log, log, log), timeout=3600)


def svc(name):
    """(start type, state) as the SCM reports them, e.g. ('Disabled', 'Stopped'); '' when absent."""
    out = vm("$s = Get-Service -Name '%s' -ErrorAction SilentlyContinue; if ($s) { \"$($s.StartType)|$($s.Status)\" }" % name)
    return tuple(out.split("|")) if "|" in out else ("", "")


def sdshow(name):
    return vm("sc.exe sdshow %s" % name).strip()


def task_exists():
    return "Agent watchdog" in vm("schtasks /query /tn '\\MyDM\\Agent watchdog' 2>&1")


def latest_states(device_id):
    reps = api("GET", "/devices/%s/reports?limit=1" % device_id) or []
    rep = reps[0] if reps else {"settings": []}
    return {(s["type"], s["id"]): (s["state"], s.get("detail") or "") for s in rep["settings"]}


# ---- 1. a critical service can't be turned off ----
stamp = time.strftime("%H%M%S")
bad = api("POST", "/policies", {"name": "Services lab refused " + stamp})
code, body = api_status("POST", "/policies/%s/versions" % bad["id"], {"settings": [
    {"type": "windows.service@1", "id": "dnscache", "value": {"name": "Dnscache", "startup": "disabled", "state": "stopped"}}]})
check(code == 400, "disabling Dnscache is refused at publish (%s: %s)" % (code, str(body)[:160]))

# ---- 2. template + Print Spooler off, and a higher-priority override keeping it on ----
t = api("GET", "/policy-templates/" + TEMPLATE)
# Plus Print Spooler off (kept on by the override), and Security Center from delayed to plain
# automatic start: Windows protects that service, so the change waits for a restart.
extra = [{"type": "windows.service@1", "id": "spooler",
          "value": {"name": "Spooler", "startup": "disabled", "state": "stopped"}},
         {"type": "windows.service@1", "id": "wscsvc",
          "value": {"name": "wscsvc", "startup": "automatic"}}]
# The server template already turns Print Spooler off (servers and domain controllers).
settings = [x for x in t["settings"] if (x["type"], x["id"]) not in {(e["type"], e["id"]) for e in extra}] + extra
group = api("POST", "/device-groups", {"name": "Services lab " + stamp})
pol = api("POST", "/policies", {"name": t["name"] + " " + stamp})
code, v = api_status("POST", "/policies/%s/versions" % pol["id"], {"settings": settings})
if code == 400 and "confirm_warnings" in str(v):
    print("   publish warns:", str(v)[:300])
    v = api("POST", "/policies/%s/versions" % pol["id"], {"settings": settings, "confirm_warnings": True})
check(isinstance(v, dict) and v.get("version") == 1, "template published as v1")
over = api("POST", "/policies", {"name": "Keep Print Spooler " + stamp})
api("POST", "/policies/%s/versions" % over["id"], {"settings": [
    {"type": "windows.service@1", "id": "spooler", "value": {"name": "Spooler", "startup": "automatic", "state": "running"}}]})
api("PUT", "/device-groups/%s/policies" % group["id"], {"assignments": [
    {"policy_id": pol["id"], "version": 1, "priority": 10},
    {"policy_id": over["id"], "version": 1, "priority": 20}]})
tok = api("POST", "/enrollment-tokens", {"device_group_id": group["id"], "platform": "windows", "description": "services lab"})

before = {n: svc(n) for n in PROBES}
sd_before = sdshow("MyDMAgent")
task_before = task_exists()
print("before:", before, "watchdog task:", task_before)
tun = tunnel()
time.sleep(5)
vm("Stop-Service MyDMAgent -ErrorAction SilentlyContinue")
subprocess.run(["scp", "-q", *ssh_args(), a.agent, "lab@%s:C:/Users/lab/mdm-agent-svc.exe" % a.vm], check=True)
out = vm("& '%s' --dir '%s' enroll --server %s --token %s --allow-http --reenroll 2>&1" % (EXE, DIR, a.server, tok["token"]))
print(out.splitlines()[-1] if out else "(no output)")
# The VM's MyDMAgent service runs the test agent on the test state folder for the run.
SVC_KEY = r"HKLM:\SYSTEM\CurrentControlSet\Services\MyDMAgent"
bin_before = vm("(Get-ItemProperty '%s').ImagePath" % SVC_KEY)
vm("Set-ItemProperty '%s' ImagePath '\"%s\" service'; "
   "New-ItemProperty '%s' Environment -PropertyType MultiString -Value 'MDM_AGENT_DIR=%s' -Force | Out-Null; "
   "Start-Service MyDMAgent" % (SVC_KEY, EXE, SVC_KEY, DIR))
print("MyDMAgent now runs the test agent (was %s)" % bin_before)
for i in (1, 2):
    t0 = time.time()
    out = agent_sync()
    print("sync %d took %.0f s" % (i, time.time() - t0))
print("\n".join(out.splitlines()[-12:]))
check(vm("whoami") != "", "SSH still works after hardening")
devs = [d for d in api("GET", "/devices?limit=200")["items"] if d.get("device_group_id") == group["id"] and d.get("status") != "retired"]
check(len(devs) == 1, "test device enrolled")
dev = devs[0]["id"] if devs else None

# ---- 3. services off at once, Print Spooler kept on ----
after = {n: svc(n) for n in PROBES}
print("after:", after)
turned_off = {x["value"]["name"] for x in t["settings"] if x["type"] == "windows.service@1"
              and x["value"].get("startup") == "disabled" and not x["value"].get("os", {}).get("roles")}
for n in [x for x in ["RemoteRegistry", "SSDPSRV", "lltdsvc"] if x in turned_off]:
    if before[n][0]:
        check(after[n] == ("Disabled", "Stopped"), "%s disabled and stopped without a reboot (is %s)" % (n, after[n]))
check(after["Spooler"][1] == "Running" and after["Spooler"][0] == "Automatic", "Print Spooler kept running by the override (is %s)" % (after["Spooler"],))
states = latest_states(dev) if dev else {}
svc_states = {k[1]: s for k, s in states.items() if k[0].startswith("windows.service@")}
pending = [k for k, (st, d) in svc_states.items() if d.startswith("pending_reboot")]
bad_states = {k: s for k, s in svc_states.items() if s[0] not in ("compliant", "pending")}
print("service settings: %d reported, pending reboot: %s" % (len(svc_states), pending or "none"))
check(not bad_states, "every service setting compliant or waiting for a restart (%s)" % (bad_states or "ok"))
prot = states.get(("mdm.agent_protection@1", "default")) or next((s for k, s in states.items() if k[0].startswith("mdm.agent_protection@")), None)
check(prot is not None and prot[0] == "compliant", "agent protection setting compliant (%s)" % (prot,))

# ---- 4. drift: a service started by hand is put back ----
vm("sc.exe config SSDPSRV start= demand | Out-Null; sc.exe start SSDPSRV | Out-Null")
check(svc("SSDPSRV")[1] in ("Running", "StartPending"), "SSDPSRV started by hand")
agent_sync()
check(svc("SSDPSRV") == ("Disabled", "Stopped"), "SSDPSRV disabled and stopped again at the next round (is %s)" % (svc("SSDPSRV"),))

# ---- 5. agent protection: the lock and the watchdog ----
cfg = vm("sc.exe config MyDMAgent start= disabled 2>&1")
check("FAILED 5" in cfg or "Access is denied" in cfg or "access denied" in cfg.lower(), "an administrator can't reconfigure MyDMAgent (%s)" % cfg.splitlines()[-1:] )
check(task_exists(), "watchdog task \\MyDM\\Agent watchdog exists")
check(sdshow("MyDMAgent") != sd_before, "MyDMAgent's permissions changed by the lock")

# ---- 6. settings that wait for a restart ----
if a.reboot and pending:
    tun.terminate()
    vm("shutdown /r /t 0")
    time.sleep(60)
    for _ in range(60):
        if vm("whoami"):
            break
        time.sleep(10)
    tun = tunnel()
    time.sleep(5)
    agent_sync()
    states = latest_states(dev)
    check(svc("wscsvc")[0] == "Automatic", "Security Center starts automatically after the restart (is %s)" % (svc("wscsvc"),))
    still = [k for k in pending if states.get(("windows.service@1", k), ("", ""))[1].startswith("pending_reboot")]
    check(not still, "settings that waited for a restart are compliant after it (%s)" % (still or "ok"))
elif pending:
    print("   (run with --reboot to check the %d settings that wait for a restart)" % len(pending))

# ---- 7. a killed agent comes back ----
if a.kill:
    vm("Stop-Process -Name mdm-agent-svc -Force -ErrorAction SilentlyContinue")
    time.sleep(5)
    back = False
    for _ in range(24):
        if svc("MyDMAgent")[1] == "Running":
            back = True
            break
        time.sleep(5)
    check(back, "the agent's process killed by an administrator is running again within two minutes (recovery actions)")

# ---- 8. safe apply: a change followed by lost contact is undone ----
if a.safe_apply:
    # One minute of safe apply and a one-minute poll interval for this group, then a new policy
    # that turns Telephony off; the server is cut off right after the round that applies it.
    api("PATCH", "/settings/groups/%s" % group["id"], {"values": {"agent.safe_apply_minutes": 1, "agent.poll_interval_secs": 60}})
    agent_sync()
    tapi_before = svc("TapiSrv")
    cut = api("POST", "/policies", {"name": "Safe apply " + stamp})
    api("POST", "/policies/%s/versions" % cut["id"], {"settings": [
        {"type": "windows.service@1", "id": "tapisrv", "value": {"name": "TapiSrv", "startup": "disabled", "state": "stopped"}}]})
    mf = api("GET", "/device-groups/%s/policies" % group["id"])
    current = [{"policy_id": x["policy_id"], "version": x["version"], "priority": x["priority"]}
               for x in (mf.get("assignments") if isinstance(mf, dict) else mf) or []]
    api("PUT", "/device-groups/%s/policies" % group["id"], {"assignments": current + [
        {"policy_id": cut["id"], "version": 1, "priority": 30}]})
    agent_sync()
    check(svc("TapiSrv")[0] == "Disabled", "Telephony disabled by the new policy (is %s)" % (svc("TapiSrv"),))
    tun.terminate()
    t0 = time.time()
    undone = False
    while time.time() - t0 < 900:
        if svc("TapiSrv")[0] == tapi_before[0]:
            undone = True
            break
        time.sleep(15)
    check(undone, "Telephony put back to %s by safe apply after %.0f s without the server (is %s)" % (tapi_before[0], time.time() - t0, svc("TapiSrv")))
    tun = tunnel()
    time.sleep(5)
    agent_sync()
    st = latest_states(dev).get(("windows.service@1", "tapisrv"), ("", ""))
    check(st[0] == "failed" and st[1].startswith("rolled_back"), "the setting is reported rolled back (%s)" % (st,))
    check(svc("TapiSrv")[0] == tapi_before[0], "and stays put back while the same value is held (is %s)" % (svc("TapiSrv"),))
    api("PUT", "/device-groups/%s/policies" % group["id"], {"assignments": current})
    agent_sync()

# ---- 9. dropped: everything back ----
# The lock and the task are lifted by the service's own round (a hand-run sync leaves them, and
# the lock refuses an administrator's restart): a one-minute poll interval brings that round soon.
api("PATCH", "/settings/groups/%s" % group["id"], {"values": {"agent.poll_interval_secs": 60}})
agent_sync()
for pid in (pol["id"], over["id"]):
    api("POST", "/policies/%s/versions" % pid, {"settings": []})
api("PUT", "/device-groups/%s/policies" % group["id"], {"assignments": [
    {"policy_id": pol["id"], "version": 2, "priority": 10},
    {"policy_id": over["id"], "version": 2, "priority": 20}]})
agent_sync()
for _ in range(60):
    if sdshow("MyDMAgent") == sd_before and task_exists() == task_before:
        break
    time.sleep(5)
restored = {n: svc(n) for n in PROBES}
print("restored:", restored)
for n in PROBES:
    check(restored[n][0] == before[n][0], "%s start type back to %r (is %r)" % (n, before[n][0], restored[n][0]))
check(sdshow("MyDMAgent") == sd_before, "MyDMAgent's permissions back")
check(task_exists() == task_before, "watchdog task back to %s" % ("present" if task_before else "absent"))

vm("Stop-Service MyDMAgent -Force -ErrorAction SilentlyContinue; "
   "Set-ItemProperty '%s' ImagePath '%s'; Remove-ItemProperty '%s' Environment -ErrorAction SilentlyContinue; "
   "Remove-Item -Recurse -Force '%s','%s' -ErrorAction SilentlyContinue; Start-Service MyDMAgent -ErrorAction SilentlyContinue"
   % (SVC_KEY, bin_before.replace("'", "''"), SVC_KEY, DIR, EXE))
tun.terminate()
print("== service hardening: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
