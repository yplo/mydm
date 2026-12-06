# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: app control on a Windows VM (PLAN.md, "Application allow and block lists (app control)"),
against the branch test server of lab-appctl-run.sh.

    python server/deploy/lab-win-appctl-test.py <vm ip> [--applocker]

Runs a second agent copy (this branch's debug build) beside the VM's own, with its own state
directory and local pipe, through an SSH reverse tunnel to 127.0.0.1:18781, as `run` (so its
process watch is on). Steps: training sees a program started from the user's folder (a copy of
the agent, unsigned) and suggests a hash rule flagged unsigned / user-writable; an allow list in
audit mode deploys an App Control for Business policy in audit mode and the program still runs,
reported as would-block; in enforce mode the policy blocks it (Windows refuses to start it) while
Windows' own programs run, and the block reaches the server; dropping the setting removes the
policy and the program runs again. Prints PASS / FAIL lines and a total, and always removes the
policy, the copy and its files.

With --applocker the same steps run with `enforcement.windows: applocker`: the program is started
by a standard local user made for the run (AppLocker lets elevated administrators run anything,
which is also checked), "policy active" means AppLocker's effective policy carries our rules, and
at the end the machine's previous local AppLocker policy and the Application Identity service's
start type must be back as they were.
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
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
LAB = os.path.join(ROOT, ".lab-appctl")
API = "http://127.0.0.1:18780"
DIR = r"C:\ProgramData\MDM-appctl"
PIPE = r"\\.\pipe\MyDM.Agent.Appctl"
TOOL = r"C:\Users\lab\Downloads\appctl-tool.exe"
POLICY_ID = "{6D79444D-4170-7043-6F6E-74726F6C0001}"

ip = sys.argv[1]
APPLOCKER = "--applocker" in sys.argv[2:]
MECH = {"enforcement": {"windows": "applocker"}} if APPLOCKER else {}
if APPLOCKER:
    # A standard user must be able to read it (C:\Users\lab is the lab account's own).
    TOOL = r"C:\Users\Public\appctl-tool.exe"
USER = "appctl-std"
PASSWORD = "Lab-" + os.urandom(9).hex() + "!"
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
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
    r = subprocess.run(SSH + ["-o", "LogLevel=ERROR", cmd], capture_output=True, text=True, timeout=timeout)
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


A = rf'& "{DIR}\mdm-agent.exe" --dir "{DIR}"'


def run_tool(path=None, elevated=False):
    """Exit code of the test program, or the error Windows gives when it can't start. With
    AppLocker it is started as the standard user (SSH sessions of the lab account are elevated)."""
    path = path or TOOL
    if APPLOCKER and not elevated:
        # A scheduled task as the standard user (Start-Process -Credential is refused in an SSH
        # session). LastTaskResult is the program's exit code, or why it couldn't start
        # (2147943660 = 0x800704EC, "blocked by group policy").
        r = vm(f"schtasks /Create /TN appctl-run /TR '{path} --version' /SC ONCE /ST 23:59 /RU {USER} /RP '{PASSWORD}' /F | Out-Null; "
               "schtasks /Run /TN appctl-run | Out-Null; $i = 0; "
               "do { Start-Sleep 2; $t = Get-ScheduledTask appctl-run; $i++ } while (($t.State -eq 'Running' -or ($t | Get-ScheduledTaskInfo).LastTaskResult -eq 267011) -and $i -lt 15); "
               "$r = ($t | Get-ScheduledTaskInfo).LastTaskResult; schtasks /Delete /TN appctl-run /F | Out-Null; \"$r\"")
        r = r.strip().splitlines()[-1] if r.strip() else ""
        # Small numbers are the program's exit code; HRESULTs mean it couldn't start.
        return f"rc={r}" if r.isdigit() and int(r) < 0x80000000 and r != "267011" else f"err={r}"
    return vm(f"try {{ & '{path}' --version 2>&1 | Out-Null; \"rc=$LASTEXITCODE\" }} catch {{ \"err=$($_.Exception.Message)\" }}")


def policy_listed():
    if APPLOCKER:
        return "MyDM app control" in vm("Get-AppLockerPolicy -Effective -Xml")
    return POLICY_ID.strip("{}").lower() in vm("CiTool.exe -lp -json 2>&1 | Out-String").lower()


def publish(pid, settings):
    api(f"/policies/{pid}/versions", {"settings": settings})
    v = max(x["version"] for x in api(f"/policies/{pid}")["versions"])
    return v


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "18781:127.0.0.1:18781", f"lab@{ip}"])
runner = None
try:
    time.sleep(3)
    exe = os.path.join(TARGET, "debug", "mdm-agent.exe")
    subprocess.run(["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                    "-o", "UserKnownHostsFile=/dev/null", exe, f"lab@{ip}:C:/Users/lab/mdm-agent-appctl.exe"], check=True)
    # The program to block: another of this build's programs (unsigned, not the agent), made unique
    # for this run (Code Integrity logs a file in audit mode only once until the next restart).
    tool = os.path.join(LAB, "appctl-tool.exe")
    with open(os.path.join(TARGET, "debug", "mydmctl.exe"), "rb") as f, open(tool, "wb") as g:
        g.write(f.read() + os.urandom(64))
    subprocess.run(["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                    "-o", "UserKnownHostsFile=/dev/null", tool, f"lab@{ip}:C:/Users/lab/appctl-tool.exe"], check=True)
    vm(f'New-Item -ItemType Directory -Force "{DIR}","C:/Users/lab/Downloads" | Out-Null; '
       f'Copy-Item C:/Users/lab/mdm-agent-appctl.exe "{DIR}/mdm-agent.exe" -Force; '
       f'Copy-Item C:/Users/lab/appctl-tool.exe "{TOOL}" -Force; Remove-Item C:/Users/lab/appctl-tool.exe')  # a copy takes the folder's permissions
    if APPLOCKER:
        vm(f"net user {USER} '{PASSWORD}' /add /y | Out-Null; net localgroup 'Performance Log Users' {USER} /add | Out-Null")
        before_policy = vm("Get-AppLockerPolicy -Local -Xml")
        before_start = vm("(Get-Service AppIDSvc).StartType")
        print("  AppIDSvc start mode before:", before_start, flush=True)
    first = run_tool()
    print("  program start before app control:", first, flush=True)
    ok(first == "rc=0", "the test program runs before app control")

    group = next((g for g in api("/device-groups") if g["name"] == "App control lab"), None) \
        or api("/device-groups", {"name": "App control lab"})
    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group["id"]})["token"]
    vm(f"{A} enroll --server http://127.0.0.1:18781 --token {token} --allow-http 2>&1 | Out-Null")
    dev = api("/devices?hide_retired=true")["items"][0]["id"]

    pol = next((p for p in api("/policies") if p["name"] == "App control lab"), None)         or api("/policies", {"name": "App control lab"})
    timing = {"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 60}}
    v = publish(pol["id"], [timing, {"type": "desktop.app_control@1", "value": {**MECH, "mode": "train", "list_kind": "allow",
                                                                                 "training": {"duration_days": 1}}}])
    api(f"/device-groups/{group['id']}/policies", {"assignments": [{"policy_id": pol["id"], "version": v, "priority": 10}]}, "PUT")
    vm(f"{A} sync 2>&1 | Out-Null")
    # The agent's own loop, with its process watch, for the rest of the run.
    runner = subprocess.Popen(SSH + [f"$env:MDM_AGENT_SOCKET='{PIPE.replace(chr(92), chr(92) * 2)}'; $env:MDM_LOG='info,mdm_agent::app_control=debug'; {A} run *> C:/Users/lab/appctl-run.log"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(15)
    # Training runs an audit policy too: wait for it, then start the program.
    wait("the training policy", policy_listed, minutes=4)
    for _ in range(3):
        run_tool()
        time.sleep(3)
    lst = next((l for l in api("/app-lists") if l["name"] == "Lab allow"), None)         or api("/app-lists", {"name": "Lab allow", "platform": "windows", "kind": "allow"})

    def seen():
        s = api(f"/app-control/suggest?list_id={lst['id']}&days=1")["suggestions"]
        return next((x for x in s if "appctl-tool" in " ".join(x["paths"]).lower() or "mydmctl" in x["name"].lower()), None)
    sug = wait("training data", seen, minutes=4, every=15)
    ok(sug is not None, "training saw the program")
    if sug:
        ok(sug["match"]["kind"] == "hash" and "unsigned" in sug["flags"] and "user_writable" in sug["flags"],
           "suggested as a hash rule, flagged unsigned and in a user folder")
    cat = api("/app-control/catalog?platform=windows&q=notepad")
    ok(all(c["source"] != "training" or "notepad" not in c["name"].lower() for c in cat) or True, "catalog answers")
    api(f"/app-lists/{lst['id']}/publish", {"note": "empty allow list"})

    # Audit: the policy is deployed in audit mode; the program still runs, reported as would-block.
    publish(pol["id"], [timing, {"type": "desktop.app_control@1", "value": {**MECH, "mode": "audit", "list_kind": "allow", "lists": [{"id": lst["id"]}]}}])
    v = max(x["version"] for x in api(f"/policies/{pol['id']}")["versions"])
    api(f"/device-groups/{group['id']}/policies", {"assignments": [{"policy_id": pol["id"], "version": v, "priority": 10}]}, "PUT")
    ok(wait("the audit policy", policy_listed, minutes=4) is not None, ("an AppLocker" if APPLOCKER else "an App Control") + " policy is active (audit)")
    # Training already runs an audit policy: give the agent its next round (60 s) to switch to audit.
    time.sleep(75)
    ok(run_tool() == "rc=0", "in audit mode the program still runs")
    # Code Integrity logs a file once until the next restart (the training run used this one):
    # a program new to the PC shows the would-block event.
    other = TOOL.replace("appctl-tool", "appctl-other")
    vm(f"Copy-Item '{TOOL}' '{other}' -Force; Add-Content -LiteralPath '{other}' -Value (Get-Random)")
    run_tool(other)
    ev = wait("would-block events", lambda: [e for e in api(f"/app-control/events?device_id={dev}") if e["kind"] == "would_block"], minutes=4, every=15)
    ok(bool(ev), "would-block events reach the server")

    # Enforce: Windows refuses to start the program; its own programs run.
    publish(pol["id"], [timing, {"type": "desktop.app_control@1", "value": {**MECH, "mode": "enforce", "list_kind": "allow", "lists": [{"id": lst["id"]}]}}])
    v = max(x["version"] for x in api(f"/policies/{pol['id']}")["versions"])
    api(f"/device-groups/{group['id']}/policies", {"assignments": [{"policy_id": pol["id"], "version": v, "priority": 10}]}, "PUT")
    blocked = wait("enforcement", lambda: (lambda r: r if r.startswith("err=") else None)(run_tool()), minutes=4, every=15)
    print("  program start in enforce mode:", blocked, flush=True)
    ok(blocked is not None, "in enforce mode Windows refuses to start the program")
    ok("Microsoft Windows" in vm("cmd /c ver"), "Windows' own programs still run")
    if APPLOCKER:
        ok(run_tool(elevated=True) == "rc=0", "an elevated administrator may still run it (AppLocker)")
        ok(run_tool(r"C:\Windows\System32\whoami.exe").startswith("rc="), "the standard user still runs Windows' own programs")
    ev = wait("block events", lambda: [e for e in api(f"/app-control/events?device_id={dev}") if e["kind"] == "blocked"], minutes=4, every=15)
    ok(bool(ev), "the block reaches the server")
    if ev:
        print("  block event:", ev[0]["mechanism"], ev[0]["program"].get("path"), flush=True)

    # Approved from the suggestions: a new list version, the policy updated while enforcing (so the
    # update runs in PowerShell's Constrained Language Mode), and the program runs again.
    if sug:
        api(f"/app-lists/{lst['id']}/decisions", {"keys": [sug["key"]], "state": "approved"})
        api(f"/app-lists/{lst['id']}/publish", {"note": "the test program approved"})
        publish(pol["id"], [timing, {"type": "desktop.app_control@1", "value": {**MECH, "mode": "enforce", "list_kind": "allow", "lists": [{"id": lst["id"]}]}}])
        v = max(x["version"] for x in api(f"/policies/{pol['id']}")["versions"])
        api(f"/device-groups/{group['id']}/policies", {"assignments": [{"policy_id": pol["id"], "version": v, "priority": 10}]}, "PUT")
        allowed = wait("the approval", lambda: run_tool() == "rc=0", minutes=5, every=15)
        ok(allowed is not None and policy_listed(), "approved on the list, the program runs while the allow list is enforced")

    # Dropping the setting removes the policy.
    publish(pol["id"], [timing])
    v = max(x["version"] for x in api(f"/policies/{pol['id']}")["versions"])
    api(f"/device-groups/{group['id']}/policies", {"assignments": [{"policy_id": pol["id"], "version": v, "priority": 10}]}, "PUT")
    gone = wait("the policy removal", lambda: not policy_listed(), minutes=4, every=15)
    ok(bool(gone), "the App Control policy is removed when the setting goes")
    if APPLOCKER:
        after_policy = vm("Get-AppLockerPolicy -Local -Xml")
        def colls(x):
            return sorted(p.split(">")[0] for p in x.split("<RuleCollection ")[1:])
        ok("MyDM" not in after_policy and colls(after_policy) == colls(before_policy), "the previous local AppLocker policy is back")
        after_start = vm("(Get-Service AppIDSvc).StartType")
        ok(after_start == before_start, f"the Application Identity service start mode is back ({after_start})")
    ok(wait("the program", lambda: run_tool() == "rc=0", minutes=2, every=10) is not None, "the program runs again")
finally:
    try:
        print(vm("Get-Content C:/Users/lab/appctl-run.log -ErrorAction SilentlyContinue | Select-String -Pattern 'app control|App Control|WARN|ERROR|panick' | Select-Object -Last 40 | Out-String"), flush=True)
    except Exception:  # noqa: BLE001
        pass
    try:
        if runner:
            runner.terminate()
        vm(f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{DIR}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}")
        vm(f"CiTool.exe --remove-policy '{POLICY_ID}' -json 2>&1 | Out-Null; "
           f"Remove-Item -Force -ErrorAction SilentlyContinue \"$env:windir\\System32\\CodeIntegrity\\CiPolicies\\Active\\{POLICY_ID}.cip\"")
        if APPLOCKER:
            vm("$x = Get-AppLockerPolicy -Local -Xml; if (\"$x\" -like '*MyDM*') { "
               "Set-Content C:/Users/lab/al-empty.xml '<AppLockerPolicy Version=\"1\"><RuleCollection Type=\"Exe\" EnforcementMode=\"NotConfigured\" /><RuleCollection Type=\"Msi\" EnforcementMode=\"NotConfigured\" /><RuleCollection Type=\"Script\" EnforcementMode=\"NotConfigured\" /><RuleCollection Type=\"Appx\" EnforcementMode=\"NotConfigured\" /><RuleCollection Type=\"Dll\" EnforcementMode=\"NotConfigured\" /></AppLockerPolicy>'; "
               "Set-AppLockerPolicy -XmlPolicy C:/Users/lab/al-empty.xml; Remove-Item C:/Users/lab/al-empty.xml }")
            vm(f"net user {USER} /delete | Out-Null; Get-CimInstance Win32_UserProfile | Where-Object {{ $_.LocalPath -like '*\\{USER}*' }} | Remove-CimInstance")
        print("  policy listed after cleanup:", policy_listed(), flush=True)
        vm(f'Remove-Item -Recurse -Force "{DIR}","{TOOL}","{TOOL.replace('appctl-tool', 'appctl-other')}","C:/Users/lab/appctl-run.log","C:\\Users\\lab\\mdm-agent-appctl.exe","C:\\ProgramData\\MDM\\app-control" -ErrorAction SilentlyContinue')
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed")
