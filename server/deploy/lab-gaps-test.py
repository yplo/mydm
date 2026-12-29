#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
r"""Lab only: three things that had tests but no run on a real PC, on the lab VM mdm-win11 or
mdm-ubuntu.

    sh server/deploy/lab.sh build gaps
    CARGO_TARGET_DIR=... python server/deploy/lab-gaps-test.py --platform windows
    python server/deploy/lab-gaps-test.py --platform linux [--agent <static Linux agent>]

1. Scripts with `when: allowed` (docs/SCRIPTS.md, contract §32): a run waits while
   `mdm.update_schedule@1` says no and starts once it says yes; a `when: now` run isn't held; a run
   that waits past its expiry never runs; a policy script taken out of the policy while it waits is
   skipped.
2. Local accounts (contract §40): an account made, made an administrator and disabled, and deleted
   shows in the inventory section `local_accounts` within 10 minutes and one check-in, without a
   full inventory.
3. Windows only, compliance in enforce mode (`desktop.compliance_profile@1`, contract §20): audit
   scores and changes nothing, enforce applies the fixes the rules carry and the score rises, drift
   is put back at the next test, a rule under an exception is left alone, dropping the setting
   restores the values.

A run can't expire sooner than an hour after it was asked for, so this takes about 75 minutes a VM,
120 at most, plus up to 40 when the VM installs Windows updates at its start; `--no-expiry` leaves
that hour out, for the second platform. Run one platform
after the other: both use the lab server `labs/gaps.env`.

A second agent copy runs beside the VM's own over an SSH reverse tunnel. The script refuses a VM
that is claimed, running or open in Workstation; otherwise it claims it, takes a snapshot, starts
it, and at the end stops it, reverts to the snapshot and removes that, the claim, the server and
its database. Prints PASS / FAIL lines and a total.
"""
import argparse
import base64
import datetime
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.environ.get("LAB_MAIN", "F:/Development/mydm")
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
TOPIC = "gaps"
LAB = os.path.join(ROOT, ".lab-" + TOPIC)
PROGRAMS = os.environ.get("ProgramFiles", r"C:\Program Files")
VMRUN = os.environ.get("VMRUN", os.path.join(PROGRAMS, "VMware", "VMware Workstation", "vmrun.exe"))
VMS = r"E:\VirtualMachines\mydm-lab"
SNAP = "gaps-before"

p = argparse.ArgumentParser(description="Held scripts, local accounts and compliance enforce mode on a lab VM")
p.add_argument("--platform", required=True, choices=["windows", "linux"])
p.add_argument("--vm", help="folder name of the VM (default mdm-win11 or mdm-ubuntu)")
p.add_argument("--agent", help="agent to test (default: the debug build in CARGO_TARGET_DIR, or the newest static Linux agent in agent/dist)")
p.add_argument("--no-expiry", action="store_true", help="leave out the hour a held run takes to expire (the code is the same on both platforms)")
a = p.parse_args()
WIN = a.platform == "windows"
VM = a.vm or ("mdm-win11" if WIN else "mdm-ubuntu")
VMX = os.path.join(VMS, VM, VM + ".vmx")
CLAIM = os.path.join(VMS, VM + ".claim")
API_PORT = int(re.search(r"^API_PORT=(\d+)", open(os.path.join(HERE, "labs", TOPIC + ".env"), encoding="utf-8").read(), re.M).group(1))
DEVICE_PORT = API_PORT + 1
API = f"http://127.0.0.1:{API_PORT}/api/v1"

ACCOUNT = "mdmgap"
if WIN:
    DIR, BIN = r"C:\ProgramData\MDM-gaps", r"C:\Program Files\MDM-gaps"
    EXE = BIN + r"\mdm-agent.exe"
    MARK = "C:\\Windows\\Temp\\mdm-gaps-"
    BOOK = DIR + r"\scripts\book.json"
else:
    # In /usr/local/bin, where SELinux lets a service's program run unconfined (Rocky).
    DIR, EXE = "/var/lib/mdm-gaps", "/usr/local/bin/mdm-gaps-agent"
    MARK = "/var/tmp/mdm-gaps-"
    BOOK = DIR + "/scripts/book.json"
UNIT = "mdm-gaps"
REG = r"SOFTWARE\MyDMGapsLab"

POLL = 60  # the shortest check-in interval
ACCOUNTS = 600  # agent password_reset::ACCOUNTS_CHECK_SECS
EXPIRY = 3600  # the shortest scripts.command_expiry_hours
passed = failed = 0
# The run gives the VM back after this long, whatever it waits for: every command gets what is left.
END = time.time() + 60 * int(os.environ.get("LIMIT_MINUTES", "170"))
cleaning = False


def ok(cond, what):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what, flush=True)
    return bool(cond)


def limited(args, timeout=1200, **kw):
    left = 300 if cleaning else END - time.time()
    if left <= 0:
        raise TimeoutError("the run's time limit is reached")
    return subprocess.run(args, timeout=min(timeout, left), **kw)


def run(args, check=True, **kw):
    r = limited(args, capture_output=True, text=True, encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL, **kw)
    if check and r.returncode:
        raise RuntimeError(f"{args[:3]}: {r.stdout[-800:]}{r.stderr[-800:]}")
    return r.stdout.strip()


def lab_sh(cmd):
    limited([os.path.join(PROGRAMS, "Git", "bin", "bash.exe"), "server/deploy/lab.sh", cmd, TOPIC], cwd=ROOT, check=True)


def api(path, body=None, method=None):
    req = urllib.request.Request(API + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + admin, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{path}: {e.code} {e.read().decode(errors='replace')[:500]}") from e


def vmrun(*args, check=True):
    return run([VMRUN, *args], check)


def vm_busy():
    """Why the VM can't be taken, or None. VMware writes the owner's PID into its lock files."""
    listed = vmrun("list").lower()
    if VMX.lower() in listed:
        return "it is running"
    if listed.count(VMS.lower()) >= 2:
        return "two lab VMs run already"
    for d, _, files in os.walk(os.path.dirname(VMX)):
        for f in files:
            if f.endswith(".lck"):
                m = re.search(r"(\d+)-\d+\(vm", open(os.path.join(d, f), "rb").read().decode("latin1"))
                if m and f'"{m.group(1)}"' in run(["tasklist", "/fo", "csv", "/fi", f"PID eq {m.group(1)}"], check=False):
                    return f"process {m.group(1)} holds it"
    if SNAP in vmrun("listSnapshots", VMX):
        return f"it still has the snapshot {SNAP} of a run that was cut off: look at it, revert to it and delete it first"
    return None


# Git's ssh and scp: Windows' own refuse a key file other accounts may read.
os.environ["PATH"] = os.path.join(PROGRAMS, "Git", "usr", "bin") + os.pathsep + os.environ["PATH"]
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR", "-o", "ServerAliveInterval=15",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]


def address():
    """The VM's address. Addresses move between the lab VMs, so the PC that answers has to have this
    VM's network card. A VM may install Windows updates for a long time at its start."""
    text = open(VMX, encoding="utf-8", errors="replace").read()
    mac = re.search(r'^ethernet0\.(?:generatedAddress|address) = "([0-9a-fA-F:]{17})"', text, re.M).group(1).lower()
    leases = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "VMware", "vmnetdhcp.leases")
    said, end = "no address", time.time() + 40 * 60
    while time.time() < end:
        found = [vmrun("getGuestIPAddress", VMX, check=False)]
        if os.path.exists(leases):
            held = open(leases, encoding="utf-8", errors="replace").read()
            found += [m.group(1) for m in re.finditer(r"lease ([\d.]+) \{(.*?)\n\}", held, re.S) if mac in m.group(2).lower()][::-1]
        for ip in dict.fromkeys(found):
            if re.fullmatch(r"[\d.]+", ip):
                r = limited(["ssh", *OPTS, f"lab@{ip}", "getmac /fo csv" if WIN else "cat /sys/class/net/*/address"],
                            capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
                cards = r.stdout.decode(errors="replace").lower().replace("-", ":")
                if r.returncode == 0 and mac in cards:
                    return ip
                said = f"{ip}: " + (r.stderr.decode(errors="replace").strip()[-300:] or "another PC answered")
        time.sleep(10)
    raise RuntimeError(f"the VM didn't answer over SSH within 40 minutes: {said}")


def vm(cmd, timeout=600, stdin=None):
    if WIN:  # encoded, so that quotes reach PowerShell as written
        cmd = base64.b64encode(("$ProgressPreference='SilentlyContinue'; " + cmd).encode("utf-16-le")).decode()
        cmd = "powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + cmd
    # Bytes: a text pipe would add carriage returns.
    extra = {"input": stdin.encode()} if stdin is not None else {"stdin": subprocess.DEVNULL}
    r = limited(["ssh", *OPTS, f"lab@{ip}", cmd], capture_output=True, timeout=timeout, **extra)
    return r.stdout.decode(errors="replace").strip() or r.stderr.decode(errors="replace").strip()


def scp(src, dst):
    limited(["scp", "-q", *OPTS, src, f"lab@{ip}:{dst}"], check=True, stdin=subprocess.DEVNULL)


def open_tunnel():
    global tunnel
    tunnel = subprocess.Popen(["ssh", *OPTS, "-o", "ExitOnForwardFailure=yes", "-N", "-R",
                               f"127.0.0.1:{DEVICE_PORT}:127.0.0.1:{DEVICE_PORT}", f"lab@{ip}"], stdin=subprocess.DEVNULL)
    time.sleep(4)


def wait(what, f, seconds, every=10):
    """f()'s first true answer; None after `seconds`."""
    end = time.time() + seconds
    while True:
        if tunnel.poll() is not None:
            print("   the tunnel closed; opening it again", flush=True)
            open_tunnel()
        got = f()
        if got or time.time() >= end:
            break
        time.sleep(every)
    if not got and what:
        print(f"   waited {int(seconds)} s in vain for {what}", flush=True)
    return got


# ---- The agent copy ----

def install_agent():
    if WIN:
        vm(f"Stop-Service MyDMAgent -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force '{DIR}','{BIN}' | Out-Null")
        scp(AGENT, "C:/Users/lab/mdm-gaps-agent.exe")
        vm(f"Move-Item C:\\Users\\lab\\mdm-gaps-agent.exe '{EXE}' -Force")
    else:
        scp(AGENT, "/tmp/mdm-gaps-agent")
        vm(f"sudo install -D -m 0755 /tmp/mdm-gaps-agent {EXE}; rm -f /tmp/mdm-gaps-agent; "
           f"if command -v restorecon >/dev/null; then sudo restorecon {EXE}; fi; sudo install -d -m 0700 {DIR}")


def enroll(token):
    """The token travels on standard input into a file, never on a command line."""
    if WIN:
        out = vm(f"$env:MDM_AGENT_SOCKET='\\\\.\\pipe\\MyDM.Agent.Gaps'; $t = [Console]::In.ReadLine(); Set-Content -LiteralPath '{DIR}\\t.txt' -Value $t -NoNewline; "
                 f"& '{EXE}' --dir '{DIR}' enroll --server http://127.0.0.1:{DEVICE_PORT} --token-file '{DIR}\\t.txt' --allow-http 2>&1 | "
                 f"Select-Object -Last 2 | Out-String; Remove-Item '{DIR}\\t.txt'", stdin=token + "\r\n")
    else:
        out = vm(f"sudo sh -c 'umask 077; cat > {DIR}/t.txt; MDM_AGENT_SOCKET=/run/{UNIT}.sock {EXE} --dir {DIR} enroll "
                 f"--server http://127.0.0.1:{DEVICE_PORT} --token-file {DIR}/t.txt --allow-http 2>&1 | tail -2; rm -f {DIR}/t.txt'", stdin=token + "\n")
    print("  ", out[-300:], flush=True)


def start_agent():
    """The copy as the service runs: SYSTEM or root, with its own sockets."""
    if WIN:
        cmd = ("@echo off\r\nset MDM_AGENT_SOCKET=\\\\.\\pipe\\MyDM.Agent.Gaps\r\nset MDM_SIGNIN_SOCKET=\\\\.\\pipe\\MyDM.Signin.Gaps\r\n"
               f"set RUST_LOG=info\r\n\"{EXE}\" --dir \"{DIR}\" run > \"{BIN}\\agent.log\" 2>&1\r\n")
        vm(f"[IO.File]::WriteAllText('{BIN}\\agent.cmd', [Console]::In.ReadToEnd())", stdin=cmd)
        vm(f"$a = New-ScheduledTaskAction -Execute '{BIN}\\agent.cmd'; "
           "$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Days 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries; "
           f"Register-ScheduledTask -TaskName {UNIT} -Action $a -Settings $s -User SYSTEM -RunLevel Highest -Force | Out-Null; Start-ScheduledTask {UNIT}")
    else:
        unit = (f"[Unit]\nDescription=MyDM lab agent (gaps)\nAfter=network.target\n[Service]\n"
                f"Environment=MDM_AGENT_SOCKET=/run/{UNIT}.sock MDM_SIGNIN_SOCKET=/run/{UNIT}-signin.sock RUST_LOG=info\n"
                f"ExecStart={EXE} --dir {DIR} run\nRestart=always\nRestartSec=5\n")
        vm(f"sudo tee /etc/systemd/system/{UNIT}.service >/dev/null", stdin=unit)
        vm(f"sudo systemctl daemon-reload; sudo systemctl start {UNIT}")


def state(field):
    """One field of the agent's state.json; the file holds secrets, so only this leaves the VM."""
    if WIN:
        return vm(f"if ((Get-Content '{DIR}\\state.json' -Raw) -match '\"{field}\"\\s*:\\s*\"([^\"]+)\"') {{ $Matches[1] }}")
    return vm(f"sudo sed -n 's/.*\"{field}\": *\"\\([^\"]*\\)\".*/\\1/p' {DIR}/state.json | head -1")


def agent_log():
    return vm(f"Get-Content '{BIN}\\agent.log' -Tail 25" if WIN else f"sudo journalctl -u {UNIT} -n 25 --no-pager")


def booked(run_id=None, script_id=None):
    """A run in the agent's own book. Only finished runs reach the server, so `held` shows here."""
    raw = vm(f"Get-Content -LiteralPath '{BOOK}' -Raw -Encoding UTF8" if WIN else f"sudo cat {BOOK}")
    try:
        runs = json.loads(raw)["runs"]
    except (ValueError, KeyError):  # not there yet, or read while it was replaced
        return {}
    return next((r["report"] for r in runs if r["report"]["run_id"] == run_id or r["report"]["script_id"] == script_id), {})


def marked(name):
    """Whether the script with this marker ran."""
    return vm(f"Test-Path '{MARK}{name}'" if WIN else f"test -e {MARK}{name} && echo True || echo False") == "True"


# ---- Policy and scripts ----

DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]


def schedule(hold):
    """An update schedule that never allows, or always does: nothing else may hold a run."""
    return {"type": "mdm.update_schedule@1", "value": {
        # The same start and end: the whole day.
        "business_hours": [{"days": DAYS, "start": "00:00", "end": "00:00"}] if hold else [],
        "hold_while": {"user_active_minutes": 0, "fullscreen": False, "call": False, "on_battery": False},
        "max_deferral_hours": 72}}


def publish(hold, *more):
    v = api(f"/policies/{policy}/versions", {"settings": [
        {"type": "mdm.agent_config@1", "value": {"poll_interval_secs": POLL}}, schedule(hold), *more]})["version"]
    api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": policy, "version": v, "priority": 10}]}, "PUT")


def new_script(name):
    body = f"Set-Content -LiteralPath '{MARK}{name}' -Value ran\n'done'\n" if WIN else f"touch {MARK}{name}\necho done\n"
    return api("/scripts", {"name": f"Gaps {name} {stamp}", "platform": a.platform,
                            "interpreter": "powershell" if WIN else "sh", "body": body})["script"]["id"]


def ask_run(script, when):
    return api(f"/scripts/{script}/run", {"device_id": device, "when": when})["runs"][0]["run_id"]


def on_server(run_id):
    return api(f"/scripts/runs/{run_id}")["run"]


def reached(run_id, *states):
    r = on_server(run_id)
    return r if r["state"] in states else None


def held_in_book(**which):
    r = booked(**which)
    return r if r.get("state") == "held" else None


def held_scripts():
    """What waits, what doesn't, and what is taken away. Returns the run left to expire."""
    r = wait("the policy script to be held", lambda: held_in_book(script_id=script_p), 300)
    ok(r, f"a policy script with `when: allowed` waits ({(r or {}).get('detail')})")
    asked = time.time()
    run_e = ask_run(new_script("E"), "allowed")
    r = wait("the run to be held", lambda: held_in_book(run_id=run_e), 240)
    ok(r and (r.get("detail") or "").startswith("held: "), f"a run asked for with `when: allowed` waits ({(r or {}).get('detail')})")
    ok(on_server(run_e)["state"] == "queued", "the server still shows it as queued")
    run_n = ask_run(new_script("N"), "now")
    r = wait("the `when: now` run", lambda: reached(run_n, "succeeded", "failed", "timed_out", "expired", "rejected"), 240)
    ok(r and r["state"] == "succeeded" and marked("N"), f"a `when: now` run isn't held ({(r or {}).get('state')}, {(r or {}).get('detail')})")
    ok(held_in_book(run_id=run_e) and not marked("E"), "the other one still waits")
    publish(True)

    def skipped():
        items = api(f"/scripts/runs?device_id={device}&script_id={script_p}")["items"]
        return next((x for x in items if x["state"] not in ("queued", "held", "running")), None)

    r = wait("the removed script's run", skipped, 240)
    ok(r and r["state"] == "skipped", f"the waiting policy script is skipped when the policy drops it ({(r or {}).get('state')}, {(r or {}).get('detail')})")
    return asked, run_e


def expired_and_released(asked, run_e):
    left = asked + EXPIRY - 120 - time.time()
    if left > 0 and not a.no_expiry:
        print(f"   waiting {int(left / 60)} min for the run to come close to its expiry", flush=True)
        wait("", lambda: None, left, 30)
        ok(held_in_book(run_id=run_e) and not marked("E"), "two minutes before its expiry the run still waits")
    r = not a.no_expiry and wait("the run to expire", lambda: reached(run_e, "expired", "succeeded", "failed"), asked + EXPIRY + 300 - time.time())
    if not a.no_expiry:
        ok(r and r["state"] == "expired", f"a run that waited past its expiry is expired ({(r or {}).get('state')}, {(r or {}).get('detail')})")
    run_a = ask_run(new_script("A"), "allowed")
    ok(wait("the next run to be held", lambda: held_in_book(run_id=run_a), 240), "a new run waits too")
    ok(not marked("A"), "and has not run")
    publish(False)
    r = wait("the released run", lambda: reached(run_a, "succeeded", "failed", "timed_out", "expired", "rejected"), 240)
    ok(r and r["state"] == "succeeded" and marked("A"), f"it starts once the schedule allows it ({(r or {}).get('state')})")
    ok(r and (r.get("detail") or "").startswith("held by the update schedule for "), f"and says how long it waited ({(r or {}).get('detail')})")
    if a.no_expiry:
        ok(not marked("P"), "the removed script never ran, also not after the release")
    else:
        ok(not marked("E") and not marked("P"), "the expired and the removed script never ran, also not after the release")


# ---- Local accounts ----

def sections():
    return api(f"/devices/{device}/inventory")["sections"]


def account():
    s = sections().get("local_accounts") or {}
    return next((x for x in (s.get("data") or {}).get("accounts", []) if x["name"] == ACCOUNT), None)


def local_accounts():
    if not ok("local_accounts" in sections(), "the first inventory has the local accounts"):
        return
    ok(account() is None, "the test account isn't there yet")
    steps = [
        ("a new account",
         f"New-LocalUser -Name {ACCOUNT} -NoPassword | Out-Null" if WIN else f"sudo useradd -m -s /bin/bash {ACCOUNT}",
         lambda x: x and x["enabled"] and not x["admin"]),
        ("an account made administrator and disabled",
         f"Add-LocalGroupMember -SID S-1-5-32-544 -Member {ACCOUNT}; Disable-LocalUser {ACCOUNT}" if WIN
         else f"sudo usermod -aG sudo -e 1970-01-02 {ACCOUNT}",
         lambda x: x and x["admin"] and not x["enabled"]),
        ("a deleted account",
         f"Remove-LocalUser {ACCOUNT}" if WIN else f"sudo userdel -r {ACCOUNT} 2>/dev/null",
         lambda x: x is None),
    ]
    limit = ACCOUNTS + POLL + 60  # looked at every 10 minutes, in a round, and the round's own time
    for what, command, want in steps:
        full, before = state("inventory_at"), sections()
        said = vm(command)
        if said:
            print("  ", said[:300], flush=True)
        t = time.time()
        ok(wait(what, lambda: want(account()), limit), f"{what} reaches the server {int(time.time() - t)} s after the change")
        now = sections()
        others = [k for k in now if k != "local_accounts" and now[k]["updated_at"] != (before.get(k) or {}).get("updated_at")]
        ok(full and state("inventory_at") == full and not others, f"without a full inventory (last one {full}, other sections sent: {others or 'none'})")


# ---- Compliance ----

def values():
    """What the profile looks at, as Windows has it."""
    out = vm(f"$p = Get-ItemProperty 'HKLM:\\{REG}'; secedit /export /cfg C:\\Windows\\Temp\\gaps.inf /quiet | Out-Null; "
             "$h = (Get-Content C:\\Windows\\Temp\\gaps.inf | Select-String '^PasswordHistorySize\\s*=\\s*(\\d+)').Matches[0].Groups[1].Value; "
             "Remove-Item C:\\Windows\\Temp\\gaps.inf; "
             "@{level = $p.Level; made = $p.Made; exempt = $p.Exempt; manual = $p.Manual; history = [int]$h} | ConvertTo-Json -Compress")
    try:
        return json.loads(out)
    except ValueError:
        return {"unreadable": out[:300]}


def profile(mode):
    def reg(rule, name, want, fix=None):
        r = {"id": rule, "title": f"Lab value {name}", "check": {
            "type": "registry", "hive": "HKLM", "key": REG, "value_name": name, "expect": {"op": "equals", "value": want}}}
        if fix:
            r["remediation"] = {"setting_type": "windows.registry@1", "value": {
                "values": [{"key": "HKLM\\" + REG, "name": name, "type": fix, "data": want}]}}
        return r

    tomorrow = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"type": "desktop.compliance_profile@1", "id": "gaps", "value": {
        "mode": mode, "check_interval_hours": 24,
        "profile": {"id": "lab-gaps", "version": 1, "name": "Lab gaps", "rules": [
            reg("level", "Level", 1, "dword"),
            reg("made", "Made", "yes", "string"),
            {"id": "history", "title": "Remember 5 passwords", "check": {
                "type": "security_policy", "section": "System Access", "key": "PasswordHistorySize", "expect": {"op": "at_least", "value": 5}},
             "remediation": {"setting_type": "windows.security_policy@1", "value": {"account": {"PasswordHistorySize": 5}}}},
            reg("exempt", "Exempt", 1, "dword"),
            reg("manual", "Manual", 1),
            {"id": "eventlog", "title": "The event log runs", "check": {"type": "service", "name": "EventLog", "expect": {"state": "running"}}},
        ]},
        "exceptions": [{"rule_id": "exempt", "reason": "lab: left as it is", "approved_by": "lab", "expires_at": tomorrow}]}}


def compliance():
    vm(f"New-Item 'HKLM:\\{REG}' -Force | Out-Null; foreach ($n in 'Level', 'Exempt', 'Manual') {{ Set-ItemProperty 'HKLM:\\{REG}' $n 0 -Type DWord }}; "
       "net accounts /uniquepw:0 | Out-Null")
    before = values()
    if not ok(before == {"level": 0, "made": None, "exempt": 0, "manual": 0, "history": 0}, f"the VM starts without what the profile wants ({before})"):
        return
    last = None

    def result(what):
        """The next test's result: (score, state, outcome per rule)."""
        nonlocal last

        def newer():
            r = api(f"/compliance/results?device_id={device}&setting_id=gaps")
            i = next((x for x in r["items"] if x["setting_id"] == "gaps"), None)
            return (i, r["rules"] or []) if i and i["checked_at"] != last else None

        got = wait(what, newer, 300)
        if not got:
            return None, None, {}
        last = got[0]["checked_at"]
        return got[0]["score"], got[0]["state"], {x["rule_id"]: x["outcome"] for x in got[1]}

    publish(True, profile("audit"))
    score, st, rules = result("the audit result")
    ok(score == 20 and st == "non_compliant", f"audit: 1 of 5 rules that count passes ({score}%, {st})")
    ok(rules == {"level": "fail", "made": "fail", "history": "fail", "exempt": "exempt", "manual": "fail", "eventlog": "pass"}, f"audit: each rule's result ({rules})")
    ok(values() == before, "audit changes nothing")

    fixed = {"level": 1, "made": "yes", "exempt": 0, "manual": 0, "history": 5}
    publish(True, profile("enforce"))
    score, st, rules = result("the enforce result")
    now = values()
    ok(now == fixed, f"enforce applies the fixes the rules carry, and nothing for the exception or the rule without one ({now})")
    ok(score == 80 and st == "non_compliant", f"the score rises; the rule without a fix still fails ({score}%, {st})")
    ok(rules == {"level": "pass", "made": "pass", "history": "pass", "exempt": "exempt", "manual": "fail", "eventlog": "pass"}, f"enforce: each rule's result ({rules})")

    vm(f"Set-ItemProperty 'HKLM:\\{REG}' Level 0; Remove-ItemProperty 'HKLM:\\{REG}' Made; net accounts /uniquepw:0 | Out-Null")
    now = values()
    ok(now == before, f"changed by hand ({now})")
    api(f"/devices/{device}/commands", {"type": "compliance_check", "params": {"setting_id": "gaps"}})
    score, st, _ = result("the result of Check now")
    now = values()
    ok(now == fixed and score == 80, f"the next test puts the drift back ({score}%, {now})")

    publish(True)
    wait("the values to come back", lambda: values() == before, 240)
    now = values()
    ok(now == before, f"dropping the profile restores the values ({now})")


def on_the_vm():
    global device
    left = vm(f"(Test-Path '{DIR}') -or (Test-Path '{BIN}')" if WIN else f"test -e {DIR} && echo True || echo False")
    if left != "False":
        raise RuntimeError(f"an earlier run left its files on the VM ({left[:200]})")
    install_agent()
    enroll(api("/enrollment-tokens", {"platform": a.platform, "device_group_id": group, "max_uses": 1})["token"])
    device = state("device_id")
    if not ok(re.fullmatch(r"[0-9a-f-]{36}", device), f"the agent copy enrolled ({device[:60]})"):
        return
    start_agent()
    asked, run_e = held_scripts()
    local_accounts()
    if WIN:
        compliance()
    expired_and_released(asked, run_e)


AGENT = a.agent or (os.path.join(TARGET, "debug", "mdm-agent.exe") if WIN else
                    max(glob.glob(os.path.join(ROOT, "agent", "dist", "mydm-agent-*-linux-x86_64")), key=os.path.getmtime, default=""))
for f, what in ((AGENT, "agent build"), (KEY, "lab SSH key"), (VMX, "VM"), (VMRUN, "vmrun")):
    if not os.path.isfile(f):
        sys.exit(f"no {what} at {f or 'agent/dist (sh agent/packaging/build.sh linux with ARCHES=x86_64)'}")
admin = ip = device = group = policy = script_p = ""
stamp = time.strftime("%H%M%S")
tunnel = None
started = snapped = server = False
try:
    os.mkdir(CLAIM)
except FileExistsError:
    sys.exit(f"{VM} is claimed by another job: {CLAIM}")
try:
    open(os.path.join(CLAIM, "owner"), "w").write(f"lab-gaps-test.py, process {os.getpid()}, {ROOT}\n")
    why = vm_busy()
    if why:
        raise RuntimeError(f"{VM} is in use: {why}")
    server = True
    lab_sh("up")
    admin = open(os.path.join(LAB, "admin.txt")).read().strip()
    # The shortest an on-demand run may live.
    api("/settings", {"values": {"scripts.command_expiry_hours": 1}}, "PATCH")
    group = api("/device-groups", {"name": f"Gaps {stamp}"})["id"]
    policy = api("/policies", {"name": f"Gaps {stamp}"})["id"]
    script_p = new_script("P")
    # The server fills in the script's hash and size when it publishes.
    publish(True, {"type": "mdm.script@1", "id": script_p, "platforms": [a.platform], "value": {
        "script": {"id": script_p, "version": 1, "name": "x", "sha256": "0" * 64, "size": 1, "interpreter": "powershell" if WIN else "sh"},
        "triggers": ["once"], "when": "allowed", "report": "all"}})
    vmrun("snapshot", VMX, SNAP)
    snapped = True
    started = True
    vmrun("-T", "ws", "start", VMX, "nogui")
    ip = address()
    print(f"== {VM} at {ip}", flush=True)
    open_tunnel()
    ok(tunnel.poll() is None, "tunnel to the lab server")
    on_the_vm()
except (Exception, KeyboardInterrupt) as e:  # noqa: BLE001
    ok(False, f"stopped: {type(e).__name__}: {e}")
finally:
    cleaning = True

    def tidy(what, f):
        try:
            f()
        except Exception as e:  # noqa: BLE001
            print(f"cleanup, {what}: {e}", flush=True)

    if failed and tunnel:
        tidy("agent log", lambda: print("--- agent log ---\n" + agent_log(), flush=True))
    if tunnel:
        tidy("tunnel", tunnel.terminate)
    if started:
        tidy("stopping the VM", lambda: vmrun("-T", "ws", "stop", VMX, "hard", check=False))
        time.sleep(5)
    if snapped:
        # The snapshot stays when going back to it failed: deleting it would keep the test's changes.
        tidy("reverting the VM", lambda: (vmrun("revertToSnapshot", VMX, SNAP), vmrun("deleteSnapshot", VMX, SNAP)))
    shutil.rmtree(CLAIM, ignore_errors=True)
    if server:
        tidy("lab server", lambda: lab_sh("drop"))
    print(f"{passed} passed, {failed} failed", flush=True)
sys.exit(1 if failed else 0)
