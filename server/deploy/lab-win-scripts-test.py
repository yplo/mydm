#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: remote scripts (docs/SCRIPTS.md, contract §32) on the Windows 11 lab VM, end to end.

    python server/deploy/lab-win-scripts-test.py [--vmx <mdm-win11.vmx>] [--ip <address>] [--agent <mdm-agent.exe>] [--keep-vm]

Needs the Linux server binaries in .lab-scripts/bin (server/deploy/lab-scripts-build.sh), a Windows
build of the branch agent (default: the release mdm-agent.exe under CARGO_TARGET_DIR or
server/target), the lab SSH key (.lab-scripts/vm_ed25519, see lab-linux-scripts-test.py) and the
lab user's password (.lab/win-lab.pass of the main checkout, sent over standard input only).
Starts the same branch test server as lab-linux-scripts-test.py (podman container mydm-scripts-lab,
admin API :18890, device API :18891, database mdm_scripts_lab), turns on automatic sign-in for the
lab user so there is a desktop session, and runs a second agent copy as SYSTEM from a scheduled task
(state C:\\ProgramData\\MDM-scripts-lab, its own local pipes), so the VM's own MyDMAgent is not
touched. Checks:

1. on demand as SYSTEM: exit code, stdout and stderr, arguments, environment, cmd.exe, free
   command, group run;
2. the time limit stops the whole process tree (job object); long output is cut;
3. on demand as the signed-in user (the desktop session, through its token);
4. policy: `once` runs once, `schedule` runs at its time, and after a restart with the server out
   of reach `startup` runs and `login` runs as the user for the new desktop session, both reported
   once the server is back.

Prints PASS / FAIL lines and a total; removes the task, the agent copy, the automatic sign-in, the
container and the database at the end and stops the VM if it started it (unless --keep-vm).
"""
import argparse
import base64
import datetime
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
LAB = os.path.join(ROOT, ".lab-scripts")
API = "http://127.0.0.1:18890"
DEV_PORT = 18891
DB = "mdm_scripts_lab"
CT = "mydm-scripts-lab"
VMRUN = r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe"
D = r"C:\ProgramData\MDM-scripts-lab"
EXE = D + r"\mdm-agent.exe"
TASK = "MyDMScriptsLab"
PIPE = r"\\.\pipe\MyDM.Agent.ScriptsLab"
SIGNIN_PIPE = r"\\.\pipe\MyDM.Agent.ScriptsLab.Signin"
WL = r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))

p = argparse.ArgumentParser()
p.add_argument("--vmx", default=r"E:\VirtualMachines\mydm-lab\mdm-win11\mdm-win11.vmx")
p.add_argument("--agent", default=os.path.join(TARGET, "release", "mdm-agent.exe"))
p.add_argument("--key", default=None)
p.add_argument("--password-file", default=None)
p.add_argument("--ip", default="192.168.243.132", help="the VM's address when VMware Tools can't tell it")
p.add_argument("--keep-vm", action="store_true")
a = p.parse_args()
KEY = a.key or next(k for k in (os.path.join(LAB, "vm_ed25519"), os.path.join(ROOT, ".lab", "vm_ed25519"),
                                os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519")) if os.path.exists(k))
PASSFILE = a.password_file or next(k for k in (os.path.join(ROOT, ".lab", "win-lab.pass"),
                                               os.path.join(ROOT, "..", "mydm", ".lab", "win-lab.pass")) if os.path.exists(k))
passed = failed = 0
tunnel = None
ip = None


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def wsl(cmd, timeout=900):
    r = subprocess.run(["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--", "sh", "-c", cmd],
                       capture_output=True, text=True, timeout=timeout)
    return (r.stdout + r.stderr).strip()


def ct(cmd, timeout=900):
    return wsl(f"podman exec {CT} sh -c {json.dumps(cmd)}", timeout)


def wslpath(p):
    p = os.path.abspath(p).replace("\\", "/")
    return "/mnt/" + p[0].lower() + p[2:]


SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
       "-o", "UserKnownHostsFile=NUL", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR"]


def vm(cmd, timeout=300, stdin=None):
    """PowerShell on the VM (the lab user's SSH shell), as an administrator."""
    try:
        r = subprocess.run(SSH + [f"lab@{ip}", cmd], capture_output=True, text=True, timeout=timeout, input=stdin)
    except subprocess.TimeoutExpired:
        return ""
    return (r.stdout + r.stderr).strip()


def open_tunnel():
    global tunnel
    tunnel = subprocess.Popen(SSH + ["-N", "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=15",
                                     "-R", f"{DEV_PORT}:127.0.0.1:{DEV_PORT}", f"lab@{ip}"])
    time.sleep(3)


def close_tunnel():
    global tunnel
    if tunnel:
        tunnel.terminate()
        try:
            tunnel.wait(10)
        except subprocess.TimeoutExpired:
            tunnel.kill()
        tunnel = None


def api(path, body=None, method=None):
    admin = open(os.path.join(LAB, "admin.txt")).read().strip()
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        return {"http_error": e.code, "body": e.read().decode(errors="replace")[:300]}


def wait(what, f, seconds=180, every=5):
    end = time.time() + seconds
    while time.time() < end:
        r = f()
        if r:
            return r
        time.sleep(every)
    print("  (timed out waiting for " + what + ")", flush=True)
    return None


FINAL = {"succeeded", "failed", "timed_out", "skipped", "expired", "rejected", "unsupported", "cancelled"}


def as_system(args, name="MyDMScriptsLabOnce", timeout=300):
    """Run the agent copy once as SYSTEM through a scheduled task; returns its output."""
    log = D + "\\" + name + ".log"
    return vm(f"$a = New-ScheduledTaskAction -Execute cmd.exe -Argument '/c \"set MDM_AGENT_SOCKET={PIPE}&& "
              f"set MDM_SIGNIN_SOCKET={SIGNIN_PIPE}&& \"{EXE}\" --dir \"{D}\" {args} > \"{log}\" 2>&1\"'; "
              f"Register-ScheduledTask -TaskName {name} -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null; "
              f"Start-ScheduledTask {name}; Start-Sleep 2; "
              f"while ((Get-ScheduledTask {name}).State -eq 'Running') {{ Start-Sleep 2 }}; "
              f"Unregister-ScheduledTask {name} -Confirm:$false; Get-Content '{log}' -Raw -ErrorAction SilentlyContinue; "
              f"Remove-Item '{log}' -ErrorAction SilentlyContinue", timeout=timeout)


def sync():
    as_system("sync", "MyDMScriptsLabSync")


def run_done(run_id, seconds=240):
    def f():
        sync()
        r = api(f"/scripts/runs/{run_id}")
        return r if r and r.get("run", {}).get("state") in FINAL else None
    return wait(f"run {run_id}", f, seconds, every=8) or api(f"/scripts/runs/{run_id}")


def script(name, body, interpreter="powershell", **kw):
    r = api("/scripts", dict({"name": name, "platform": "windows", "interpreter": interpreter, "body": body}, **kw))
    if "http_error" in r:
        print("  create failed: " + json.dumps(r))
        return None
    return r["script"]["id"]


def run_now(sid, **kw):
    r = api(f"/scripts/{sid}/run", dict({"device_id": dev}, **kw))
    if "http_error" in r or not r.get("runs"):
        print("  run failed: " + json.dumps(r)[:300])
        return None
    return r["runs"][0]["run_id"]


def policy_runs(sid, trigger):
    r = api(f"/scripts/runs?device_id={dev}&script_id={sid}")
    return [x for x in (r or {}).get("items", []) if x.get("trigger") == trigger and x.get("state") in FINAL]


def down():
    wsl(f"podman rm -f {CT} >/dev/null 2>&1; podman exec mdm-db psql -U mdm -d mdm -c 'DROP DATABASE IF EXISTS {DB} WITH (FORCE)'")


def boot_time():
    return vm("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('s')")


def desktop_user():
    return vm("(Get-Process explorer -IncludeUserName -ErrorAction SilentlyContinue).UserName", timeout=30)


def wait_reboot(before):
    time.sleep(30)
    up = wait("the VM after the restart", lambda: (lambda b: b and b != before)(boot_time()), 600, 10)
    wait("the desktop session", lambda: "lab" in desktop_user().lower(), 300, 10)
    return up


dev = None
started_vm = False
autologon = False
os.makedirs(LAB, exist_ok=True)
if not os.path.exists(os.path.join(LAB, "admin.txt")):
    open(os.path.join(LAB, "admin.txt"), "w").write(os.urandom(32).hex())
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
try:
    ok(os.path.exists(a.agent), f"Windows agent build at {a.agent}")
    # ---- Branch test server ----
    down()
    wsl(f"podman exec mdm-db psql -U mdm -d mdm -c 'CREATE DATABASE {DB} OWNER mdm'")
    wsl(f"podman run -d --name {CT} --network host -v {wslpath(os.path.join(LAB, 'bin'))}:/opt/bin:ro -v {wslpath(ROOT)}:/src "
        f"docker.io/library/ubuntu:24.04 sleep infinity")
    ct("apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q curl python3 >/dev/null 2>&1; "
       "mkdir -p /opt/sc && cp /opt/bin/* /opt/sc/ && chmod +x /opt/sc/*", timeout=1200)
    kek = "kek-1:" + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    env = f"MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:{os.environ.get('MYDM_DB_PORT', '5432')}/{DB} MDM_KEK={kek} MDM_CONTENT_DIR=/tmp/content RUST_LOG=info"
    ct(f"mkdir -p /tmp/content && {env} MDM_API_LISTEN=0.0.0.0:18890 MDM_ADMIN_TOKENS={admin} MDM_APP_UPDATES_TICK_SECS=0 "
       f"MDM_PUBLIC_URL=http://127.0.0.1:{DEV_PORT} nohup /opt/sc/mdm-api > /tmp/api.log 2>&1 &")
    ct(f"{env} MDM_DEVICE_LISTEN=0.0.0.0:{DEV_PORT} nohup /opt/sc/mdm-device > /tmp/device.log 2>&1 &")
    up = wait("the API", lambda: "v1" in ct("curl -fsS http://127.0.0.1:18890/api/versions"), seconds=120)
    ok(bool(up), "branch test server up")
    print("  " + ct(f"cd /src && API={API} ADMIN={admin} LAB=.lab-scripts KEYTOOL=/opt/sc/mdm-keytool sh server/deploy/lab-setup.sh 2>&1 | tail -1"))

    # ---- VM, a desktop session, and the agent copy ----
    running = subprocess.run([VMRUN, "list"], capture_output=True, text=True).stdout
    if a.vmx.lower() not in running.lower():
        subprocess.run([VMRUN, "-T", "ws", "start", a.vmx, "nogui"], check=True)
        started_vm = True
    # mdm-win11 has no VMware Tools running: fall back to its fixed lab address.
    try:
        ip = subprocess.run([VMRUN, "-T", "ws", "getGuestIPAddress", a.vmx], capture_output=True, text=True,
                            timeout=60).stdout.strip()
    except subprocess.TimeoutExpired:
        ip = ""
    if not ip or "rror" in ip:
        ip = a.ip
    ok(wait("SSH", lambda: vm("'up'") == "up", 600, 10) is not None,
       f"VM up at {ip}: {vm('(Get-CimInstance Win32_OperatingSystem).Caption')}")
    # Automatic sign-in for the lab user (the password over standard input, never on a command line).
    pw = open(PASSFILE).read().strip()
    before = boot_time()
    vm(f"$p = [Console]::In.ReadLine(); Set-ItemProperty '{WL}' AutoAdminLogon '1'; Set-ItemProperty '{WL}' DefaultUserName 'lab'; "
       f"Set-ItemProperty '{WL}' DefaultPassword $p; Restart-Computer -Force", timeout=60, stdin=pw + "\n")
    autologon = True
    wait_reboot(before)
    ok("lab" in desktop_user().lower(), f"the lab user is signed in at the desktop ({desktop_user()})")
    open_tunnel()
    vm(f"Unregister-ScheduledTask {TASK} -Confirm:$false -ErrorAction SilentlyContinue; "
       f"Remove-Item -Recurse -Force '{D}' -ErrorAction SilentlyContinue; New-Item -ItemType Directory '{D}' | Out-Null")
    subprocess.run(["scp", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=NUL",
                    "-o", "LogLevel=ERROR", a.agent, f"lab@{ip}:C:/ProgramData/MDM-scripts-lab/mdm-agent.exe"], check=True)
    g = api("/device-groups", {"name": "Scripts lab"})
    gid = g["id"]
    t = api("/enrollment-tokens", {"platform": "windows", "device_group_id": gid})
    out = as_system(f"enroll --server http://127.0.0.1:{DEV_PORT} --token {t['token']} --allow-http", "MyDMScriptsLabEnroll")
    print("  " + (out.splitlines()[-1] if out else "(no output)"))
    # The service: SYSTEM from a task that also starts at boot (for the startup check).
    vm(f"$a = New-ScheduledTaskAction -Execute cmd.exe -Argument '/c \"set MDM_AGENT_SOCKET={PIPE}&& "
       f"set MDM_SIGNIN_SOCKET={SIGNIN_PIPE}&& set RUST_LOG=info&& \"{EXE}\" --dir \"{D}\" run >> \"{D}\\run.log\" 2>&1\"'; "
       f"$t = New-ScheduledTaskTrigger -AtStartup; $p = New-ScheduledTaskPrincipal -UserId SYSTEM -RunLevel Highest; "
       f"$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Days 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries; "
       f"Register-ScheduledTask -TaskName {TASK} -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null; "
       f"Start-ScheduledTask {TASK}")
    dev = vm(f"if ((Get-Content '{D}\\state.json' -Raw) -match '\"device_id\"\\s*:\\s*\"([^\"]+)\"') {{ $Matches[1] }}")
    ok(len(dev) == 36, f"enrolled ({dev})")
    sync()
    caps = json.dumps(api(f"/devices/{dev}/inventory"))
    ok('"scripts"' in caps, "the agent reports the scripts capability")

    # ---- 1. On demand as SYSTEM ----
    s1 = script("Lab exit code", "[Security.Principal.WindowsIdentity]::GetCurrent().Name\n'hello'\n[Console]::Error.WriteLine('oops')\nexit 3\n")
    r = run_done(run_now(s1))
    run = r.get("run", {})
    ok(run.get("state") == "failed" and run.get("exit_code") == 3, f"exit code 3 reported as failed ({run.get('state')}, {run.get('exit_code')}, {run.get('detail')})")
    lines = (r.get("stdout") or "").split()
    ok(lines == ["NT AUTHORITY\\SYSTEM", "hello"] or lines == ["NT", "AUTHORITY\\SYSTEM", "hello"],
       f"stdout as SYSTEM ({r.get('stdout')!r})")
    ok((r.get("stderr") or "").strip() == "oops", f"stderr kept apart ({r.get('stderr')!r})")
    s2 = script("Lab args", "\"$($args[0])|$($args[1])|$env:MYDM_TRIGGER|$env:MYDM_RUN_ID\"\n")
    rid = run_now(s2, args=["a b", "c;d"])
    r = run_done(rid)
    ok((r.get("stdout") or "").strip() == f"a b|c;d|manual|{rid}", f"arguments passed as they are, environment set ({r.get('stdout')!r})")
    s2c = script("Lab cmd", "@echo off\r\necho %1^|%MYDM_TRIGGER%\r\nexit /b 0\r\n", "cmd")
    r = run_done(run_now(s2c, args=["word"]))
    ok((r.get("stdout") or "").strip() == "word|manual" and r.get("run", {}).get("state") == "succeeded",
       f"cmd.exe script ({r.get('stdout')!r}, {r.get('run', {}).get('state')})")
    c = api(f"/devices/{dev}/run-command", {"interpreter": "powershell", "body": "[Environment]::OSVersion.Platform\n"})
    r = run_done(c["runs"][0]["run_id"]) if c.get("runs") else {}
    ok((r.get("stdout") or "").strip() == "Win32NT", f"free command ({(r.get('stdout') or json.dumps(c))[:120]!r})")
    gr = api(f"/scripts/{s1}/run", {"group_id": gid})
    ok(len(gr.get("runs", [])) == 1 and gr.get("job_id"), f"group run queued one device ({json.dumps(gr)[:160]})")
    r = run_done(gr["runs"][0]["run_id"]) if gr.get("runs") else {}
    ok(r.get("run", {}).get("exit_code") == 3, "group run finished on the device")

    # ---- 2. Time limit and output cut ----
    s3 = script("Lab timeout", "Start-Process ping.exe -ArgumentList '-n','300','127.0.0.1' -WindowStyle Hidden\n'started'\nStart-Sleep 301\n",
                timeout_secs=10)
    r = run_done(run_now(s3))
    ok(r.get("run", {}).get("state") == "timed_out", f"stopped at the time limit ({r.get('run', {}).get('state')}, {r.get('run', {}).get('detail')})")
    left = vm("@(Get-Process ping -ErrorAction SilentlyContinue).Count")
    ok(left.strip() == "0", f"the whole process tree is gone ({left.strip()} ping left)")
    s4 = script("Lab output", "'x' * 200000\n'the end'\n", output_limit_bytes=1024)
    r = run_done(run_now(s4))
    run = r.get("run", {})
    out = r.get("stdout") or ""
    ok(run.get("stdout_truncated") and (run.get("stdout_bytes") or 0) >= 200000 and out.rstrip().endswith("the end") and len(out) < 8000,
       f"long output cut, start and end kept ({len(out)} characters kept of {run.get('stdout_bytes')})")

    # ---- 3. As the signed-in user ----
    s5 = script("Lab user", "[Security.Principal.WindowsIdentity]::GetCurrent().Name\n$env:USERPROFILE\n", run_as="user")
    r = run_done(run_now(s5))
    lines = [x.strip().lower() for x in (r.get("stdout") or "").splitlines() if x.strip()]
    ok(len(lines) == 2 and lines[0].endswith("\\lab") and lines[1] == r"c:\users\lab" and (r.get("run", {}).get("user_name") or "").lower().endswith("lab"),
       f"runs as the signed-in user ({r.get('stdout')!r}, {r.get('run', {}).get('user_name')})")

    # ---- 4. Policy triggers ----
    s6 = script("Lab once and startup", "\"$env:MYDM_TRIGGER $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('s'))\"\n")
    s7 = script("Lab login", "\"login $env:USERNAME\"\n", run_as="user")
    s8 = script("Lab schedule", "'scheduled'\n")
    now = vm("Get-Date -Format HH:mm")
    at = (datetime.datetime.strptime(now, "%H:%M") + datetime.timedelta(minutes=2)).strftime("%H:%M")
    days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
    ref = lambda sid: {"id": sid, "version": 1, "name": "x", "sha256": "0" * 64, "size": 1, "interpreter": "powershell"}
    settings = [
        {"type": "mdm.script@1", "id": s6, "value": {"script": ref(s6), "triggers": ["once", "startup"], "report": "all"}},
        {"type": "mdm.script@1", "id": s7, "value": {"script": ref(s7), "triggers": ["login"], "run_as": "user", "report": "all"}},
        {"type": "mdm.script@1", "id": s8, "value": {"script": ref(s8), "triggers": ["schedule"],
                                                    "schedule": {"days": days, "at": [at]}, "report": "all"}},
    ]
    pol = api("/policies", {"name": "Scripts lab"})
    v = api(f"/policies/{pol['id']}/versions", {"settings": settings})
    ok("http_error" not in (v or {}), f"policy with three scripts published ({json.dumps(v)[:160]})")
    api(f"/device-groups/{gid}/policies", {"assignments": [{"policy_id": pol["id"], "version": 1, "priority": 10}]}, "PUT")
    once = wait("the once run", lambda: (sync(), policy_runs(s6, "once"))[1], 180, 10)
    ok(bool(once) and len(once) == 1 and once[0]["state"] == "succeeded", f"`once` ran ({len(once or [])} runs)")
    sched = wait("the scheduled run", lambda: (sync(), policy_runs(s8, "schedule"))[1], 300, 15)
    ok(bool(sched) and len(sched) == 1 and sched[0].get("state") == "succeeded", f"`schedule` ran at {at} ({len(sched or [])} runs)")
    sync()
    ok(len(policy_runs(s6, "once")) == 1 and not policy_runs(s6, "startup") and not policy_runs(s7, "login"),
       "`once` didn't run again; `startup` and `login` waited for a restart and a new sign-in")

    # Restart with the server out of reach: startup and the new desktop sign-in run offline.
    close_tunnel()
    before = boot_time()
    vm("Restart-Computer -Force", timeout=30)
    ok(wait_reboot(before) is not None, "VM restarted and the lab user signed in again")
    time.sleep(45)
    book = vm(f"Get-Content '{D}\\scripts\\book.json' -Raw")
    ok('"startup"' in book and '"login"' in book, "startup and login runs recorded on the device while the server was out of reach")
    open_tunnel()
    st = wait("the startup run", lambda: (sync(), policy_runs(s6, "startup"))[1], 180, 10)
    boot_now = boot_time()
    r = api(f"/scripts/runs/{st[0]['run_id']}") if st else {}
    ok(bool(st) and boot_now in (r.get("stdout") or ""), f"`startup` ran after the restart and reported once the server was back ({(r.get('stdout') or '').strip()})")
    login = wait("the login run", lambda: (sync(), policy_runs(s7, "login"))[1], 120, 10)
    lo = api(f"/scripts/runs/{login[0]['run_id']}") if login else {}
    ok(bool(login) and len(login) == 1 and login[0].get("state") == "succeeded" and (lo.get("stdout") or "").strip().lower() == "login lab",
       f"`login` ran once as the user for the new desktop session ({len(login or [])} runs, {(lo.get('stdout') or (login or [{}])[0].get('detail') or '').strip()!r})")
    audit = json.dumps(api("/audit?limit=500"))
    ok("script.run_requested" in audit and "script.run_finished" in audit and "script.output_viewed" in audit, "runs and output views are audited")
    ok("hello" not in audit, "output is not in the audit log")
finally:
    try:
        if ip:
            print("--- agent log tail ---\n" + vm(f"Get-Content '{D}\\run.log' -Tail 8 -ErrorAction SilentlyContinue"))
            vm(f"Stop-ScheduledTask {TASK} -ErrorAction SilentlyContinue; Unregister-ScheduledTask {TASK} -Confirm:$false -ErrorAction SilentlyContinue; "
               f"Stop-Process -Force -ErrorAction SilentlyContinue -Id @(Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -eq '{EXE}' }} | ForEach-Object ProcessId); "
               f"Start-Sleep 2; Remove-Item -Recurse -Force '{D}' -ErrorAction SilentlyContinue")
            if autologon:
                vm(f"Set-ItemProperty '{WL}' AutoAdminLogon '0'; Remove-ItemProperty '{WL}' -Name DefaultPassword -ErrorAction SilentlyContinue")
    except Exception as e:
        print(f"cleanup on the VM failed: {e}")
    close_tunnel()
    down()
    if started_vm and not a.keep_vm:
        subprocess.run([VMRUN, "-T", "ws", "stop", a.vmx, "soft"])
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
