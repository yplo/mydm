# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: removal requests on a Linux or Windows VM (docs/contracts/v1.md §51), against the
branch test server `lab.sh up removal`.

    python server/deploy/lab-removal-test.py linux|windows <vm ip> <agent binary>

Runs a second agent copy as a service-like process beside the VM's own, with its own state folder
and local socket, through an SSH reverse tunnel. Steps: without the setting a request is refused;
with it, `request-removal` sends one for the account of the connection; it is taken back, declined
(and refused for 24 hours), approved and taken back while the notice runs, and approved until the
copy unenrolls by itself, undoing its setting. The agent itself stays (`keep_agent`), so the VM's
own package is never touched. On Windows the lab user must be signed in on the screen, since only
then is there a notice. Prints PASS / FAIL lines and a total and removes the copy.
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
KEY = os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519")
API = "http://127.0.0.1:20340/api/v1"
PORT = 20341

family, ip, agent = sys.argv[1], sys.argv[2], sys.argv[3]
win = family == "windows"
admin = open(os.path.join(ROOT, ".lab-removal", "admin.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
passed = failed = 0
if win:
    DIR, BIN, SOCK = r"C:\ProgramData\MDM-removal", r"C:\ProgramData\MDM-removal-bin\mdm-agent.exe", r"\\.\pipe\MyDM.RemovalLab"
    LOG = r"C:\ProgramData\MDM-removal-bin\run.log"
    SETTING = {"type": "windows.registry@1", "value": {"values": [
        {"key": r"HKLM\SOFTWARE\MyDMRemovalLab", "name": "Managed", "type": "dword", "data": 1}]}}
else:
    DIR, BIN, SOCK = "/var/lib/mdm-removal", "/opt/mdm-removal/mdm-agent", "/run/mdm-removal/agent.sock"
    LOG = "/tmp/removal-run.log"
    SETTING = {"type": "linux.sysctl@1", "id": "removal-lab", "value": {"values": {"vm.swappiness": 7}}}


def check(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def vm(cmd, timeout=300):
    # One line, stdin closed: Windows' OpenSSH hands PowerShell only the first line and waits on stdin.
    assert "\n" not in cmd, "one-line commands only"
    try:
        r = subprocess.run(["ssh", "-n", *OPTS, f"lab@{ip}", cmd], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    return r.stdout.strip() or r.stderr.strip()


def api(method, path, body=None):
    req = urllib.request.Request(API + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + admin, "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


def start():
    if win:
        # A task as LocalSystem, as the service runs. cmd.exe sets the pipe's name.
        vm("$b = [string][char]92; $p = $b + $b + '.' + $b + 'pipe' + $b + 'MyDM.RemovalLab'; "
           f"Set-Content C:\\ProgramData\\MDM-removal-bin\\run.cmd (\"set MDM_AGENT_SOCKET=$p\", '\"{BIN}\" --dir \"{DIR}\" run > \"{LOG}\" 2>&1'); "
           "$a = New-ScheduledTaskAction -Execute cmd.exe -Argument '/c C:\\ProgramData\\MDM-removal-bin\\run.cmd'; "
           "Register-ScheduledTask -TaskName MdmRemovalLab -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null; "
           "Start-ScheduledTask MdmRemovalLab")
    else:
        vm(f"sudo systemd-run --unit=mdm-removal-lab --setenv=MDM_AGENT_SOCKET={SOCK} -p RuntimeDirectory=mdm-removal "
           f"-p StandardOutput=append:{LOG} -p StandardError=append:{LOG} {BIN} --dir {DIR} run")


def stop():
    if win:
        vm("Stop-ScheduledTask MdmRemovalLab -ErrorAction SilentlyContinue; "
           f"Get-Process mdm-agent -ErrorAction SilentlyContinue | Where-Object Path -eq '{BIN}' | Stop-Process -Force; "
           "Unregister-ScheduledTask MdmRemovalLab -Confirm:$false -ErrorAction SilentlyContinue")
    else:
        vm("sudo systemctl stop mdm-removal-lab; sudo systemctl reset-failed mdm-removal-lab")


def ask(args):
    """`request-removal` as the SSH user, over the copy's local socket."""
    if win:
        return vm(f"$b = [string][char]92; $env:MDM_AGENT_SOCKET = $b + $b + '.' + $b + 'pipe' + $b + 'MyDM.RemovalLab'; "
                  f"& '{BIN}' request-removal {args} 2>&1 | Out-String")
    return vm(f"MDM_AGENT_SOCKET={SOCK} {BIN} request-removal {args} 2>&1")


def applied():
    if win:
        return vm("(Get-ItemProperty HKLM:/SOFTWARE/MyDMRemovalLab -ErrorAction SilentlyContinue).Managed") == "1"
    return vm("cat /proc/sys/vm/swappiness") == "7"


def newest():
    items = api("GET", f"/removal-requests?device_id={dev}&limit=1")["items"]
    return items[0] if items else {"state": "none"}


def until(secs, cond):
    end = time.time() + secs
    while time.time() < end:
        if cond():
            return True
        time.sleep(3)
    return False


def held():
    """The agent's own note of requests and the running notice."""
    t = vm(f"Get-Content '{DIR}\\removal.json' -Raw" if win else f"sudo cat {DIR}/removal.json")
    try:
        return json.loads(t)
    except ValueError:
        return {}


def state():
    return ((held().get("answer") or {}).get("request") or {}).get("state")


dev = None
before = ""  # read once the copy is on the VM; the cleanup needs it even when that fails
tunnel = subprocess.Popen(["ssh", *OPTS, "-N", "-R", f"{PORT}:127.0.0.1:{PORT}", f"lab@{ip}"])
try:
    time.sleep(3)
    tmp = "C:/Users/lab/mdm-agent-removal.exe" if win else "/tmp/mdm-agent-removal"
    subprocess.run(["scp", "-q", *OPTS, agent, f"lab@{ip}:{tmp}"], check=True)
    if win:
        vm(f"New-Item -ItemType Directory -Force C:\\ProgramData\\MDM-removal-bin | Out-Null; Move-Item {tmp} '{BIN}' -Force")
    else:
        vm(f"sudo install -D -m 0755 {tmp} {BIN}; rm -f {tmp}")
    before = vm("cat /proc/sys/vm/swappiness") if not win else ""
    run = int(time.time())
    api("PATCH", "/settings", {"values": {"agent.poll_interval_secs": 60, "devices.poll_secs": 60}})
    group = api("POST", "/device-groups", {"name": f"removal-{family}-{run}"})["id"]
    pol = api("POST", "/policies", {"name": f"removal-{family}-{run}"})["id"]

    def publish(settings):
        v = api("POST", f"/policies/{pol}/versions", {"settings": settings})["version"]
        api("PUT", f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": v, "priority": 10}]})

    publish([SETTING])
    token = api("POST", "/enrollment-tokens", {"platform": family, "device_group_id": group})["token"]
    pre = f"& '{BIN}' --dir '{DIR}'" if win else f"sudo {BIN} --dir {DIR}"
    print("  ", vm(f"{pre} enroll --server http://127.0.0.1:{PORT} --token {token} --allow-http 2>&1")[-200:], flush=True)
    dev = next(d["id"] for d in api("GET", f"/devices?device_group_id={group}")["items"])
    start()
    check(until(120, applied), "the copy runs as a service and applied its setting")

    out = ask('--reason "Test"')
    check("allowed" in out, f"without the setting a request is refused ({out[-100:]!r})")

    publish([SETTING, {"type": "mdm.removal_request@1", "value": {"instructions": "Bring it to IT.", "notice_minutes": 1}}])
    check(until(150, lambda: held().get("answer")), "the setting reached the device")
    out = ask('--reason "My own computer"')
    check("pending" in out, f"a request is sent ({out!r})")
    r = newest()
    check(r["state"] == "pending" and "lab" in (r["user_name"] or "").lower(), f"the admin sees it, from {r.get('user_name')!r}")
    check("withdrawn" in ask("--withdraw") and newest()["state"] == "withdrawn", "the person takes it back")

    ask('--reason "Leaving the company"')
    r = newest()
    api("POST", f"/removal-requests/{r['id']}/approve", {"keep_agent": True})
    check(until(120, lambda: held().get("notice")), "approved: the device gives notice")
    check(applied() and newest()["state"] == "approved", "and stays managed meanwhile")
    api("POST", f"/removal-requests/{r['id']}/cancel", {})
    check(until(150, lambda: not held().get("notice") and state() == "cancelled"), "the approval taken back: the notice ends")
    time.sleep(70)
    check(applied() and api("GET", f"/devices/{dev}")["status"] != "retired", "the device stays in management")

    ask('--reason "Leaving after all"')
    r = newest()
    api("POST", f"/removal-requests/{r['id']}/approve", {"keep_agent": True})
    check(until(120, lambda: held().get("notice")), "approved again: the device gives notice")
    stop()
    start()
    check(held().get("notice"), "the notice survives a restart of the agent")
    check(until(240, lambda: newest()["state"] == "completed"), "the notice ended: the device left by itself")
    check(api("GET", f"/devices/{dev}")["status"] == "retired", "the server retired it")
    check(not applied(), "its setting was undone")
    gone = vm(f"Test-Path '{DIR}\\state.json'" if win else f"sudo test -e {DIR}/state.json && echo True || echo False")
    check(gone == "False", "the enrollment is forgotten")

finally:
    try:
        print(vm(f"Get-Content '{LOG}' -Tail 25" if win else f"sudo tail -25 {LOG}"), flush=True)
        stop()
        if win:
            vm(f"Remove-Item -Recurse -Force '{DIR}', C:\\ProgramData\\MDM-removal-bin, HKLM:/SOFTWARE/MyDMRemovalLab -ErrorAction SilentlyContinue")
        else:
            vm(f"sudo rm -rf {DIR} /opt/mdm-removal {LOG} /etc/sysctl.d/*removal-lab*; sudo sysctl -q vm.swappiness={before or 60}")
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed")
