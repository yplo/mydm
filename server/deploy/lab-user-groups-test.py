# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: policies that follow people (docs/design/user-groups.md) on a Windows or Linux VM.

    sh server/deploy/lab.sh build usergroups && sh server/deploy/lab.sh up usergroups
    python server/deploy/lab-user-groups-test.py windows|linux <vm ip> <dir with mdm-agent(.exe)>

LAB=<topic> uses another branch server that is already up. The agent must be built with
MDM_AGENT_VERSION of 26.12.17 or later (older ones don't get people's policies). A second agent runs
beside the VM's own, enrolled through an SSH reverse tunnel; its settings are throwaway values (a
registry key of its own; harmless kernel parameters). Checks: the policy of a user group arrives with
the device's user and goes with them; joining and leaving a group; the higher priority wins between a
person's and the device's own group; a disabled person's policies stop; what may not go to people is
refused; the held policy keeps working without the server. Groups filled by an identity provider are
covered by the server's tests (user_groups_flow.rs).

Prints PASS / FAIL lines and a total, and always removes what it made.
"""
import base64
import json
import os
import re
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
KEY = os.path.join(os.environ.get("LAB_MAIN", "F:/Development/mydm"), ".lab", "vm_ed25519")
LAB = os.environ.get("LAB", "usergroups")
PORT = int(re.search(r"^API_PORT=(\d+)", open(os.path.join(ROOT, "server", "deploy", "labs", LAB + ".env")).read(), re.M)[1])
API = f"http://127.0.0.1:{PORT}/api/v1"
DEVICE_PORT = PORT + 1
ADMIN = open(os.path.join(ROOT, f".lab-{LAB}", "admin.txt")).read().strip()
KIND, IP, BINS = sys.argv[1:4]
WIN = KIND == "windows"
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
if WIN:
    DIR, BIN, SOCK = r"C:\ProgramData\MDM-people", r"C:\ProgramData\MDM-people-bin", r"\\.\pipe\MyDM.PeopleLab"
else:
    DIR, BIN, SOCK = "/var/lib/mdm-people", "/opt/mdm-people", "/run/mdm-people.sock"
TASK = "MyDMPeopleAgent"
# Two values nobody needs: the first only from people's policies, the second from both.
OURS = r"HKLM\SOFTWARE\MyDM-Lab-People"
NAMES = ("Person", "Both") if WIN else ("net.ipv4.neigh.default.gc_stale_time", "net.ipv4.ipfrag_time")
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)
    return cond


def vm(cmd, timeout=300, stdin=None):
    extra = {"input": stdin.encode()} if stdin is not None else {"stdin": subprocess.DEVNULL}
    r = subprocess.run(["ssh", *OPTS, f"lab@{IP}", cmd], capture_output=True, timeout=timeout, **extra)
    return (r.stdout.decode(errors="replace").strip() or r.stderr.decode(errors="replace").strip()).replace("\r", "")


def put(path, text):
    code = base64.b64encode(text.encode()).decode()
    if WIN:
        vm(f"[IO.File]::WriteAllBytes('{path}', [Convert]::FromBase64String([Console]::In.ReadToEnd()))", stdin=code)
    else:
        vm(f"base64 -d | sudo sh -c 'umask 077; cat > {path}'", stdin=code)


def api(path, body=None, method=None):
    req = urllib.request.Request(API + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {ADMIN}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{path}: {e.code} {e.read().decode(errors='replace')[:300]}") from None


ASK_PS1 = r"""param([string]$Pipe, [string]$Request)
$p = New-Object IO.Pipes.NamedPipeClientStream('.', $Pipe, [IO.Pipes.PipeDirection]::InOut)
$p.Connect(20000)
$w = New-Object IO.StreamWriter($p); $r = New-Object IO.StreamReader($p)
$w.WriteLine([IO.File]::ReadAllText($Request)); $w.Flush(); $r.ReadLine(); $p.Dispose()
"""


ASK_PY = """import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(30); s.connect(sys.argv[1])
f = s.makefile("rw"); f.write(sys.argv[2] + "\\n"); f.flush(); print(f.readline().strip())
"""


def sync():
    line = json.dumps({"op": "sync_now", "v": 1})
    if WIN:
        put(BIN + r"\ask.json", line)
        vm(f"powershell -NoProfile -ExecutionPolicy Bypass -File {BIN}\\ask.ps1 MyDM.PeopleLab {BIN}\\ask.json")
    else:
        vm(f"sudo python3 {BIN}/ask.py {SOCK} '{line}'")


def held():
    """The two values as the device has them now."""
    if WIN:
        t = vm(f"$k = Get-ItemProperty 'Registry::{OURS.replace('HKLM', 'HKEY_LOCAL_MACHINE')}' -ErrorAction SilentlyContinue; "
               f"\"$($k.{NAMES[0]})|$($k.{NAMES[1]})\"")
    else:
        t = vm(f"echo \"$(sysctl -n {NAMES[0]})|$(sysctl -n {NAMES[1]})\"")
    return tuple(t.split("|"))


def becomes(want, what, seconds=150):
    """The values reach `want`; None: as before the test."""
    want = tuple(start[i] if w is None else str(w) for i, w in enumerate(want))
    end = time.time() + seconds
    while (now := held()) != want and time.time() < end:
        sync()
        time.sleep(4)
    return ok(now == want, f"{what} ({'/'.join(now)})")


def policy(name, first=None, second=None, settings=None):
    # Two settings with ids of their own: of settings with one id, the highest priority replaces the rest.
    if settings is None:
        settings = [{"type": "windows.registry@1", "id": i, "value": {"values": [{"key": OURS, "name": n, "type": "dword", "data": v}]}}
                    if WIN else {"type": "linux.sysctl@1", "id": i, "value": {"values": {n: v}}}
                    for i, n, v in zip(("person", "both"), NAMES, (first, second)) if v is not None]
    p = api("/policies", {"name": f"{name} {stamp}"})["id"]
    return p, api(f"/policies/{p}/versions", {"settings": settings})["version"]


def give(kind, group, policies):
    api(f"/{kind}/{group}/policies", {"assignments": [{"policy_id": p, "version": v, "priority": n} for (p, v), n in policies]}, "PUT")


def refused(f, what):
    try:
        f()
        ok(False, what)
    except RuntimeError as e:
        ok(re.search(r": 4\d\d ", str(e)), f"{what} ({str(e)[-160:]})")


group = dev = ana = ben = None
teams = []
stamp = time.strftime("%H%M%S")
start = held()
tunnel = subprocess.Popen(["ssh", *OPTS, "-o", "ServerAliveInterval=15", "-N", "-R", f"{DEVICE_PORT}:127.0.0.1:{DEVICE_PORT}", f"lab@{IP}"],
                          stdin=subprocess.DEVNULL)
try:
    time.sleep(3)
    group = api("/device-groups", {"name": f"People's PCs {stamp}"})["id"]
    ana, ben = (api("/end-users", {"username": f"{n}-{stamp}", "display_name": n.title()})["id"] for n in ("ana", "ben"))
    sales, it = (api("/user-groups", {"name": f"{n} {stamp}"})["id"] for n in ("Sales", "IT"))
    teams = [sales, it]
    own, people, more = policy("Own group", None, 41), policy("Sales", 51, 52), policy("IT", None, 63)
    give("device-groups", group, [(own, 10)])
    give("user-groups", sales, [(people, 20)])
    give("user-groups", it, [(more, 30)])
    refused(lambda: give("user-groups", it, [(own, 5)]), "a policy goes to device groups or to user groups, not to both")
    kept = policy("Machine", settings=[{"type": "mdm.device_naming@1", "value": {"enabled": False}}])
    refused(lambda: give("user-groups", it, [(kept, 5)]), "a setting about the machine can't go to people")
    api(f"/user-groups/{sales}/members", {"user_ids": [ana]}, "PUT")

    token = api("/enrollment-tokens", {"platform": KIND, "device_group_id": group, "max_uses": 1})["token"]
    if WIN:
        vm(f"New-Item -ItemType Directory -Force '{BIN}' | Out-Null")
        subprocess.run(["scp", "-q", *OPTS, os.path.join(BINS, "mdm-agent.exe"), f"lab@{IP}:{BIN.replace(chr(92), '/')}/mdm-agent.exe"],
                       check=True, stdin=subprocess.DEVNULL)
        put(BIN + r"\ask.ps1", ASK_PS1)
        put(BIN + r"\token", token)
        print("  " + vm(f"& '{BIN}\\mdm-agent.exe' --dir '{DIR}' enroll --server http://127.0.0.1:{DEVICE_PORT} --token-file '{BIN}\\token' --allow-http 2>&1 | "
                        f"Select-Object -Last 1; Remove-Item '{BIN}\\token'"))
        put(BIN + r"\agent.cmd", f"@echo off\r\nset MDM_AGENT_SOCKET={SOCK}\r\n\"{BIN}\\mdm-agent.exe\" --dir \"{DIR}\" run > \"{BIN}\\agent.log\" 2>&1\r\n")
        vm(f"schtasks /Create /F /TN {TASK} /SC ONCE /ST 23:59 /RU SYSTEM /RL HIGHEST /TR \"{BIN}\\agent.cmd\" | Out-Null; schtasks /Run /TN {TASK} | Out-Null")
        state = vm(f"Get-Content -Raw '{DIR}\\state.json'")
    else:
        vm(f"sudo mkdir -p {BIN} && sudo install -d -m 0700 {DIR}")
        subprocess.run(["scp", "-q", *OPTS, os.path.join(BINS, "mdm-agent"), f"lab@{IP}:/tmp/mdm-people-agent"], check=True, stdin=subprocess.DEVNULL)
        vm(f"sudo install -m 0755 /tmp/mdm-people-agent {BIN}/mdm-agent; rm -f /tmp/mdm-people-agent")
        put(f"{BIN}/ask.py", ASK_PY)
        put(f"{DIR}/token", token)
        print("  " + vm(f"sudo {BIN}/mdm-agent --dir {DIR} enroll --server http://127.0.0.1:{DEVICE_PORT} --token-file {DIR}/token --allow-http 2>&1 | tail -1; "
                        f"sudo rm -f {DIR}/token"))
        # This copy doesn't start the VM's own tray.
        vm(f"{BIN}/mdm-agent --version | awk '{{printf $NF}}' | sudo tee {DIR}/tray-started >/dev/null")
        vm(f"sudo sh -c 'MDM_AGENT_SOCKET={SOCK} nohup {BIN}/mdm-agent --dir {DIR} run > /tmp/mdm-people.log 2>&1 </dev/null &'")
        state = vm(f"sudo cat {DIR}/state.json")
    dev = json.loads(state).get("device_id")
    ok(bool(dev), f"the copy enrolled ({dev})")

    becomes((None, 41), "without a user the device has its own group's policy")
    api(f"/devices/{dev}", {"primary_user_id": ana}, "PATCH")
    becomes((51, 52), "with ana as its user it gets Sales' policy too, and the higher priority wins")
    api(f"/user-groups/{it}/members", {"user_ids": [ana]}, "PUT")
    becomes((51, 63), "ana joins IT: its priority is higher still")
    e = json.dumps(api(f"/devices/{dev}/effective-policy"))
    ok(f"Sales {stamp}" in e and f"IT {stamp}" in e, "the effective policy names the user groups")

    # The held policy without the server.
    tunnel.terminate()
    if WIN:
        vm(f"Set-ItemProperty 'Registry::{OURS.replace('HKLM', 'HKEY_LOCAL_MACHINE')}' {NAMES[0]} 7")
    else:
        vm(f"sudo sysctl -w {NAMES[0]}=7")
    becomes((51, 63), "without the server a changed value of a person's policy is put back", 240)
    tunnel = subprocess.Popen(["ssh", *OPTS, "-o", "ServerAliveInterval=15", "-N", "-R", f"{DEVICE_PORT}:127.0.0.1:{DEVICE_PORT}", f"lab@{IP}"],
                              stdin=subprocess.DEVNULL)
    time.sleep(3)

    api(f"/user-groups/{it}/members", {"user_ids": []}, "PUT")
    becomes((51, 52), "ana leaves IT")
    api(f"/devices/{dev}", {"primary_user_id": ben}, "PATCH")
    becomes((None, 41), "the device goes to ben, who is in no group: only its own group's policy is left, the rest is undone")
    api(f"/user-groups/{sales}/members", {"user_ids": [ana, ben]}, "PUT")
    becomes((51, 52), "ben joins Sales")
    api(f"/end-users/{ben}", {"disabled": True}, "PATCH")
    becomes((None, 41), "ben is disabled: his policies stop")
except BaseException:
    traceback.print_exc()
    failed += 1
finally:
    try:
        print("--- agent log ---\n" + vm(f"Get-Content '{BIN}\\agent.log' -Tail 8" if WIN else "sudo tail -8 /tmp/mdm-people.log"), flush=True)
        if dev:
            api(f"/devices/{dev}/commands", {"type": "unenroll", "params": {"keep_agent": True}})
            becomes((None, None), "after leaving MyDM both values are as before", 120)
        if WIN:
            vm(f"Stop-ScheduledTask {TASK} -ErrorAction SilentlyContinue; "
               f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{BIN}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}; "
               f"Unregister-ScheduledTask {TASK} -Confirm:$false -ErrorAction SilentlyContinue; "
               f"Start-Sleep 2; Remove-Item -Recurse -Force '{DIR}','{BIN}','Registry::{OURS.replace('HKLM', 'HKEY_LOCAL_MACHINE')}' -ErrorAction SilentlyContinue")
        else:
            vm(f"sudo pkill -f '^{BIN}/'; sudo rm -rf {BIN} {DIR} {SOCK} /tmp/mdm-people.log")
        for t in teams:
            give("user-groups", t, [])
            api(f"/user-groups/{t}", method="DELETE")
        for u in filter(None, (ana, ben)):
            api(f"/end-users/{u}", method="DELETE")
        if group:
            api(f"/device-groups/{group}", method="DELETE")
    except Exception as e:  # cleanup is best effort; say what was left
        print(f"cleanup: {e}", flush=True)
    tunnel.terminate()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
