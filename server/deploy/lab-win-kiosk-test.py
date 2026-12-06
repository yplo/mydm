# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: a Windows kiosk (windows.kiosk@1, template windows-kiosk-autologon) with its offline
and remote exits, against a branch test server.

    python server/deploy/lab-win-kiosk-test.py <vm ip> <lab dir> --vnc PORT

<lab dir> holds the test server's admin.txt, ca_sha256.txt and token-kiosk.txt (a token for a
group whose policy is the unattended kiosk template: Edge full screen, Windows' own auto-logon
account, offline exit after 30 minutes). Copies the branch agent and mdm_credprov.dll to
C:\\ProgramData\\MDM-kiosk, enrolls it, runs it as SYSTEM, then checks: Assigned Access holds the
kiosk configuration, after a restart Windows signs in to its kiosk account and shows only the site,
the Admin unlock tile is registered; a Pause kiosk command clears Assigned Access and the next
round puts it back once the pause ends (0 minutes). Screenshots go to <lab dir>/shots. Run it from a
snapshot: the VM is reverted afterwards.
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
DIR = r"C:\ProgramData\MDM-kiosk"
PIPE = r"\\.\pipe\MyDM.Agent.Kiosk"

ip, lab = sys.argv[1], sys.argv[2]
vnc = int(sys.argv[sys.argv.index("--vnc") + 1])
shots = os.path.join(lab, "shots")
os.makedirs(shots, exist_ok=True)
admin = open(os.path.join(lab, "admin.txt")).read().strip()
token = open(os.path.join(lab, "token-kiosk.txt")).read().strip()
ca = open(os.path.join(lab, "ca_sha256.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
SSH = ["ssh"] + OPTS + [f"lab@{ip}"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed, failed = (passed + 1, failed) if cond else (passed, failed + 1)
    print("PASS:" if cond else "FAIL:", what, flush=True)


def vm(cmd, timeout=600):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip()


def api(path, body=None, method=None):
    req = urllib.request.Request("http://127.0.0.1:18180/api/v1" + path,
                                 method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


def shot(name, keys=None):
    args = [sys.executable, os.path.join(HERE, "lab-vnc-shot.py"), "127.0.0.1", str(vnc), os.path.join(shots, name)]
    if keys:
        args += ["--keys", keys]
    subprocess.run(args, check=False, timeout=120, capture_output=True)
    return os.path.exists(os.path.join(shots, name))


def wait_boot(minutes=8):
    end = time.time() + minutes * 60
    time.sleep(40)
    while time.time() < end:
        try:
            if vm("(Get-ScheduledTask MyDMKiosk).State", timeout=20) == "Running":
                return True
        except subprocess.TimeoutExpired:
            pass
        time.sleep(10)
    return False


def service_round():
    """A round by the agent service itself (SYSTEM, which Assigned Access needs): restart it."""
    vm("Stop-ScheduledTask MyDMKiosk; Get-Process mydm-agent, mdm-agent -ErrorAction SilentlyContinue | "
       "Where-Object { $_.Path -like '*MDM-kiosk*' } | Stop-Process -Force; Start-ScheduledTask MyDMKiosk")
    time.sleep(45)


def aa():
    """The Assigned Access configuration as SYSTEM sees it (an administrator reads nothing)."""
    vm(r'$a = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -Command '
       r'`"(Get-CimInstance -Namespace root\cimv2\mdm\dmmap -ClassName MDM_AssignedAccess).Configuration '
       r'| Out-File -Encoding utf8 C:\Users\lab\aa.txt`""; '
       r'Register-ScheduledTask -TaskName AACheck -Action $a -User SYSTEM -Force | Out-Null; '
       r'Remove-Item C:\Users\lab\aa.txt -ErrorAction SilentlyContinue; Start-ScheduledTask AACheck; Start-Sleep 8')
    return vm(r"Get-Content C:\Users\lab\aa.txt -Raw -ErrorAction SilentlyContinue")

tunnel = subprocess.Popen(["ssh"] + OPTS + ["-o", "ServerAliveInterval=30", "-N", "-R",
                                            "18643:127.0.0.1:18643", f"lab@{ip}"])
try:
    time.sleep(3)
    for src, dst in [(os.path.join(TARGET, "debug", "mdm-agent.exe"), "mdm-agent-kiosk.exe"),
                     (os.path.join(TARGET, "debug", "mdm_credprov.dll"), "mdm-credprov-kiosk.dll")]:
        subprocess.run(["scp", "-q"] + OPTS + [src, f"lab@{ip}:C:/Users/lab/{dst}"], check=True)
    vm(f'New-Item -ItemType Directory -Force "{DIR}" | Out-Null; '
       f'Copy-Item C:\\Users\\lab\\mdm-agent-kiosk.exe "{DIR}\\mdm-agent.exe" -Force; '
       f'Copy-Item C:\\Users\\lab\\mdm-credprov-kiosk.dll "{DIR}\\mdm-credprov.dll" -Force')
    vm(rf'& "{DIR}\mdm-agent.exe" --dir "{DIR}" enroll --server https://127.0.0.1:18643 --token {token} --ca-sha256 {ca} 2>&1 | Out-Null')
    gid = open(os.path.join(lab, "group-kiosk-windows.txt")).read().strip()
    devs = api(f"/devices?device_group_id={gid}")["items"]
    dev = devs[0]["id"] if devs else None
    ok(bool(dev), "the branch agent enrolled")
    vm(f'$a = New-ScheduledTaskAction -Execute "cmd.exe" -Argument \'/c set MDM_AGENT_SOCKET={PIPE}&& '
       f'"{DIR}\\mdm-agent.exe" --dir "{DIR}" run > "{DIR}\\run.log" 2>&1\'; '
       '$t = New-ScheduledTaskTrigger -AtStartup; '
       '$p = New-ScheduledTaskPrincipal -UserId SYSTEM -RunLevel Highest; '
       'Register-ScheduledTask -TaskName MyDMKiosk -Action $a -Trigger $t -Principal $p -Force | Out-Null; '
       'Start-ScheduledTask -TaskName MyDMKiosk')
    # The first rounds install nothing (Edge is built in) and set Assigned Access.
    conf = ""
    for _ in range(18):
        time.sleep(10)
        conf = aa()
        if conf:
            break
    ok("AutoLogonAccount" in conf and "msedge.exe" in conf, "Assigned Access holds the kiosk (Edge, auto-logon)")
    tile = vm(r"Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{3E9D2A71-5C84-4B0F-8E16-A2D74C9B05E8}'")
    ok(tile == "True", "the Admin unlock tile is registered")
    vm("Restart-Computer -Force", timeout=30)
    ok(wait_boot(), "back after the restart")
    time.sleep(60)
    ok(shot("win-kiosk-01.png"), "kiosk screen captured")
    who = vm("query user")
    ok("kioskuser0" in who.lower(), f"Windows signed in to its kiosk account ({who.splitlines()[-1] if who else ''})")

    # Remote exit: Pause kiosk for 10 minutes takes Assigned Access off.
    api(f"/devices/{dev}/commands", {"type": "pause_kiosk", "params": {"minutes": 10}})
    service_round()
    ok(shot("win-kiosk-02-paused.png"), "screen while paused captured")
    ok(aa().strip("﻿ \r\n") == "", "Pause kiosk cleared Assigned Access")
    ok(tile == vm(r"Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{3E9D2A71-5C84-4B0F-8E16-A2D74C9B05E8}'"),
       "the Admin unlock tile stays during a pause")
    # End the pause: the kiosk comes back.
    api(f"/devices/{dev}/commands", {"type": "pause_kiosk", "params": {"minutes": 0}})
    service_round()
    ok("AutoLogonAccount" in aa(), "the kiosk is back after the pause ends")
finally:
    tunnel.terminate()
print(f"== Windows kiosk: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
