# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the policy template "Remove antivirus trials (Windows)" on `mdm-win11-av`, against the branch test
server of `lab.sh up removeapps` (docs/design/remove-installed-apps.md, part 3).

    python server/deploy/lab-win-remove-antivirus-test.py <mdm-agent.exe> [product ...]

For each product the VM goes back to the snapshot of that name, a second agent copy with its own state
folder enrolls through an SSH reverse tunnel and syncs as SYSTEM. Every product must
still be there, untouched, with its own uninstaller offered to the person at the PC and nothing started.
Nobody is at this PC, so the window that person would follow isn't tried. The VM is shut down at the end. Prints PASS / FAIL lines and a total.
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
KEY = os.path.abspath(os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519"))
VMRUN = r"C:\Program Files\VMware\VMware Workstation\vmrun.exe"
VMX = r"E:\VirtualMachines\mydm-lab\mdm-win11-av\mdm-win11-av.vmx"
IP = "192.168.243.61"  # fixed: this VM has no VMware Tools to ask
API, DEV = "http://127.0.0.1:24440/api/v1", 24441
DIR = r"C:\ProgramData\MDM-removeav"
TEMPLATE = "windows-remove-antivirus-trials"
# product: (installed name, what the offered command must contain)
PRODUCTS = {
    "bitdefender": ("Bitdefender*", "installer.exe"),
    "norton": ("Norton 360*", "icarus.exe"),
    "avast": ("Avast*", "icarus.exe"),
    "avg": ("AVG*", "icarus.exe"),
    "kaspersky-home": ("Kaspersky*", "msiexec.exe"),
    "eset": ("ESET*", "msiexec.exe"),
}
GIT = r"C:\Program Files\Git\usr\bin"
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR", "-o", "ServerAliveInterval=15",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
admin = open(os.path.join(ROOT, ".lab-removeapps", "admin.txt")).read().strip()
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what)
    return bool(cond)


def vmrun(*a):
    return subprocess.run([VMRUN, *a], capture_output=True, text=True, timeout=600).stdout.strip()


def vm(script, timeout=3600):
    script = "[Console]::OutputEncoding=[Text.Encoding]::UTF8;$ProgressPreference='SilentlyContinue'\n" + script
    try:
        r = subprocess.run([GIT + r"\ssh.exe", *OPTS, f"lab@{IP}",
                            "powershell -NoProfile -NonInteractive -Command \"iex ([Console]::In.ReadToEnd())\""],
                           input=script.encode(), capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    return r.stdout.decode("utf-8", "replace").replace("\r", "").strip()


def api(path, body=None, method=None):
    req = urllib.request.Request(API + path, data=None if body is None else json.dumps(body).encode(),
                                 method=method or ("GET" if body is None else "POST"),
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read() or b"null")


def agent(args):
    """As SYSTEM, like the service; a pipe of its own keeps it apart from the VM's agent."""
    vm(f"""
Set-Content '{DIR}\\run.cmd' @('@set NO_COLOR=1','@set MDM_AGENT_SOCKET=\\\\.\\pipe\\MyDM.Agent.RemoveAv','@"{DIR}\\mdm-agent.exe" --dir {DIR}\\state {args} > {DIR}\\run.log 2>&1') -Encoding ascii
$a = New-ScheduledTaskAction -Execute cmd.exe -Argument '/c {DIR}\\run.cmd'
Register-ScheduledTask -Force -TaskName removeav -Action $a -User SYSTEM -RunLevel Highest | Out-Null
Start-ScheduledTask removeav""")
    # Removing an antivirus replaces network drivers: ask again rather than wait in one session.
    for _ in range(180):
        time.sleep(10)
        if vm("(Get-ScheduledTask removeav).State", 60) == "Ready":
            return vm(f"Get-Content '{DIR}\\run.log'")
    return "TIMEOUT"


def names(pattern):
    return vm("Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' "
              f"-ErrorAction SilentlyContinue | Where-Object DisplayName -like '{pattern}' | ForEach-Object {{ $_.DisplayName }}")


def up():
    return any(vm("'ready'", 30) == "ready" or time.sleep(5) for _ in range(40))


def product(p, exe):
    name, offered = PRODUCTS[p]
    print(f"\n== {p}")
    vmrun("stop", VMX, "hard")
    vmrun("revertToSnapshot", VMX, p)
    vmrun("start", VMX, "nogui")
    if not ok(up(), "the VM answers"):
        return
    time.sleep(60)
    if not ok(names(name), f"installed before: {names(name)!r}"):
        return
    tunnel = subprocess.Popen([GIT + r"\ssh.exe", *OPTS, "-N", "-R", f"{DEV}:127.0.0.1:{DEV}", f"lab@{IP}"])
    try:
        time.sleep(3)
        vm(f"New-Item -ItemType Directory -Force '{DIR}\\state' | Out-Null")
        subprocess.run([GIT + r"\scp.exe", "-q", *OPTS, exe, f"lab@{IP}:C:/ProgramData/MDM-removeav/mdm-agent.exe"], check=True)
        stamp = time.strftime("%d %H:%M:%S")
        group = api("/device-groups", {"name": f"Antivirus trials {p} {stamp}"})["id"]
        pol = api("/policies", {"name": f"Antivirus trials {p} {stamp}"})["id"]
        settings = api(f"/policy-templates/{TEMPLATE}")["settings"]
        v = api(f"/policies/{pol}/versions", {"settings": settings})["version"]
        api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": v, "priority": 10}]}, "PUT")
        token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group})["token"]
        vm(f"Set-Content '{DIR}\\t.txt' '{token}' -NoNewline")
        agent(f"enroll --server http://127.0.0.1:{DEV} --allow-http --token-file {DIR}\\t.txt")
        vm(f"Remove-Item '{DIR}\\t.txt'")
        if not ok(api(f"/devices?device_group_id={group}")["items"], "the second agent enrolled"):
            return
        out = agent("sync")
        print("   " + "\n   ".join(x[:300] for x in out.splitlines() if "antivirus-" in x or "remove_apps" in x))
        held = vm(f"Get-ChildItem '{DIR}\\state' -Recurse -Filter *.json | Get-Content -Raw")
        ok(names(name), "it is still there")
        ok("somebody at the PC has to finish" in out, "the setting says that somebody has to finish it")
        ok('"tools"' in held and offered in held.lower(), f"its own uninstaller ({offered}) is what the tray offers")
        others = [x for x in out.splitlines() if "antivirus-" in x and p.split("-")[0] not in x]
        ok(not any("fail" in x.lower() for x in others), "the makers that aren't there fail nothing")
    finally:
        tunnel.terminate()


try:
    for p in sys.argv[2:] or PRODUCTS:
        product(p, sys.argv[1])
finally:
    vm("Stop-Computer -Force", 60)
    for _ in range(30):
        if "mdm-win11-av" not in vmrun("list"):
            break
        time.sleep(5)
    else:
        vmrun("stop", VMX, "hard")
    print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
