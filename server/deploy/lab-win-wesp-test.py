# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: what an app without Microsoft's approval may do with the Windows endpoint security platform
(docs/design/windows-endpoint-security-platform.md), on a throwaway copy of the VM `mdm-win11-av`.

    python server/deploy/lab-win-wesp-test.py clone      copy the VM's snapshot `clean3` to tmp-wesp-trial
    python server/deploy/lab-win-wesp-test.py stock      start it, run agent/spikes/wesp/probe.ps1 as administrator and
                                                         as SYSTEM with Windows' protections as they are, shut it down

Run `stock` behind scripts/with-build-lock.ps1. The copy keeps the address 192.168.243.61, so never beside
`mdm-win11-av`. Results: .lab/wesp/stock.jsonl. Delete the copy afterwards (`vmrun deleteVM`).
"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
OUT = os.path.join(ROOT, ".lab", "wesp")
VMRUN = r"C:\Program Files\VMware\VMware Workstation\vmrun.exe"
LAB = r"E:\VirtualMachines\mydm-lab"
SOURCE = LAB + r"\mdm-win11-av\mdm-win11-av.vmx"
VMX = LAB + r"\tmp-wesp-trial\tmp-wesp-trial.vmx"
IP = "192.168.243.61"
SSH = r"C:\Program Files\Git\usr\bin\ssh.exe"
OPTS = ["-i", KEY, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
        "-o", "ConnectTimeout=10", "-o", "BatchMode=yes"]


def vmrun(*args):
    r = subprocess.run([VMRUN, "-T", "ws", *args], capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()


def ssh(command, stdin=None, timeout=300):
    r = subprocess.run([SSH, *OPTS, f"lab@{IP}", command], input=stdin, capture_output=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace").strip()


def clone():
    if os.path.exists(VMX):
        sys.exit("exists: " + VMX)
    print(vmrun("clone", SOURCE, VMX, "full", "-snapshot=clean3", "-cloneName=tmp-wesp-trial"))


def stock():
    running = vmrun("list")[1]
    if "mdm-win11-av" in running:
        sys.exit("mdm-win11-av is running: it has the same address")
    os.makedirs(OUT, exist_ok=True)
    code, said = vmrun("start", VMX, "nogui")
    print("start", code, said, flush=True)
    if code:
        sys.exit(1)
    try:
        for _ in range(60):
            try:
                if ssh("hostname", timeout=30)[0] == 0:
                    break
            except subprocess.TimeoutExpired:
                pass
            time.sleep(10)
        else:
            sys.exit("no SSH after ten minutes")
        with open(os.path.join(ROOT, "agent", "spikes", "wesp", "probe.ps1"), "rb") as f:
            script = f.read()
        print(ssh("powershell -NoProfile -Command \"New-Item -ItemType Directory -Force C:/wesp | Out-Null; "
                  "[IO.File]::WriteAllText('C:/wesp/probe.ps1', [Console]::In.ReadToEnd())\"", script), flush=True)
        run = "powershell -NoProfile -ExecutionPolicy Bypass -File C:/wesp/probe.ps1 -As "
        admin = ssh(run + "admin")
        print(admin[1], flush=True)
        # SYSTEM, as the agent's service runs: through a scheduled task.
        # The VM's SSH shell is PowerShell itself, so the script goes in without another shell around it.
        system = ssh("$a = New-ScheduledTaskAction -Execute cmd.exe -Argument "
                     "'/c powershell -NoProfile -ExecutionPolicy Bypass -File C:\\wesp\\probe.ps1 -As system > C:\\wesp\\system.txt 2>&1'; "
                     "Register-ScheduledTask -Force -TaskName wesp -Action $a -User SYSTEM -RunLevel Highest | Out-Null; "
                     "Start-ScheduledTask wesp; do { Start-Sleep 2 } while ((Get-ScheduledTask wesp).State -eq 'Running'); "
                     "Get-Content C:/wesp/system.txt")
        print(system[1], flush=True)
        with open(os.path.join(OUT, "stock.jsonl"), "w", encoding="utf-8") as f:
            f.write(admin[1] + "\n" + system[1] + "\n")
    finally:
        # `vmrun stop soft` needs VMware Tools, which this copy doesn't run.
        ssh("shutdown /s /t 0")
        for _ in range(30):
            if "tmp-wesp-trial" not in vmrun("list")[1]:
                break
            time.sleep(5)
        else:
            print("stop", vmrun("stop", VMX, "hard"), flush=True)


{"clone": clone, "stock": stock}[sys.argv[1]]()
