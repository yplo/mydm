# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: screenshots of the Windows tray menu and its information window for docs/images,
against the lab server on this PC (demo mode works best: its policies give the menu something to
show).

    python server/deploy/lab-win-tray-shot.py <vm ip> <device group id>

Runs a copy of this branch's debug agent and tray beside anything the VM already has, with its own
state directory and local pipe (SHOTS=menu or SHOTS=details takes one), enrolled through an SSH reverse tunnel to the lab server's device
API (127.0.0.1:8081). The lab user must be signed in on the VM's screen. Saves
windows-11-tray-menu.png and windows-11-tray-details.png to docs/images, then stops and removes the
copy. Take a VM snapshot first: the copy applies the group's settings to the VM.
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
API = os.environ.get("API", "http://127.0.0.1:8080/api/v1")
ADMIN = os.environ.get("ADMIN_FILE", os.path.join(MAIN, ".lab", "admin.txt"))
OUT = os.path.join(ROOT, "docs", "images")
DIR = r"C:\ProgramData\MDM-shots"
PIPE = "MyDM.Agent.Shots"
# The full pipe name with every backslash doubled: one level is lost on the way through ssh.
SAFE = (chr(92) * 2 + "." + chr(92) + "pipe" + chr(92) + PIPE).replace(chr(92), chr(92) * 2)

ip, group = sys.argv[1], sys.argv[2]
admin = open(ADMIN).read().strip()
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", f"lab@{ip}"]
SCP = ["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]

SHOT_PS1 = r"""param([string]$Out, [int]$Wait = 8)
Start-Sleep $Wait
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
$bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png)
"""


def vm(cmd, timeout=600):
    r = subprocess.run(SSH + ["-o", "LogLevel=ERROR", cmd], capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip() or r.stderr.strip()


def api(path, body):
    req = urllib.request.Request(API + path, data=json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read())


def in_session(cmdline, name):
    """Run a command line in the signed-in user's session (scheduled task, interactive only)."""
    vm(f"schtasks /Create /F /TN MyDMShots{name} /SC ONCE /ST 23:59 /RU lab /IT /TR \"{cmdline}\" | Out-Null; "
       f"schtasks /Run /TN MyDMShots{name} | Out-Null")


def shot(name, wait=8):
    out = f"{DIR}\\{name}.png"
    vm(f"Remove-Item -Force '{out}' -ErrorAction SilentlyContinue")
    in_session(f"powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File {DIR}\\shot.ps1 {out} {wait}", "Shot")
    end = time.time() + wait + 40
    while time.time() < end and vm(f"Test-Path '{out}'") != "True":
        time.sleep(3)
    subprocess.run(SCP + [f"lab@{ip}:{out.replace(chr(92), '/')}", os.path.join(OUT, name + ".png")])
    print("saved" if os.path.exists(os.path.join(OUT, name + ".png")) else "MISSING", name, flush=True)


def stop_tray():
    vm(f"Get-CimInstance Win32_Process -Filter \"Name='mdm-tray.exe'\" | Where-Object {{ $_.ExecutablePath -like '{DIR}*' }} "
       "| ForEach-Object { Stop-Process -Id $_.ProcessId -Force }")


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "18081:127.0.0.1:8081", f"lab@{ip}"])
runner = None
A = rf'& "{DIR}\mdm-agent.exe" --dir "{DIR}"'
try:
    time.sleep(3)
    vm(f"New-Item -ItemType Directory -Force '{DIR}' | Out-Null")
    for f in ("mdm-agent.exe", "mdm-tray.exe"):
        subprocess.run(SCP + [os.path.join(TARGET, "debug", f), f"lab@{ip}:{DIR.replace(chr(92), '/')}/{f}"], check=True)
    p = os.path.join(os.environ.get("TEMP", "."), "mydm-shot.ps1")
    open(p, "w", newline="\r\n").write(SHOT_PS1)
    subprocess.run(SCP + [p, f"lab@{ip}:{DIR.replace(chr(92), '/')}/shot.ps1"], check=True)
    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group, "max_uses": 1,
                                       "description": "tray screenshots"})["token"]
    # The token goes through a file, never a command line.
    vm(f"Set-Content -Encoding ascii '{DIR}\\token.txt' '{token}'")
    print(vm(f"{A} enroll --server http://127.0.0.1:18081 --token-file '{DIR}\\token.txt' --allow-http 2>&1 | Select-Object -Last 2"), flush=True)
    vm(f"Remove-Item -Force '{DIR}\\token.txt'")
    runner = subprocess.Popen(SSH + [f"$env:MDM_AGENT_SOCKET='{SAFE}'; {A} run *> C:/Users/lab/shots-run.log"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(int(os.environ.get("ROUND_WAIT", "150")))  # first round: settings, store offers, wallpaper
    # The VM's own tray (if any) holds the one-tray mutex.
    # So is OneDrive, whose sign-in prompts would cover the menu.
    vm("Stop-Process -Name mydm-tray, mdm-tray, OneDrive -Force -ErrorAction SilentlyContinue")
    wanted = os.environ.get("SHOTS", "menu,details").split(",")
    for name, flag in (("windows-11-tray-menu", "--show-menu"), ("windows-11-tray-details", "--details")):
        if name.rsplit("-", 1)[1] not in wanted:
            continue
        stop_tray()
        cmd = f"{DIR}\\open-{flag[2:]}.cmd"
        vm(f"Set-Content -Encoding ascii '{cmd}' '@echo off','set MDM_AGENT_SOCKET={SAFE}','start \"\" \"{DIR}\\mdm-tray.exe\" {flag}'")
        in_session(cmd, flag[2:].replace("-", ""))
        shot(name, wait=5 if flag == "--show-menu" else 12)  # the menu closes when anything takes focus
finally:
    stop_tray()
    vm("Get-ScheduledTask -TaskName 'MyDMShots*' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false")
    if runner:
        runner.terminate()
    vm(f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{DIR}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}")
    tunnel.terminate()
