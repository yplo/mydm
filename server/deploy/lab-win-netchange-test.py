# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
r"""Lab only: a new network ends the agent's retry wait on Windows (agent/mdm-agent/src/network.rs,
docs/design/messaging-and-push-mqtt.md "Retry early"), on the Windows 11 lab VM.

    CARGO_TARGET_DIR=... cargo build -j2 -p mdm-agent      # in server/, through with-build-lock.ps1
    CARGO_TARGET_DIR=... python server/deploy/lab-win-netchange-test.py [<vm folder name>]

The server (`labs/netchangewin.env`, the image IMAGE, default docker.io/yplo/mydm:26.12.27) runs in
mdm-labhost, so the VM reaches it over its own network adapter, as a PC reaches its server. This
branch's agent build enrolls as a second copy beside any installed agent (its own folder and pipe)
and runs `mydm-agent run` as SYSTEM. A task on the VM then turns the adapter off, starts the agent,
waits five minutes and turns the adapter on again; SSH is gone meanwhile. Checks:

1. the agent enrolls over the adapter;
2. with the adapter off its rounds fail and the waits between them grow;
3. once the adapter is on again it logs "the network changed" and syncs within a minute, long
   before its wait would have ended.

Claims the VM (and mdm-labhost when it starts it), takes a snapshot, and at the end reverts to it,
removes it and stops the VMs it started. Prints PASS / FAIL lines and a total.
"""
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
TOPIC = "netchangewin"
LAB = os.path.join(ROOT, ".lab-" + TOPIC)
LABHOST = "192.168.243.10"
API = f"http://{LABHOST}:24970"
DEVICE = f"http://{LABHOST}:24971"
IMAGE = os.environ.get("IMAGE", "docker.io/yplo/mydm:26.12.27")
VMRUN = r"C:\Program Files\VMware\VMware Workstation\vmrun.exe"
VMS = r"E:\VirtualMachines\mydm-lab"
VM = sys.argv[1] if len(sys.argv) > 1 else "mdm-win11"
VMX = os.path.join(VMS, VM, VM + ".vmx")
HOSTVMX = os.path.join(VMS, "mdm-labhost", "mdm-labhost.vmx")
SNAP = "netchange-before"
DIR, BIN = r"C:\ProgramData\MDM-netchange", r"C:\Program Files\MDM-netchange"
PIPE = r"\\.\pipe\MyDM.Agent.NetChange"
OFF_SECS = 300
passed = failed = 0
END = time.time() + 60 * int(os.environ.get("LIMIT_MINUTES", "60"))
cleaning = False
unlimited_run = subprocess.run


def limited_run(*a, **k):
    left = 300 if cleaning else END - time.time()
    if left <= 0:
        raise TimeoutError("the run's time limit is reached")
    k["timeout"] = min(k.get("timeout") or left, left)
    return unlimited_run(*a, **k)


subprocess.run = limited_run


def ok(cond, what):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what, flush=True)
    return bool(cond)


def run(args, check=True, **kw):
    r = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", **kw)
    if check and r.returncode:
        raise RuntimeError(f"{args[:6]}: {r.stdout[-800:]}{r.stderr[-800:]}")
    return r.stdout.strip()


def lab_sh(cmd):
    bash = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Git", "bin", "bash.exe")
    subprocess.run([bash, "server/deploy/lab.sh", cmd, TOPIC], cwd=ROOT, check=True, env={**os.environ, "IMAGE": IMAGE})


def api(path, body=None, method=None):
    req = urllib.request.Request(
        API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": "Bearer " + admin, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{path}: {e.code} {e.read().decode()[:500]}") from e


def vmrun(*args, check=True):
    return run([VMRUN, *args], check)


def vm_free(vmx):
    """Why the VM can't be used, or None: running, or its lock files name a live process."""
    if vmx.lower() in vmrun("list").lower():
        return "it is running"
    for d, _, files in os.walk(os.path.dirname(vmx)):
        for f in files:
            if f.endswith(".lck"):
                m = re.search(r"(\d+)-\d+\(vm", open(os.path.join(d, f), "rb").read().decode("latin1"))
                if m and f'"{m.group(1)}"' in run(["tasklist", "/fo", "csv", "/fi", f"PID eq {m.group(1)}"], check=False):
                    return f"process {m.group(1)} holds it"
    return None


def claim(name):
    path = os.path.join(VMS, name + ".claim")
    os.mkdir(path)  # fails when another job claimed the VM
    open(os.path.join(path, "owner"), "w").write("feature/network-change-lab: lab-win-netchange-test.py\n")
    return path


# Git's ssh and scp: Windows' own ignore the key file, which other accounts may read.
os.environ["PATH"] = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Git", "usr", "bin") + os.pathsep + os.environ["PATH"]
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]


def address(minutes=15):
    """The VM's address: from VMware Tools, which come up late, or from VMware's DHCP leases."""
    mac = re.search(r'ethernet0\.generatedAddress = "([^"]+)"', open(VMX, encoding="utf-8", errors="replace").read()).group(1)
    leases = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "VMware", "vmnetdhcp.leases")
    said = "no address"
    for _ in range(minutes * 6):
        found = [vmrun("getGuestIPAddress", VMX, check=False)]
        if os.path.exists(leases):
            text = open(leases, encoding="utf-8", errors="replace").read()
            found += [m.group(1) for m in re.finditer(r"lease ([\d.]+) \{(.*?)\n\}", text, re.S) if mac.lower() in m.group(2).lower()][::-1]
        for a in found:
            if re.fullmatch(r"[\d.]+", a):
                r = subprocess.run(["ssh", *OPTS, f"lab@{a}", "hostname"], capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
                if r.returncode == 0:
                    return a
                said = f"{a}: {r.stderr.decode(errors='replace').strip()[-400:]}"
        time.sleep(10)
    raise RuntimeError(f"the VM didn't answer over SSH within {minutes} minutes: {said}")


def vm(cmd, timeout=1200, stdin=None):
    # Encoded, so that quotes reach PowerShell as written.
    cmd = base64.b64encode(("$ProgressPreference='SilentlyContinue'; " + cmd).encode("utf-16-le")).decode()
    cmd = "powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + cmd
    r = subprocess.run(["ssh", *OPTS, "-o", "ServerAliveInterval=15", f"lab@{ip}", cmd], capture_output=True, text=True,
                       timeout=timeout, encoding="utf-8", errors="replace", **({"input": stdin} if stdin else {"stdin": subprocess.DEVNULL}))
    return r.stdout.strip() or r.stderr.strip()


def scp(src, dst):
    subprocess.run(["scp", "-q", *OPTS, src, f"lab@{ip}:{dst}"], check=True)


def put(text, dst):
    """A small file onto the VM, with Windows line ends."""
    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt", newline="\r\n") as f:
        f.write(text)
    try:
        scp(f.name, dst)
    finally:
        os.remove(f.name)


def at(line):
    """The time of a log line (RFC 3339 in UTC, ANSI colours taken out), as seconds."""
    m = re.search(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?)Z", re.sub(r"\x1b\[[0-9;]*m", "", line))
    return datetime.fromisoformat(m.group(1)[:26]).replace(tzinfo=timezone.utc).timestamp() if m else None


def times(log, what):
    return [t for t in (at(x) for x in log if what in x) if t]


def on_the_vm(group):
    global ip
    vm(f"New-Item -ItemType Directory -Force '{DIR}','{BIN}' | Out-Null")
    scp(os.path.join(TARGET, "debug", "mdm-agent.exe"), "C:/Users/lab/a.exe")
    vm(f"Move-Item C:\\Users\\lab\\a.exe '{BIN}\\mdm-agent.exe' -Force")
    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group})["token"]
    out = vm(f"$env:MDM_AGENT_SOCKET='{PIPE}'; $t = [Console]::In.ReadLine(); Set-Content -LiteralPath '{DIR}\\t.txt' -Value $t -NoNewline; "
             f"& '{BIN}\\mdm-agent.exe' --dir '{DIR}' enroll --server {DEVICE} --token-file '{DIR}\\t.txt' --allow-http 2>&1 | "
             f"Select-Object -Last 3 | Out-String; Remove-Item '{DIR}\\t.txt'", stdin=token + "\n")
    dev = next((d["id"] for d in api(f"/devices?device_group_id={group}")["items"] if d.get("status") == "active"), None)
    if not ok(dev, f"the agent enrolled over the network adapter ({out[-200:].strip()})"):
        return
    # The adapter that carries the way to mdm-labhost.
    nic = vm(f"(Get-NetAdapter -InterfaceIndex (Find-NetRoute -RemoteIPAddress {LABHOST} | Select-Object -First 1).InterfaceIndex).Name")
    print(f"   adapter: {nic}", flush=True)
    put(f"@set MDM_AGENT_SOCKET={PIPE}\n@set MDM_LOG=info\n"
        f"\"{BIN}\\mdm-agent.exe\" --dir \"{DIR}\" run >> \"{DIR}\\run.log\" 2>&1\n", f"{DIR}/run.cmd".replace("\\", "/"))
    stamp = "(Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.ffffffZ')"
    put(f"$log = '{DIR}\\flip.txt'\n"
        f"\"off $({stamp})\" | Out-File -Encoding ascii $log\n"
        f"Disable-NetAdapter -Name '{nic}' -Confirm:$false\n"
        "Start-Sleep 5\n"
        "Start-ScheduledTask 'netchange agent'\n"
        f"Start-Sleep {OFF_SECS}\n"
        f"\"on $({stamp})\" | Add-Content -Encoding ascii $log\n"
        f"Enable-NetAdapter -Name '{nic}' -Confirm:$false\n"
        "Start-Sleep 120\n"
        "'done' | Add-Content -Encoding ascii $log\n", f"{DIR}/flip.ps1".replace("\\", "/"))
    vm(f"$a = New-ScheduledTaskAction -Execute cmd.exe -Argument '/c \"{DIR}\\run.cmd\"'; "
       "Register-ScheduledTask -TaskName 'netchange agent' -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null; "
       f"$f = New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -ExecutionPolicy Bypass -File \"{DIR}\\flip.ps1\"'; "
       "Register-ScheduledTask -TaskName 'netchange flip' -Action $f -User SYSTEM -RunLevel Highest -Force | Out-Null; "
       "Start-ScheduledTask 'netchange flip'")
    print(f"   adapter off for {OFF_SECS} s; SSH comes back after that", flush=True)
    time.sleep(OFF_SECS + 60)
    ip = address(10)
    flip = ""
    for _ in range(40):
        flip = vm(f"Get-Content '{DIR}\\flip.txt' -Raw")
        if "done" in flip:
            break
        time.sleep(5)
    off = next((at(x) for x in flip.splitlines() if x.startswith("off ")), None)
    on = next((at(x) for x in flip.splitlines() if x.startswith("on ")), None)
    log = vm(f"Get-Content '{DIR}\\run.log'").splitlines()
    if not ok(off and on, f"the adapter went off and on ({flip.strip()!r})"):
        print("\n".join(log[-20:]))
        return
    fails = [t for t in times(log, "sync failed") if off < t < on]
    gaps = [round(b - a) for a, b in zip(fails, fails[1:])]
    ok(len(fails) >= 3 and gaps[-1] > gaps[0], f"with the adapter off rounds fail and the waits grow ({gaps} s)")
    changed = next((t for t in times(log, "the network changed") if t > on), None)
    ok(changed and changed - on < 60, "the agent logs that the network changed"
       + (f", {changed - on:.0f} s after the adapter came on" if changed else ""))
    synced = next((t for t in times(log, "sync done") if t > on), None)
    timer = (fails[-1] + 0.8 * 2 * gaps[-1] - on) if gaps else None
    took = synced - on if synced else None
    ok(took is not None and took < 60 and (timer is None or took < timer),
       f"it syncs {took if took is None else round(took)} s after the adapter came on, "
       f"where its wait would have ended in about {timer if timer is None else round(timer)} s")
    if failed:
        print("   agent log:\n   " + "\n   ".join(x[:200] for x in log[-30:]), flush=True)


why = vm_free(VMX)
if why:
    sys.exit(f"{VM} is in use: {why}")
claims, ip, snapped, started, host_started = [], None, False, False, False
try:
    claims.append(claim(VM))
    if HOSTVMX.lower() not in vmrun("list").lower():
        why = vm_free(HOSTVMX)
        if why:
            raise RuntimeError(f"mdm-labhost is in use: {why}")
        claims.append(claim("mdm-labhost"))
        vmrun("start", HOSTVMX, "nogui")
        host_started = True
        for _ in range(60):
            if subprocess.run(["ssh", *OPTS, f"lab@{LABHOST}", "true"], capture_output=True, stdin=subprocess.DEVNULL, timeout=30).returncode == 0:
                break
            time.sleep(5)
    lab_sh("up")
    admin = open(os.path.join(LAB, "admin.txt")).read().strip()
    group = api("/device-groups", {"name": "Network change (Windows)"})["id"]
    vmrun("snapshot", VMX, SNAP)
    snapped = True
    vmrun("start", VMX, "nogui")
    started = True
    ip = address()
    on_the_vm(group)
except Exception as e:  # noqa: BLE001
    ok(False, f"stopped: {e}")
finally:
    cleaning = True
    if started:
        vmrun("stop", VMX, "hard", check=False)
        time.sleep(5)
    if snapped:
        vmrun("revertToSnapshot", VMX, SNAP, check=False)
        vmrun("deleteSnapshot", VMX, SNAP, check=False)
    try:
        lab_sh("drop")
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    if host_started:
        vmrun("stop", HOSTVMX, "soft", check=False)
    for c in claims:
        shutil.rmtree(c, ignore_errors=True)
    print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
