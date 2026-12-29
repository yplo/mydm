# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: does erasing a Windows computer (docs/contracts/v1.md §53) leave anything behind?
Against the branch test server of `sh server/deploy/lab.sh up erase`.

    python server/deploy/lab-erase-test.py <mdm-agent.exe> [--erase-only | --scan-only]

It ERASES the VM it runs on, so it only ever touches the throwaway copy `tmp-erase-trial` (a full
clone of mdm-win11 with the snapshot `before-reset`; never run it together with mdm-win11).

1. Back to the snapshot, with a second internal drive. A person's account, files on C:, on a
   second partition and on the second drive, program data, small files and a file deleted before
   are planted; every 512-byte sector of the large ones carries a name.
2. The agent enrolls, the server sends `wipe`, the record is retired, Windows resets itself, and
   the fresh Windows overwrites its empty space.
3. The VM is switched off, its drives are copied flat and searched for the planted sectors. Also
   read there: what the overwriting logged, and that its files are gone.

Steps 1 and 2 (`--erase-only`) need the PC's turn for a lab VM; step 3 (`--scan-only`) runs no VM,
so give the build lock back before it. Takes a few hours on the lab's hard disk and 80 GB on E:. Prints PASS / FAIL lines and a total.
"""
import collections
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
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-erase")
API, DEVICE_PORT = "http://127.0.0.1:21660/api/v1", 21661
NAME = os.environ.get("MDM_ERASE_VM", "tmp-erase-trial")  # a throwaway copy, never a kept lab VM
SOURCE = os.path.join(r"E:\VirtualMachines\mydm-lab", "mdm-win11", "mdm-win11.vmx")
DIR = os.path.join(r"E:\VirtualMachines\mydm-lab", NAME)
VMX = os.path.join(DIR, NAME + ".vmx")
WORKSTATION = r"C:\Program Files\VMware\VMware Workstation"
VDISK = os.path.join(WORKSTATION, "vmware-vdiskmanager.exe")
FLAT = r"E:\BuildCache\mydm-erase-disk"  # nothing large on C: (21 Dec 2026)
LEASES = r"C:\ProgramData\VMware\vmnetdhcp.leases"
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ServerAliveInterval=15"]
PLANTED = {"PROFILE": 200, "ROOTDIR": 200, "PROGRAM": 50, "PROGDATA": 50,
           "DATADRIVE": 200, "SECONDDISK": 200, "DELETED": 200}

PLANT = r"""
$ErrorActionPreference = 'Stop'
if ((Get-CimInstance Win32_ComputerSystem).Manufacturer -notmatch 'VMware') { throw 'not the VM' }
function Plant($path, $tag, $mb) {
    New-Item -ItemType Directory -Force (Split-Path $path) | Out-Null
    $sector = [Text.Encoding]::ASCII.GetBytes(("MYDMTRIAL-$tag-" * 40).Substring(0, 512))
    $block = New-Object byte[] (1MB)
    for ($i = 0; $i -lt 2048; $i++) { [Array]::Copy($sector, 0, $block, $i * 512, 512) }
    $f = [IO.File]::Create($path)
    for ($i = 0; $i -lt $mb; $i++) { $f.Write($block, 0, $block.Length) }
    $f.Flush($true); $f.Close()
}
# The VM's own agent belongs to another server.
Get-Service MyDM* | Stop-Service -Force; Get-Service MyDM* | Set-Service -StartupType Disabled
$c = Get-Partition -DriveLetter C
Resize-Partition -DriveLetter C -Size ($c.Size - 3GB)
$d = New-Partition -DiskNumber $c.DiskNumber -Size 2GB -AssignDriveLetter
Format-Volume -Partition $d -FileSystem NTFS -NewFileSystemLabel TRIALDATA -Confirm:$false | Out-Null
$data = (Get-Volume -FileSystemLabel TRIALDATA).DriveLetter
$raw = Get-Disk | Where-Object PartitionStyle -eq 'RAW' | Select-Object -First 1
if (-not $raw) { throw 'no second drive' }
$raw | Initialize-Disk -PartitionStyle GPT
$s = New-Partition -DiskNumber $raw.Number -UseMaximumSize -AssignDriveLetter
Format-Volume -Partition $s -FileSystem NTFS -NewFileSystemLabel TRIALTWO -Confirm:$false | Out-Null
$two = (Get-Volume -FileSystemLabel TRIALTWO).DriveLetter
# The password exists only in this throwaway copy.
$p = [Guid]::NewGuid().ToString() + 'aA1!'
New-LocalUser leftover -Password (ConvertTo-SecureString $p -AsPlainText -Force) | Out-Null
Add-LocalGroupMember -SID S-1-5-32-545 -Member leftover
Plant 'C:\Users\leftover\Documents\payroll.bin' 'PROFILE' 200
Plant 'C:\Company\contracts.bin' 'ROOTDIR' 200
Plant 'C:\Program Files\TrialApp\app.bin' 'PROGRAM' 50
Plant 'C:\ProgramData\TrialApp\state.bin' 'PROGDATA' 50
Plant "${data}:\Company\archive.bin" 'DATADRIVE' 200
Plant "${two}:\Company\backup.bin" 'SECONDDISK' 200
# Small files live in the file table itself.
New-Item -ItemType Directory -Force C:\Company\notes | Out-Null
1..500 | ForEach-Object { [IO.File]::WriteAllText("C:\Company\notes\n$_.txt", 'MYDMTRIAL-SMALL-' * 12) }
Plant 'C:\Company\old.bin' 'DELETED' 200
Remove-Item 'C:\Company\old.bin' -Force
"planted; drives: $((Get-Disk | ForEach-Object { "$($_.Number)=$($_.BusType)" }) -join ' ')"
"""

# Pictures for docs/REPLACE-AND-RESET.md go into this folder, when it is named.
SHOTS, VNC = os.environ.get("SHOTS"), 5987
passed = failed = 0


def ok(cond, what, more=None):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what, flush=True)
    if not cond and more is not None:
        print("      ", str(more)[:1500], flush=True)
    return bool(cond)


def note(text):
    print(f"   {time.strftime('%H:%M:%S')} {text}", flush=True)


def api(path, body=None):
    admin = open(os.path.join(LAB, "admin.txt")).read().strip()
    req = urllib.request.Request(API + path, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return {"http_error": e.code, "body": e.read().decode("utf-8", "replace")[:500]}


def vmrun(*args):
    r = subprocess.run([os.path.join(WORKSTATION, "vmrun.exe"), "-T", "ws", *args], capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(f"vmrun {args}: {r.stdout}{r.stderr}")
    return r.stdout


def held(folder):
    """Lock owners still alive: VMware writes `<pid>-<id>(<program>)` into each .lck file instead
    of holding it open, and counts the VM as in use while that process runs (AGENTS.md "Lab queue")."""
    found = []
    for lck in os.listdir(folder) if os.path.isdir(folder) else []:
        if not lck.endswith(".lck") or not os.path.isdir(os.path.join(folder, lck)):
            continue
        for f in os.listdir(os.path.join(folder, lck)):
            m = re.search(rb"(\d+)-\d+\(([\w.-]+)\)", open(os.path.join(folder, lck, f), "rb").read())
            if m:
                pid = int(m.group(1))
                out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True).stdout
                if str(pid) in out:
                    found.append(f"{lck}: {m.group(2).decode()} {pid}")
    return found


def refuse(why):
    """Not a failure: the waiter tries again later (exit code 3)."""
    print(f"refused: {why}")
    sys.exit(3)


def lease():
    """Address and computer name with which the copy last asked the network."""
    mac = re.search(r'ethernet0\.generatedAddress = "([^"]+)"', open(VMX).read()).group(1).lower()
    got = ("", "")
    for ip, b in re.findall(r"lease (\S+) \{(.*?)\}", open(LEASES, errors="replace").read(), re.S):
        if mac in b.lower():
            h = re.search(r'client-hostname "([^"]*)"', b)
            got = (ip, h.group(1) if h else "")
    return got


def ssh(cmd, timeout=900):
    r = subprocess.run(["ssh", *OPTS, f"lab@{lease()[0]}", cmd], capture_output=True, timeout=timeout,
                       stdin=subprocess.DEVNULL)
    return (r.stdout + r.stderr).decode("utf-8", "replace").strip()


def put(local, remote):
    subprocess.run(["scp", *OPTS, local, f"lab@{lease()[0]}:{remote}"], check=True, capture_output=True)


def screen(name):
    """A picture of the VM's screen."""
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        r = subprocess.run([sys.executable, os.path.join(HERE, "lab-vnc-shot.py"), "127.0.0.1", str(VNC),
                            os.path.join(SHOTS, name + ".png")], capture_output=True, text=True)
        note(f"picture {name}: {(r.stdout + r.stderr).strip()[-200:]}")


def console(name, device):
    """A picture of the device's page after a click on Wipe; nothing is sent."""
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        env = dict(os.environ, BROWSER=r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                   CONSOLE_URL=API.removesuffix("/api/v1"), OUT=SHOTS, CLICK=f"{name}:Wipe",
                   SCROLL=f"{name}:Erase this computer", ADMIN=open(os.path.join(LAB, "admin.txt")).read().strip())
        r = subprocess.run(["node", os.path.join(ROOT, "console", "scripts", "screenshots.mjs"), f"{name}=device/{device}"],
                           env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
        note(f"picture {name}: {(r.stdout + r.stderr).strip()[-200:]}")


def vnc(lines):
    """The VM's settings with its screen on a local VNC port."""
    return [x for x in lines if not x.lower().startswith("remotedisplay.vnc")] + [
        'RemoteDisplay.vnc.enabled = "TRUE"', f'RemoteDisplay.vnc.port = "{VNC}"', 'RemoteDisplay.vnc.ip = "127.0.0.1"']


def script(text, name):
    local = os.path.join(LAB, name)
    open(local, "w", encoding="utf-8-sig").write(text)
    put(local, f"C:/trial/{name}")
    return ssh(f"powershell -NoProfile -ExecutionPolicy Bypass -File C:\\trial\\{name}")


def prepare():
    others = [v for v in vmrun("list").splitlines() if "mydm-lab" in v and "labhost" not in v]
    if others:
        refuse(f"another lab VM is running: {others}")
    assert NAME.startswith("tmp-erase-"), "only ever erase a throwaway copy"
    if held(DIR):
        refuse(f"{NAME} is in use: {held(DIR)}")
    if not os.path.exists(VMX):
        # A fresh throwaway copy of mdm-win11, which must be off and not open anywhere.
        if held(os.path.dirname(SOURCE)):
            refuse(f"mdm-win11 is in use: {held(os.path.dirname(SOURCE))}")
        vmrun("clone", SOURCE, VMX, "full", f"-cloneName={NAME}")
    if "before-reset" not in vmrun("listSnapshots", VMX):
        vmrun("snapshot", VMX, "before-reset")
    vmrun("revertToSnapshot", VMX, "before-reset")
    for f in os.listdir(DIR):
        if f.startswith("second"):
            os.remove(os.path.join(DIR, f))
    subprocess.run([VDISK, "-q", "-c", "-s", "4GB", "-a", "lsilogic", "-t", "0", os.path.join(DIR, "second.vmdk")],
                   check=True, capture_output=True)
    lines = [x for x in open(VMX).read().splitlines() if not x.startswith("sata0:4.")]
    lines += ['sata0:4.present = "TRUE"', 'sata0:4.fileName = "second.vmdk"']
    open(VMX, "w").write("\n".join(vnc(lines)) + "\n")
    vmrun("start", VMX, "nogui")
    for _ in range(90):
        time.sleep(5)
        if lease()[0] and "mdm" in ssh("hostname").lower():
            return
    raise SystemExit("the VM doesn't answer")


def erase(agent):
    ssh('powershell -NoProfile -Command "New-Item -ItemType Directory -Force C:\\trial | Out-Null"')
    out = script(PLANT, "plant.ps1")
    if not ok("planted" in out, "test data planted on three volumes", out):
        raise SystemExit(1)
    note(out[-200:])
    put(agent, "C:/trial/mdm-agent.exe")
    tunnel = subprocess.Popen(["ssh", *OPTS, "-N", "-R", f"{DEVICE_PORT}:127.0.0.1:{DEVICE_PORT}", f"lab@{lease()[0]}"])
    time.sleep(3)
    token = api("/enrollment-tokens", {"platform": "windows"})["token"]
    a = r"C:\trial\mdm-agent.exe --dir C:\trial\state"
    out = ssh(f"{a} enroll --server http://127.0.0.1:{DEVICE_PORT} --token {token} --allow-http")
    dev = next((d for d in api("/devices?hide_retired=true")["items"] if d["platform"] == "windows"), None)
    if not ok(dev, "the copy is enrolled", out):
        raise SystemExit(1)
    did = dev["id"]
    # As the service would: Windows offers its reset to the system account only.
    script("Set-Content -Encoding ascii C:\\trial\\sync.cmd '" + a + " sync > C:\\trial\\sync.log 2>&1'", "cmd.ps1")
    sync = ("schtasks /create /f /tn trial /ru SYSTEM /sc once /st 23:59 /tr C:\\trial\\sync.cmd | Out-Null\n"
            "schtasks /run /tn trial | Out-Null\n"
            "for ($i = 0; $i -lt 100; $i++) { Start-Sleep 3; if ((Get-ScheduledTask trial).State -ne 'Running') { break } }\n"
            "Get-Content C:\\trial\\sync.log -Tail 15\n")
    note(script(sync, "sync.ps1"))
    e = api(f"/devices/{did}/erase")
    ok(e.get("support") == "windows_reset", "its page offers to erase it", e)
    console("console-erase-windows", did)
    if SHOTS:
        # Windows' own way, on the desktop of whoever is signed in.
        ssh('schtasks /create /f /tn rec /ru lab /it /sc once /st 23:59 /tr "explorer.exe ms-settings:recovery" '
            "& schtasks /run /tn rec")
        time.sleep(20)
        screen("windows-11-reset-settings")
    c = api(f"/devices/{did}/commands", {"type": "wipe"})
    ok("http_error" not in c, "Wipe is accepted", c)
    note(script(sync, "sync.ps1"))
    if not ok(api(f"/devices/{did}")["status"] == "retired", "the agent confirmed and the record is retired"):
        raise SystemExit(1)
    note("the erase: " + json.dumps(api(f"/devices/{did}/erase").get("last")))
    started = time.time()
    while lease()[1].lower().startswith("mdm") and time.time() - started < 3 * 3600:
        time.sleep(20)
    ok(not lease()[1].lower().startswith("mdm"),
       f"a fresh Windows runs after {(time.time() - started) / 60:.0f} minutes ({lease()[1]})")
    tunnel.kill()
    time.sleep(300)
    screen("windows-11-after-reset")
    grown()
    screen("windows-11-after-overwriting")
    vmrun("stop", VMX, "hard")


def grown():
    """Waits until the overwriting is over: it makes the VM's disk files grow to their full size,
    and then they rest."""
    def size():
        return sum(os.path.getsize(os.path.join(DIR, f)) for f in os.listdir(DIR) if f.endswith(".vmdk"))
    base, last, quiet, t = size(), 0, 0, time.time()
    while time.time() - t < 5 * 3600:
        time.sleep(60)
        now = size()
        quiet = quiet + 1 if now - last < 20 << 20 else 0
        last = now
        if (now - base > 15 << 30 and quiet >= 20) or quiet >= 60:
            break
    note(f"the disk files grew by {(last - base) / 2**30:.1f} GB in {(time.time() - t) / 60:.0f} minutes")


def sleuth(flat, text):
    """Runs sleuthkit on a flat drive, read-only, in a container."""
    d = "/mnt/" + FLAT[0].lower() + FLAT[2:].replace("\\", "/")
    r = subprocess.run(["wsl.exe", "-d", "podman-machine-default", "-u", "root", "--exec", "podman", "run", "--rm",
                        "-v", f"{d}:/d:ro", "docker.io/library/debian:12", "sh", "-c",
                        "(apt-get -qq update; apt-get -qq install -y sleuthkit) >/dev/null 2>&1; "
                        f"F=/d/{flat}; {text}"], capture_output=True, stdin=subprocess.DEVNULL)
    return (r.stdout + r.stderr).decode("utf-8", "replace").strip()


def search(path):
    sectors, small = collections.Counter(), 0
    with open(path, "rb", buffering=0) as f:
        while b := f.read(64 << 20):
            if b"MYDMTRIAL-" not in b:
                continue
            small += b.count(b"MYDMTRIAL-SMALL-" * 4)
            for s in range(0, len(b), 512):
                if b.startswith(b"MYDMTRIAL-", s):
                    sectors[b[s + 10:s + 30].split(b"-")[0].decode("ascii", "replace")] += 1
    return sectors, small


def scan_drives():
    """Copies both drives flat into FLAT and searches them; leaves the copies there."""
    shutil.rmtree(FLAT, ignore_errors=True)
    os.makedirs(FLAT)
    text = open(VMX).read()
    total, small = collections.Counter(), 0
    for node, out in (("sata0:0", "first"), ("sata0:4", "second")):
        src = re.search(rf'{node}\.fileName = "([^"]+)"', text).group(1)
        subprocess.run([VDISK, "-q", "-r", os.path.join(DIR, src), "-t", "2", os.path.join(FLAT, out + ".vmdk")],
                       check=True, capture_output=True)
        s, m = search(os.path.join(FLAT, out + "-flat.vmdk"))
        total.update(s)
        small += m
    for tag, mb in PLANTED.items():
        left = total[tag] / 2048
        ok(left == 0, f"{tag}: {left:.1f} of {mb} MB can still be recovered")
    ok(small == 0, f"small files in the file table: {small} traces of 500 files")


def scan():
    scan_drives()
    log = sleuth("first-flat.vmdk",
                 "i=$(ifind -o 2048 -n /Windows/Logs/mydm-erase.log $F); icat -o 2048 $F $i | tail -20; "
                 "for p in /Recovery/OEM/MyDM /mydm-erase.tmp /Users/leftover; do "
                 "n=$(ifind -o 2048 -n $p $F 2>&1); "
                 # The entry of a deleted folder is found too.
                 "case $n in [0-9]*) istat -o 2048 $F $n | grep -q '^Allocated' || n='File not found';; esac; "
                 "echo \"$p $n\"; done")
    note(log)
    ok("the erase is complete" in log, "the overwriting says it finished")
    ok("/Recovery/OEM/MyDM File not found" in log, "its files in the recovery folder are gone")
    shutil.rmtree(FLAT, ignore_errors=True)


if __name__ == "__main__":
    assert NAME.startswith("tmp-")
    if "--scan-only" not in sys.argv:
        prepare()
        erase(sys.argv[1])
    if "--erase-only" not in sys.argv:
        scan()
    print(f"{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
