# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: a one-time start from the network for a reinstall (`network_boot_once`, contract §77) on
a Windows VM with UEFI firmware, against a branch test server.

    sh server/deploy/lab.sh build netstart && sh server/deploy/lab.sh up netstart
    python server/deploy/lab-win-network-start-test.py <vm ip> <lab dir> <path to the .vmx> [--restart]

<lab dir> holds the test server's admin.txt (.lab-netstart). The VM needs firmware = "efi" and an
SSH key as lab-win-vm.sh sets up; one with a BIOS only gets the check that the console names it.
The script copies the branch's agent (CARGO_TARGET_DIR debug build) to the VM and runs it by hand,
beside the VM's own agent, with its own state folder, through an SSH reverse tunnel. Windows' own
`bcdedit /enum "{fwbootmgr}"` is the witness for what the firmware holds. It checks: what the agent
reports; a start set for the next restart, with the boot order unchanged; a cancelled one gone; the
restart asked for with `--restart`, which has to end on the VM's own disk again, since VMware's DHCP
names no boot file: the server then says `missed`. Nothing is installed or erased: the boot profile
points at an empty ISO, and its server answers no TFTP.

Secure Boot: shut the VM down, set uefi.secureBoot.enabled = "TRUE" in the .vmx, start it and run the
script again; it expects the obstacle `secure_boot` then. Set it back afterwards.
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
DIR = r"C:\ProgramData\MDM-netstart"
API = os.environ.get("API", "http://127.0.0.1:25040") + "/api/v1"
DEVICE_PORT = 25041


def tiny_iso():
    """An ISO with the single file BOOT.BIN: enough for the server to accept a boot image."""
    def both(n):
        return struct.pack("<I", n) + struct.pack(">I", n)

    def entry(name, sector, size, folder):
        r = b"\0" + both(sector) + both(size) + bytes([126, 12, 27, 0, 0, 0, 0]) + bytes([2 if folder else 0, 0, 0])
        r += b"\1\0\0\1" + bytes([len(name)]) + name
        r += b"\0" * ((len(r) + 1) % 2)
        return bytes([len(r) + 1]) + r

    head = b"\1CD001\1\0" + b" " * 32 + b"MYDM_LAB".ljust(32) + b"\0" * 8 + both(20) + b"\0" * 32
    head += b"\1\0\0\1" * 2 + b"\0\x08\x08\0" + b"\0" * 24
    head += entry(b"\0", 18, 2048, True)
    root = entry(b"\0", 18, 2048, True) + entry(b"\1", 18, 2048, True) + entry(b"BOOT.BIN;1", 19, 4, False)
    return b"\0" * (16 * 2048) + b"".join(s.ljust(2048, b"\0") for s in (head, b"\xffCD001\1", root, b"MyDM"))


def request(path, body=None, method=None, raw=None):
    data = raw if raw is not None else json.dumps(body).encode() if body is not None else None
    kind = "application/octet-stream" if raw is not None else "application/json"
    r = urllib.request.Request(API + path, data=data, method=method or ("POST" if data is not None else "GET"),
                               headers={"Authorization": f"Bearer {admin}", "Content-Type": kind})
    with urllib.request.urlopen(r, timeout=60) as a:
        return json.loads(a.read() or b"null")


def boot_profile():
    """The profile's ID; made on the first run."""
    have = request("/boot/profiles")
    have = have["items"] if isinstance(have, dict) else have
    for p in have:
        if p["name"] == "Network start (lab)":
            return p["id"]
    iso = tiny_iso()
    request("/content", raw=iso)
    image = request("/boot/images", {"name": "Empty ISO (lab)", "os_family": "windows", "version": "10.0.26100",
                                     "arch": "x86_64", "sha256": hashlib.sha256(iso).hexdigest(),
                                     "kernel_path": "BOOT.BIN", "initrd_path": "BOOT.BIN"})
    group = request("/device-groups", {"name": "Network start (lab)"})
    return request("/boot/profiles", {
        "name": "Network start (lab)", "image_id": image["id"], "device_group_id": group["id"],
        "settings": {"hostname": "PC-{serial}", "windows_edition": "Windows 11 Pro",
                     "accounts": [{"name": "labadmin", "admin": True}]}})["id"]


if len(sys.argv) < 4:
    sys.exit(__doc__)
ip, lab, vmx = sys.argv[1:4]
restart = "--restart" in sys.argv
admin = open(os.path.join(lab, "admin.txt")).read().strip()
OPTIONS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=no",
           "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
SSH = ["ssh", *OPTIONS, f"lab@{ip}"]
config = open(vmx, encoding="utf-8", errors="replace").read().lower().replace(" ", "")
efi = 'firmware="efi"' in config
secure = 'uefi.secureboot.enabled="true"' in config
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed, failed = (passed + 1, failed) if cond else (passed, failed + 1)
    print("PASS:" if cond else "FAIL:", what, flush=True)
    return cond


def vm(script, timeout=300):
    """Runs PowerShell on the VM, sent on stdin so that nothing needs quoting twice."""
    r = subprocess.run(SSH + ["powershell -NoProfile -ExecutionPolicy Bypass -Command -"], input=script + "\n",
                       capture_output=True, text=True, timeout=timeout)
    return (r.stdout + r.stderr).strip()


def agent(args):
    return vm(f'& "{DIR}\\mdm-agent.exe" --dir "{DIR}" {args} 2>&1 | Out-String')


def firmware():
    """(one-time start, boot order) as Windows' own boot tool shows them."""
    once, order, field = [], [], None
    for line in vm('bcdedit /enum "{fwbootmgr}"').splitlines():
        words = line.split()
        if line[:1].strip() and words:
            field = {"bootsequence": once, "displayorder": order}.get(words[0])
            words = words[1:]
        if field is not None:
            field += words
    return once, order


def started():
    return vm("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')", timeout=30)


def tunnel():
    t = subprocess.Popen(["ssh", *OPTIONS, "-o", "ExitOnForwardFailure=yes", "-N", "-R",
                          f"{DEVICE_PORT}:127.0.0.1:{DEVICE_PORT}", f"lab@{ip}"])
    time.sleep(4)
    return t


def view():
    return request(f"/devices/{device}/reinstall")


def arm(**extra):
    try:
        request(f"/devices/{device}/reinstall", {"profile_id": profile, **extra})
        return 200
    except urllib.error.HTTPError as e:
        return e.code


profile = boot_profile()
line = tunnel()
try:
    vm(f'New-Item -ItemType Directory -Force "{DIR}" | Out-Null')
    subprocess.run(["scp", "-q", *OPTIONS, os.path.join(TARGET, "debug", "mdm-agent.exe"),
                    f"lab@{ip}:C:/ProgramData/MDM-netstart/mdm-agent.exe"], check=True)
    token = request("/enrollment-tokens", {"platform": "windows", "max_uses": 1, "ttl_hours": 1})["token"]
    out = agent(f"enroll --server http://127.0.0.1:{DEVICE_PORT} --token {token} --allow-http --reenroll")
    device = json.loads(vm(f'Get-Content "{DIR}\\state.json" -Raw'))["device_id"]
    agent("sync")
    before_once, order = firmware()
    v = view()
    print("the console sees:", json.dumps(v))
    if not efi:
        ok(v["obstacle"] == "legacy_bios", "a BIOS computer is named as one")
        ok(arm(network_start=True) == 409, "and a start from the network is refused")
    elif secure:
        ok(v["obstacle"] == "secure_boot", "Secure Boot is named")
        ok(arm(network_start=True) == 409, "and a start from the network is refused")
        ok(firmware() == (before_once, order), "the firmware is as it was")
    elif ok(v["obstacle"] is None and v["entry"], "the agent found the firmware's network entry"):
        ok(not before_once, "nothing was set for the next start")
        ok(arm(network_start=True, restart="never") == 200, "a reinstall is armed for the next restart")
        agent("sync")
        once, now = firmware()
        ok(len(once) == 1, f"the next start is set, once ({once})")
        ok(now == order, "the boot order is unchanged")
        agent("sync")
        ok(view()["network_start"]["state"] == "set", "the console says it is set")
        request(f"/devices/{device}/reinstall", method="DELETE")
        agent("sync")
        ok(firmware() == ([], order), "cancelled: the next start is the disk's again, the order unchanged")
        if restart:
            boot = started()
            ok(arm(network_start=True, restart="now") == 200, "a reinstall is armed, restarting now")
            print(agent("sync")[-300:])
            end = time.time() + 15 * 60
            came_back = False
            while time.time() < end and not came_back:
                time.sleep(15)
                try:
                    now = started()
                    came_back = now[:2] == "20" and now != boot
                except subprocess.TimeoutExpired:
                    pass
            if ok(came_back, "it restarted by itself, and its own disk started when the network didn't answer"):
                line.terminate()
                line = tunnel()
                agent("sync")
                agent("sync")
                ok(firmware() == ([], order), "the firmware used it up; the boot order is unchanged")
                ok(view()["network_start"]["state"] == "missed", "the console says that it didn't reach the menu")
                locked = vm("(Get-BitLockerVolume C: -ErrorAction SilentlyContinue).ProtectionStatus")
                print("BitLocker on C::", locked or "not available")
finally:
    try:
        # Leave no armed reinstall and no one-time start behind.
        request(f"/devices/{device}/reinstall", method="DELETE")
        agent("sync")
        print("left behind for the next start:", firmware()[0] or "nothing")
        vm(f'Remove-Item -Recurse -Force "{DIR}"')
    except (NameError, OSError, subprocess.SubprocessError) as e:
        print("cleaning up:", e)
    line.terminate()
print(f"== network start: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
