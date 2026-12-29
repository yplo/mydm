# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: does erasing a Linux computer (docs/contracts/v1.md §53) leave anything behind?
Against the branch test server of `sh server/deploy/lab.sh up erase`; the Windows one is
lab-erase-test.py.

    python server/deploy/lab-erase-linux-test.py <Linux mdm-agent> [--erase-only | --scan-only]

It ERASES the VM it runs on, so it makes its own throwaway copy `tmp-erase-linux` of mdm-ubuntu
(which must be off) with a network address of its own, and refuses any other name.

1. Files in a person's home, in /srv, on a second drive, small files and a file deleted before are
   planted; every 512-byte sector carries a name.
2. The agent enrolls, the server sends `wipe` with a boot profile for Ubuntu, the agent restarts
   into the installer, which overwrites both drives and installs Ubuntu.
3. The VM is switched off, its drives are copied flat and searched for the planted sectors.

The installer reaches the server through the VM mdm-labhost (started when it isn't running), which
forwards one port to this PC. `--erase-only` needs the PC's turn for lab VMs; `--scan-only` runs
no VM. Prints PASS / FAIL lines and a total.
"""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time

# lsblk draws its tree with characters a Windows console code page lacks.
sys.stdout.reconfigure(errors="replace")
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("erase_lab", os.path.join(HERE, "lab-erase-test.py"))
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
ok, note, api, vmrun, ssh, put = lab.ok, lab.note, lab.api, lab.vmrun, lab.ssh, lab.put

VMS = r"E:\VirtualMachines\mydm-lab"
NAME, MAC = os.environ.get("MDM_ERASE_LINUX_VM", "tmp-erase-linux"), "00:50:56:3a:1e:01"
lab.DIR = os.path.join(VMS, NAME)
lab.VMX = os.path.join(lab.DIR, NAME + ".vmx")
lab.PLANTED = {"HOME": 200, "SRV": 200, "SECONDDISK": 200, "DELETED": 200}
SOURCE = os.path.join(VMS, "mdm-ubuntu", "mdm-ubuntu.vmx")
MEMORY_MB = 8192  # docs/NETBOOT.md: Ubuntu needs at least 8 GB
STALL_SECS = 45 * 60
# A copy of mdm-labhost can stand in while the owner has it open in Workstation (MDM_ERASE_HOST_VM);
# it keeps the address, so it never runs beside the original.
HOSTNAME = os.environ.get("MDM_ERASE_HOST_VM", "mdm-labhost")
HOSTVM, HOSTIP = os.path.join(VMS, HOSTNAME, HOSTNAME + ".vmx"), "192.168.243.10"
ISO = os.path.join(VMS, "iso", "ubuntu-24.04.4-live-server-amd64.iso")

PLANT = r"""
set -e
grep -qi vmware /sys/class/dmi/id/sys_vendor
systemctl disable --now mydm-agent 2>/dev/null || true
cat > /tmp/plant.py <<'PY'
import os, sys
path, tag, mb = sys.argv[1], sys.argv[2], int(sys.argv[3])
os.makedirs(os.path.dirname(path), exist_ok=True)
block = ("MYDMTRIAL-%s-" % tag * 40)[:512].encode() * 2048
with open(path, "wb") as f:
    for _ in range(mb):
        f.write(block)
    f.flush(); os.fsync(f.fileno())
PY
root=$(lsblk -snro NAME,TYPE "$(findmnt -no SOURCE /)" | awk '$2 == "disk" {print $1}')
two=$(lsblk -dnro NAME,TYPE | awk -v r="$root" '$2 == "disk" && $1 != r && $1 !~ /^fd/ {print $1}')
test -b "/dev/$root" && test -b "/dev/$two"
mkfs.ext4 -qF "/dev/$two"; mkdir -p /data; mount "/dev/$two" /data
useradd -m leftover
python3 /tmp/plant.py /home/leftover/payroll.bin HOME 200
python3 /tmp/plant.py /srv/contracts.bin SRV 200
python3 /tmp/plant.py /data/backup.bin SECONDDISK 200
mkdir /srv/notes; for i in $(seq 500); do printf 'MYDMTRIAL-SMALL-%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 > /srv/notes/$i.txt; done
python3 /tmp/plant.py /srv/old.bin DELETED 200; rm /srv/old.bin
sync
echo "planted; system on $root, second drive $two"
"""

FORWARD = """
import asyncio
async def pipe(r, w):
    try:
        while b := await r.read(1 << 16):
            w.write(b); await w.drain()
    except OSError: pass
    finally: w.close()
async def one(r, w):
    try: r2, w2 = await asyncio.open_connection("127.0.0.1", 21662)
    except OSError: return w.close()
    await asyncio.gather(pipe(r, w2), pipe(r2, w))
async def main():
    async with await asyncio.start_server(one, "0.0.0.0", 21661) as s: await s.serve_forever()
asyncio.run(main())
"""


def host_ssh(*args, **kw):
    return subprocess.Popen(["ssh", *lab.OPTS, *args], **kw)


def forwarder():
    """Port 21661 of mdm-labhost leads to the branch server on this PC."""
    running = vmrun("list")
    if HOSTNAME != "mdm-labhost" and "mdm-labhost.vmx" in running:
        lab.refuse("mdm-labhost runs: its copy would take the same address")
    started = HOSTNAME + ".vmx" not in running
    if started:
        vmrun("start", HOSTVM, "nogui")
    for _ in range(60):
        if subprocess.run(["ssh", *lab.OPTS, f"lab@{HOSTIP}", "true"], capture_output=True).returncode == 0:
            break
        time.sleep(4)
    t = host_ssh("-o", "ExitOnForwardFailure=yes", "-R", "127.0.0.1:21662:127.0.0.1:21661", f"lab@{HOSTIP}",
                 "exec python3 -", stdin=subprocess.PIPE)
    t.stdin.write(FORWARD.encode())
    t.stdin.close()
    time.sleep(3)
    return t, started


def prepare():
    others = [v for v in vmrun("list").splitlines() if "mydm-lab" in v and "labhost" not in v]
    if others:
        lab.refuse(f"another lab VM is running: {others}")
    assert NAME.startswith("tmp-erase-"), "only ever erase a throwaway copy"
    for d in (lab.DIR, os.path.dirname(SOURCE)):
        if lab.held(d):
            lab.refuse(f"{os.path.basename(d)} is in use: {lab.held(d)}")
    # A copy an earlier run left behind.
    if os.path.exists(lab.VMX):
        vmrun("deleteVM", lab.VMX)
    shutil.rmtree(lab.DIR, ignore_errors=True)
    assert not os.path.exists(lab.VMX), f"delete {lab.DIR} first"
    vmrun("clone", SOURCE, lab.VMX, "full", f"-cloneName={NAME}")
    subprocess.run([lab.VDISK, "-q", "-c", "-s", "4GB", "-a", "lsilogic", "-t", "0", os.path.join(lab.DIR, "second.vmdk")],
                   check=True, capture_output=True)
    # Ubuntu's network installer copies the whole ISO into memory: 2 GB ends in an initramfs shell.
    drop = ("sata0:4.", "ethernet0.address ", "ethernet0.addresstype", "ethernet0.generatedaddress", "bios.bootorder",
            "memsize")
    lines = [x for x in open(lab.VMX).read().splitlines() if not x.lower().startswith(drop)]
    lines += ['sata0:4.present = "TRUE"', 'sata0:4.fileName = "second.vmdk"', 'ethernet0.addressType = "static"',
              f'ethernet0.address = "{MAC}"', 'bios.bootOrder = "hdd"', 'bios.hddOrder = "sata0:0"', f'memsize = "{MEMORY_MB}"']
    open(lab.VMX, "w").write("\n".join(lab.vnc(lines)) + "\n")
    vmrun("start", lab.VMX, "nogui")


def wait_for(what, seconds, every=10):
    end = time.time() + seconds
    while time.time() < end:
        if r := what():
            return r
        time.sleep(every)
    return None


def lease():
    """Newest address VMware gave the copy (its clone asks with an identifier of its own)."""
    got = ("", "")
    for ip, b in re.findall(r"lease (\S+) \{(.*?)\}", open(lab.LEASES, errors="replace").read(), re.S):
        if MAC in b.lower():
            h = re.search(r'client-hostname "([^"]*)"', b)
            got = (ip, h.group(1) if h else "")
    return got


lab.lease = lease


def profile():
    """Ubuntu boot image and profile on the branch server."""
    digest = None
    for img in api("/boot/images"):
        if img["os_family"] == "ubuntu" and not img.get("retired_at"):
            digest = img
    if not digest:
        sha = subprocess.run(["sha256sum", ISO], capture_output=True, text=True).stdout.split()[0].lstrip("\\")
        admin = open(os.path.join(lab.LAB, "admin.txt")).read().strip()
        subprocess.run(["curl", "-fsS", "-X", "POST", "-T", ISO, "-H", "Content-Type: application/x-iso9660-image",
                        "-H", f"X-Content-Sha256: {sha}", "-H", "@-", lab.API + "/content", "-o", os.devnull],
                       input=f"Authorization: Bearer {admin}\n".encode(), check=True)
        digest = api("/boot/images", {"name": os.path.basename(ISO), "os_family": "ubuntu", "sha256": sha})
    group = next((g for g in api("/device-groups") if g["name"] == "Erase lab"), None) or \
        api("/device-groups", {"name": "Erase lab"})
    p = next((p for p in api("/boot/profiles") if p["name"] == "Erase lab ubuntu" and not p.get("retired_at")), None)
    key = open(lab.KEY + ".pub").read().strip()
    return p or api("/boot/profiles", {
        "name": "Erase lab ubuntu", "image_id": digest["id"], "device_group_id": group["id"],
        "settings": {"hostname": "erased-{serial}", "timezone": "Asia/Singapore", "ssh_server": True, "ssh_keys": [key],
                     "accounts": [{"name": "lab", "full_name": "Lab Admin", "admin": True}]}})


def erase(agent):
    assert wait_for(lambda: lease()[0] and "up" in ssh("uptime"), 600, 5), "the copy doesn't answer"
    r = subprocess.run(["ssh", *lab.OPTS, f"lab@{lease()[0]}", "sudo bash -s"], input=PLANT.encode(), capture_output=True)
    out = (r.stdout + r.stderr).decode("utf-8", "replace").strip()
    if not ok("planted" in out, "test data planted on both drives", out):
        raise SystemExit(1)
    note(out[-200:])
    put(agent, "/tmp/mdm-agent")
    token = api("/enrollment-tokens", {"platform": "linux"})["token"]
    a = "/opt/trial/mdm-agent --dir /opt/trial/state"
    out = ssh("sudo mkdir -p /opt/trial && sudo install -m 755 /tmp/mdm-agent /opt/trial/mdm-agent && "
              f"sudo {a} enroll --server http://{HOSTIP}:21661 --token {token} --allow-http 2>&1 | tail -3; "
              f"sudo {a} sync 2>&1 | tail -5")
    note(out)
    dev = next((d for d in api("/devices?hide_retired=true")["items"] if d["platform"] == "linux"), None)
    if not ok(dev, "the copy is enrolled", out):
        raise SystemExit(1)
    did = dev["id"]
    e = api(f"/devices/{did}/erase")
    ok(e.get("support") == "linux_reinstall", "its page offers to erase it", e)
    profile()
    lab.console("console-erase-linux", did)
    c = api(f"/devices/{did}/commands", {"type": "wipe"})
    ok(c.get("http_error") == 400, "without a boot profile Wipe is refused", c)
    c = api(f"/devices/{did}/commands", {"type": "wipe", "boot_profile_id": profile()["id"]})
    ok("http_error" not in c, "with one it is accepted", c)
    note(ssh(f"sudo {a} sync 2>&1 | tail -8"))
    if not ok(api(f"/devices/{did}")["status"] == "retired", "the agent confirmed and the record is retired"):
        raise SystemExit(1)
    seen = []
    changed = [time.time()]

    def session():
        s = next(iter(sorted(api("/boot/sessions"), key=lambda s: s["created_at"], reverse=True)), None)
        if s and (s["status"], s.get("last_message")) not in seen:
            seen.append((s["status"], s.get("last_message")))
            changed[0] = time.time()
            note(f"{s['status']}: {s.get('last_message')}")
            lab.screen(f"linux-erase-{len(seen)}")
        if time.time() - changed[0] > STALL_SECS:
            # The installer reports as it goes; silence this long means it stopped (a shell, a hang).
            lab.screen("linux-erase-stalled")
            note(f"no news from the install for {STALL_SECS // 60} minutes")
            return {"status": "stalled"}
        return s and s["status"] in ("first_boot", "enrolled", "compliant", "failed", "expired", "cancelled") and s
    s = wait_for(session, 4 * 3600, 20)
    ok(s and s["status"] in ("first_boot", "enrolled", "compliant"), "the installer overwrote the drives and installed Ubuntu", s)
    events = api(f"/boot/sessions/{s['id']}").get("events", []) if s and s.get("id") else []
    ok(any(e.get("message") == "overwriting the drives" for e in events), "the server saw the overwriting",
       [(e.get("kind"), e.get("message")) for e in events][-8:])
    for e in events:
        if e.get("kind") == "failed" and (e.get("data") or {}).get("log"):
            note("the installer's log ends:\n" + e["data"]["log"][-2500:])
    ok(wait_for(lambda: "erased-" in ssh("hostname"), 900), "the fresh Ubuntu runs", ssh("hostname"))
    note(ssh("ls /home; lsblk"))
    vmrun("stop", lab.VMX, "soft")


def scan():
    lab.scan_drives()
    shutil.rmtree(lab.FLAT, ignore_errors=True)


if __name__ == "__main__":
    if "--scan-only" not in sys.argv:
        t, started = forwarder()
        try:
            prepare()
            erase(sys.argv[1])
        finally:
            t.kill()
            if NAME in vmrun("list"):
                vmrun("stop", lab.VMX, "hard")
            if started:
                vmrun("stop", HOSTVM, "soft")
    if "--erase-only" not in sys.argv:
        scan()
    print(f"{lab.passed} passed, {lab.failed} failed")
    sys.exit(1 if lab.failed else 0)
