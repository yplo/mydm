# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: Debian installed over the network from its own ISO (docs/NETBOOT.md "Debian") on empty
KVM machines, through netboot.xyz's loader, with the real server and agent.

    python server/deploy/lab-debian-netboot-test.py build      # in rust:1-bookworm
    ISO=<debian netinst.iso> LOADERS=<folder with netboot.xyz.kpxe and .efi> \\
        python server/deploy/lab-debian-netboot-test.py [bios uefi]
    python server/deploy/lab-debian-netboot-test.py --down

The server (mdm-api 18796, mdm-device 18797 and HTTPS 18798, database mdm_debnetboot_lab) runs in one
container on the Podman machine's network, QEMU in another one that gets /dev/kvm and nothing else
of the host. Run both steps through scripts/with-build-lock.ps1. Checks on each machine:

1. a registered machine with an empty disk boots from the network and installs with nobody at the
   keyboard;
2. its first boot installs the agent and enrolls over pinned HTTPS, into the profile's group and
   with the profile's host name;
3. the accounts are there without passwords, SSH works with the profile's key only, Debian's own
   package sources are set, the ISO's is off, and the script with the token is gone;
4. the serial console of the profile is on the installed system;
5. booted again, it starts from its disk;
6. the administrator of the group's policies (`managed_admin`) is made by the installer, and the
   agent takes it over: its password is in the vault although the policy refuses accounts that
   MyDM didn't make.

Prints PASS / FAIL lines and a total; removes its containers and database at the end (KEEP=1 not).
"""
import base64
import json
import os
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
LAB = os.path.join(ROOT, ".lab-debnetboot")
API = "http://127.0.0.1:18796"
DB = "mdm_debnetboot_lab"
CT = "mydm-debnetboot"
QEMU = "mydm-debnetboot-qemu"
VOL = "mydm-debnetboot-target"
SSH_PORT = 18799
VERSION = "26.12.99"
MANAGED = "labco-admin"
# QEMU's user network reaches the Podman machine's loopback at this address.
GATEWAY = "10.0.2.2"
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def wsl(cmd, timeout=900, stdin=None):
    r = subprocess.run(["wsl", "-d", "podman-machine-default", "-u", "root", "-e", "sh", "-c", cmd],
                       capture_output=True, timeout=timeout, input=(stdin or "").encode())
    return (r.stdout + r.stderr).decode(errors="replace").strip()


def run(ct, cmd, timeout=900, stdin=None):
    return wsl(f"podman exec -i {ct} sh -c {shlex.quote(cmd)}", timeout, stdin)


def wslpath(p):
    p = os.path.abspath(p).replace("\\", "/")
    return "/mnt/" + p[0].lower() + p[2:]


def build():
    print(wsl("nice -n 10 podman run --rm -e CARGO_BUILD_JOBS=2 -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_TARGET_DIR=/target "
              f"-e MDM_AGENT_VERSION={VERSION} -v {wslpath(ROOT)}:/src -v mydm-cargo:/usr/local/cargo/registry -v {VOL}:/target "
              "-w /src/server docker.io/library/rust:1-bookworm "
              "sh -c 'cargo build --locked -p mdm-api -p mdm-device -p mdm-keytool -p mdm-agent --bins 2>&1 | tail -5'",
              timeout=10800))


def down():
    wsl(f"podman rm -f {CT} {QEMU} >/dev/null 2>&1; "
        f"podman exec mdm-db psql -U mdm -d mdm -c 'DROP DATABASE IF EXISTS {DB} WITH (FORCE)'")


def api(path, body=None, method=None):
    """One call; a read whose connection breaks on the way into the Podman machine is asked again
    (docs/LAB-SETUP.md "Connections into the Podman machine break")."""
    for left in (2, 1, 0):
        try:
            return api_once(path, body, method)
        except (ConnectionError, TimeoutError, urllib.error.URLError) as e:
            if body is not None or method not in (None, "GET") or not left:
                raise
            print(f"   {path}: {e!r}, asked again", flush=True)
            time.sleep(5)


def api_once(path, body, method):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {ADMIN}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{path}: HTTP {e.code} {e.read().decode(errors='replace')[:300]}") from e


def ssh(cmd, timeout=60, user="labadmin"):
    return run(QEMU, f"ssh -q -p {SSH_PORT} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 "
                     f"-o BatchMode=yes {user}@127.0.0.1 {shlex.quote(cmd)}", timeout)


def start_machine(serial, uefi):
    fw = ""
    if uefi:
        fw = ("-drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd "
              "-drive if=pflash,format=raw,file=/vm/vars.fd ")
    loader = "netboot.xyz.efi" if uefi else "netboot.xyz.kpxe"
    # The disk first and the network second: an empty disk falls through to the network.
    out = run(QEMU, "qemu-system-x86_64 -daemonize -pidfile /vm/pid -machine q35,accel=kvm -cpu host -smp 2 -m 4096 "
                    f"-display none -vga std {fw}-smbios type=1,manufacturer=Lab,product=KVM,serial={serial} "
                    "-drive file=/vm/disk.qcow2,if=none,id=d0 -device virtio-blk-pci,drive=d0,bootindex=0 "
                    f"-netdev user,id=n0,tftp=/tftp,bootfile={loader},hostfwd=tcp:127.0.0.1:{SSH_PORT}-:22 "
                    "-device virtio-net-pci,netdev=n0,bootindex=1 "
                    "-monitor unix:/vm/monitor.sock,server=on,wait=off -serial file:/vm/serial.log")
    if out:
        print("  ", out[-300:])


def screenshot(name):
    run(QEMU, "echo 'screendump /vm/screen.ppm' | socat -t2 - UNIX-CONNECT:/vm/monitor.sock >/dev/null")
    data = wsl(f"podman exec {QEMU} base64 -w0 /vm/screen.ppm")
    path = os.path.join(LAB, name + ".ppm")
    with open(path, "wb") as f:
        f.write(base64.b64decode(data))
    print(f"   screen: {path}")


def install(kind, profile, group):
    print(f"--- {kind}", flush=True)
    uefi = kind == "uefi"
    serial = f"DEB{kind.upper()}01"
    api("/boot/hosts", {"serial": serial, "profile_id": profile, "hostname": f"deb-{kind}"})
    run(QEMU, "[ -f /vm/pid ] && kill $(cat /vm/pid); sleep 2; rm -rf /vm; mkdir -p /vm; "
              "qemu-img create -q -f qcow2 /vm/disk.qcow2 16G; cp /usr/share/OVMF/OVMF_VARS_4M.fd /vm/vars.fd")
    start_machine(serial, uefi)
    started = time.time()
    status = seen = None
    while time.time() - started < 2400:
        sessions = [s for s in api("/boot/sessions") if s.get("hostname") == f"deb-{kind}"]
        status = sessions[0]["status"] if sessions else None
        if status != seen:
            seen = status
            print(f"   {int(time.time() - started)} s: {status} {sessions[0].get('last_message') if sessions else ''}", flush=True)
        if status in ("enrolled", "compliant", "failed", "expired"):
            break
        time.sleep(10)
    ok(status in ("enrolled", "compliant"), f"{kind}: installed and enrolled with nobody at the keyboard ({status}, {int(time.time() - started)} s)")
    if status not in ("enrolled", "compliant"):
        screenshot(f"{kind}-stuck")
        print(run(QEMU, "tail -c 1500 /vm/serial.log"))
        return
    dev = next((d for d in api("/devices?hide_retired=true")["items"] if d.get("serial") == serial), None)
    ok(dev is not None and dev["device_group_id"] == group and dev["hostname"] == f"deb-{kind}",
       f"{kind}: in the profile's group under the profile's name ({dev and dev.get('hostname')})")
    # The first boot's script removes itself after the agent has enrolled.
    for _ in range(12):
        gone = ssh("test -e /usr/local/sbin/mdm-firstboot && echo there || echo gone")
        if gone == "gone":
            break
        time.sleep(5)
    ok(gone == "gone", f"{kind}: signed in with the profile's SSH key; the script with the token is gone ({gone})")
    ok("sudo" in ssh("id -Gn"), f"{kind}: labadmin is an administrator")
    ok("alice" in ssh("getent passwd alice"), f"{kind}: the second account is there")
    # Only the installer gives it the profile's SSH key; an account the agent made has none.
    ok(ssh("id -un", user=MANAGED) == MANAGED and "sudo" in ssh("id -Gn", user=MANAGED),
       f"{kind}: the installer made {MANAGED}, an administrator with the profile's SSH key")
    applied = []
    for _ in range(36):
        applied = [v for v in api(f"/devices/{dev['id']}/credentials").get("versions", [])
                   if v["account"] == MANAGED and v["status"] == "applied"] if dev else []
        if applied:
            break
        time.sleep(10)
    ok(applied, f"{kind}: the agent took {MANAGED} over and its password is in the vault ({len(applied)} applied)")
    sources = ssh("cat /etc/apt/sources.list /etc/apt/sources.list.d/debian.sources")
    ok("URIs: http://deb.debian.org/debian" in sources and "-security\n" in sources and "\ndeb cdrom" not in "\n" + sources,
       f"{kind}: Debian's package sources are set and the ISO's is off")
    ok("console=ttyS0" in ssh("cat /proc/cmdline"), f"{kind}: serial console on the installed system")
    ok(("/dev/mapper" in ssh("findmnt -no SOURCE /")) and (ssh("test -d /sys/firmware/efi && echo uefi || echo bios") == kind),
       f"{kind}: LVM on {kind.upper()}")
    print("  ", ssh("cat /etc/debian_version; df -h / | tail -1").replace("\n", " "))
    ssh("true")
    run(QEMU, "echo system_reset | socat -t2 - UNIX-CONNECT:/vm/monitor.sock >/dev/null")
    time.sleep(20)
    up = ""
    for _ in range(30):
        up = ssh("hostname")
        if up == f"deb-{kind}":
            break
        time.sleep(5)
    count = len([s for s in api("/boot/sessions") if s.get("hostname") == f"deb-{kind}"])
    ok(up == f"deb-{kind}" and count == 1, f"{kind}: starts from its disk after a restart ({count} install)")


args = sys.argv[1:]
if args == ["--down"]:
    down()
    sys.exit(0)
if args == ["build"]:
    build()
    sys.exit(0)
if any(a not in ("bios", "uefi") for a in args) or not os.environ.get("ISO") or not os.environ.get("LOADERS"):
    sys.exit(__doc__)
ISO, LOADERS = os.environ["ISO"], os.environ["LOADERS"]
os.makedirs(LAB, exist_ok=True)
if not os.path.exists(os.path.join(LAB, "admin.txt")):
    with open(os.path.join(LAB, "admin.txt"), "w") as f:
        f.write(os.urandom(32).hex())
ADMIN = open(os.path.join(LAB, "admin.txt")).read().strip()
try:
    down()
    for f in ("root-1.json", "root-ca.json"):
        if os.path.exists(os.path.join(LAB, f)):
            os.remove(os.path.join(LAB, f))
    wsl(f"podman exec mdm-db psql -U mdm -d mdm -c 'CREATE DATABASE {DB} OWNER mdm'")
    wsl(f"podman run -d --name {CT} --network host -v {VOL}:/target:ro -v {wslpath(ROOT)}:/src "
        f"-v {wslpath(ISO)}:/iso/debian.iso:ro docker.io/library/debian:bookworm sleep infinity")
    wsl(f"podman run -d --name {QEMU} --network host --device /dev/kvm -v {wslpath(LOADERS)}:/loaders:ro "
        "docker.io/library/debian:bookworm sleep infinity")
    run(CT, "apt-get update -q >/dev/null && apt-get install -y -q curl >/dev/null 2>&1; mkdir -p /opt/st /srv/content; "
            "for b in mdm-api mdm-device mdm-keytool; do cp /target/debug/$b /opt/st/; done")
    run(QEMU, "apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "
              "qemu-system-x86 qemu-utils ipxe-qemu ovmf openssh-client socat procps curl >/dev/null 2>&1; "
              "mkdir -p /root/.ssh /tftp; ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519; cp /loaders/netboot.xyz* /tftp/")
    kek = "kek-1:" + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    env = (f"MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/{DB} MDM_KEK={kek} MDM_CONTENT_DIR=/srv/content RUST_LOG=info "
           f"MDM_PUBLIC_URL=https://{GATEWAY}:18798 MDM_BOOTSTRAP_URL=http://{GATEWAY}:18797")
    run(CT, f"{env} MDM_API_LISTEN=127.0.0.1:18796 MDM_ADMIN_TOKENS={ADMIN} MDM_DEFAULT_FEEDS=none MDM_APP_UPDATES_TICK_SECS=0 "
            "nohup /opt/st/mdm-api > /tmp/api.log 2>&1 &")
    up = False
    for _ in range(60):
        up = "v1" in run(CT, f"curl -fsS {API}/api/versions")
        if up:
            break
        time.sleep(2)
    ok(up, "branch test server up")
    print("  ", run(CT, f"cd /src && API={API} ADMIN={ADMIN} LAB=.lab-debnetboot KEYTOOL=/opt/st/mdm-keytool sh server/deploy/lab-setup.sh 2>&1 | tail -1"))
    run(CT, f"{env} MDM_DEVICE_LISTEN=127.0.0.1:18797 MDM_DEVICE_TLS_LISTEN=127.0.0.1:18798 MDM_TLS_NAMES={GATEWAY} "
            f"MDM_NETBOOT_URL=http://{GATEWAY}:18797 MDM_NETBOOT_DIR=/tmp MDM_NETBOOT_TFTP_LISTEN=127.0.0.1:18795 "
            "nohup /opt/st/mdm-device > /tmp/device.log 2>&1 &")
    time.sleep(5)
    # The loader's own files come from QEMU's TFTP server, with the menu the MDM's TFTP server gives.
    for f in ("menu.ipxe", "local-vars.ipxe"):
        run(QEMU, f"curl -fsS -o /tftp/{f} tftp://127.0.0.1:18795/{f}")
    ok("boot/v1/menu.ipxe" in run(QEMU, "cat /tftp/menu.ipxe"), "the MDM's TFTP server hands out its menu")

    def upload(path, file):
        # The token goes in on standard input, never on a command line.
        out = run(CT, f"curl -fsS -H @- -H 'Content-Type: application/octet-stream' -H 'X-Filename: {os.path.basename(file)}' "
                      f"-X POST -T {file} '{API}/api/v1{path}'", 1800, stdin=f"Authorization: Bearer {ADMIN}\n")
        return json.loads(out)

    upload(f"/agent-releases/desktop?package=static&arch=x86_64&version={VERSION}", "/target/debug/mdm-agent")
    blob = upload("/content", "/iso/debian.iso")
    group = api("/device-groups", {"name": "Debian lab"})["id"]
    policy = api("/policies", {"name": "Debian lab administrator"})["id"]
    version = api(f"/policies/{policy}/versions", {"settings": [
        {"type": "desktop.credential_rotation@1", "id": "company-admin", "platforms": ["linux"],
         "value": {"account": MANAGED, "create_if_missing": True, "existing": "refuse"}},
        {"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 60}}]})["version"]
    api(f"/device-groups/{group}/policies",
        {"assignments": [{"policy_id": policy, "version": version, "priority": 10}]}, "PUT")
    image = api("/boot/images", {"name": "Debian", "os_family": "debian", "sha256": blob["sha256"]})
    ok(image.get("arch") == "x86_64", f"the ISO is taken as a Debian image ({image.get('arch')}, version {image.get('version')})")
    key = run(QEMU, "cat /root/.ssh/id_ed25519.pub")
    profile = api("/boot/profiles", {
        "name": "Debian lab", "image_id": image["id"], "device_group_id": group,
        "settings": {"timezone": "Asia/Singapore", "ssh_server": True, "ssh_keys": [key], "serial_console": True,
                     "managed_admin": True,
                     "accounts": [{"name": "labadmin", "full_name": "Lab Admin", "admin": True},
                                  {"name": "alice", "full_name": "Alice Example"}]}})["id"]
    for kind in args or ["bios", "uefi"]:
        try:
            install(kind, profile, group)
        except Exception as e:  # noqa: BLE001
            ok(False, f"{kind}: stopped by {e!r}")
    if failed:
        print(run(CT, "grep -iE 'warn|error' /tmp/device.log | tail -15"))
finally:
    if "KEEP" not in os.environ:
        down()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
