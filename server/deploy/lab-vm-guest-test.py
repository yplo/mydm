# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: virtual machine guests (docs/contracts/v1.md §49) on real KVM machines, set up as
Proxmox VE does it: a virtio channel for the QEMU guest agent and a serial port as a socket.

    python server/deploy/lab-vm-guest-test.py build            # in rust:1-bookworm
    python server/deploy/lab-vm-guest-test.py [ubuntu rocky]
    python server/deploy/lab-vm-guest-test.py --serve          # only the server, for lab-vmware-guest-test.py
    python server/deploy/lab-vm-guest-test.py --down

The server (mdm-api 18896, mdm-device 18897, database mdm_vmguest_lab) runs in one container on the
Podman machine's network, QEMU in another one that gets /dev/kvm and nothing else of the host. The
machines are Ubuntu 24.04 (BIOS) and Rocky 10 (UEFI) cloud images from
E:/VirtualMachines/mydm-lab/images (IMAGES overrides), used through a copy. Run `build` through
scripts/with-build-lock.ps1. Checks on each:

1. the cloud image's own serial console is taken out, so the port is silent as after a normal
   installation, and the machine enrolls and reports a KVM machine with a port and a channel;
2. one round with both settings: the guest agent answers the host over the channel, and a sign-in
   prompt is on the port, before any restart;
3. after a restart the boot menu, the kernel's messages and the prompt are on the port, and the
   setting is compliant without a note;
4. a changed start-up file is put back;
5. the settings dropped: package gone, start-up configuration as before, and the port silent after
   another restart.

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
LAB = os.path.join(ROOT, ".lab-vmguest")
IMAGES = os.environ.get("IMAGES", "E:/VirtualMachines/mydm-lab/images")
API = "http://127.0.0.1:18896"
DB = "mdm_vmguest_lab"
CT = "mydm-vmguest"
QEMU = "mydm-vmguest-qemu"
VOL = "mydm-vmguest-target"
AGENT = "/opt/mdm-agent --dir /var/lib/vmguest-agent"
SSH_PORT = 18898
OS = {
    "ubuntu": ("noble-server-cloudimg-amd64.img", False),
    "rocky": ("Rocky-10-GenericCloud-Base.latest.x86_64.qcow2", True),
}
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def wsl(cmd, timeout=900, stdin=None):
    r = subprocess.run(["wsl", "-d", "podman-machine-default", "-u", "root", "-e", "sh", "-c", cmd],
                       capture_output=True, text=True, timeout=timeout, input=stdin, encoding="utf-8", errors="replace")
    return (r.stdout + r.stderr).strip()


def run(ct, cmd, timeout=900, stdin=None):
    return wsl(f"podman exec -i {ct} sh -c {shlex.quote(cmd)}", timeout, stdin if stdin is not None else "")


def wslpath(p):
    p = os.path.abspath(p).replace("\\", "/")
    return "/mnt/" + p[0].lower() + p[2:]


def build():
    print(wsl(f"nice -n 10 podman run --rm -e CARGO_BUILD_JOBS=2 -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_TARGET_DIR=/target "
              f"-v {wslpath(ROOT)}:/src -v mydm-cargo:/usr/local/cargo/registry -v {VOL}:/target "
              f"-w /src/server docker.io/library/rust:1-bookworm "
              f"sh -c 'cargo build --locked -p mdm-api -p mdm-device -p mdm-keytool -p mdm-agent --bins 2>&1 | tail -5'",
              timeout=10800))


def down():
    wsl(f"podman rm -f {CT} {QEMU} >/dev/null 2>&1; "
        f"podman exec mdm-db psql -U mdm -d mdm -c 'DROP DATABASE IF EXISTS {DB} WITH (FORCE)'")


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {ADMIN}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        return {"http_error": e.code, "body": e.read().decode(errors="replace")[:300]}


def line(out, kind):
    return next((ln.strip() for ln in out.splitlines() if kind in ln), out[-200:])


TOOLS = {"type": "linux.vm_guest_tools@1", "value": {}}
CONSOLE = {"type": "desktop.serial_console@1", "value": {}}
# The images come with a serial console of their own; a machine installed from an ISO doesn't.
PLAIN = {
    "ubuntu": "rm -f /etc/default/grub.d/50-cloudimg-settings.cfg; "
              "sed -i 's/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=2/; s/^GRUB_TIMEOUT_STYLE=.*/GRUB_TIMEOUT_STYLE=menu/' /etc/default/grub; "
              "sed -i 's/console=[^ \"]*//g' /etc/default/grub; update-grub 2>&1",
    "rocky": "sed -i 's/console=[^ \"]*//g; s/^GRUB_TERMINAL.*/GRUB_TERMINAL_OUTPUT=console/; /^GRUB_SERIAL_COMMAND/d; "
             "s/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=2/' /etc/default/grub; "
             "for a in $(grubby --info=DEFAULT | grep -o 'console=[^ \"]*'); do grubby --update-kernel=ALL --remove-args=$a; done; "
             "grub2-mkconfig -o /boot/grub2/grub.cfg 2>&1; "
             # the cloud image has the guest agent already; the agent never removes what it didn't install
             "dnf -y -q remove qemu-guest-agent 2>&1",
}


class Machine:
    def __init__(self, name):
        self.name = name
        image, uefi = OS[name]
        run(QEMU, "pkill qemu-system; sleep 1; rm -rf /vm; mkdir -p /vm/seed")
        print(run(QEMU, f"qemu-img convert -O qcow2 /images/{image} /vm/disk.qcow2 && qemu-img resize -q /vm/disk.qcow2 12G; ls -la /vm/disk.qcow2", 1800))
        run(QEMU, "test -f /root/.ssh/id_ed25519 || ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519")
        key = run(QEMU, "cat /root/.ssh/id_ed25519.pub")
        user = f"#cloud-config\ndisable_root: false\nusers:\n  - name: root\n    ssh_authorized_keys: ['{key}']\n"
        run(QEMU, "cat > /vm/seed/user-data", stdin=user)
        run(QEMU, f"printf 'instance-id: {name}\\nlocal-hostname: vm-{name}\\n' > /vm/seed/meta-data; "
                  "cd /vm/seed && genisoimage -quiet -output /vm/seed.iso -volid cidata -joliet -rock user-data meta-data")
        fw = ""
        if uefi:
            run(QEMU, "cp /usr/share/OVMF/OVMF_VARS_4M.fd /vm/vars.fd")
            fw = ("-drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd "
                  "-drive if=pflash,format=raw,file=/vm/vars.fd ")
        # Serial port and guest agent channel as Proxmox VE's `serial0: socket` and `agent: 1`.
        out = run(QEMU, "qemu-system-x86_64 -daemonize -pidfile /vm/pid -machine q35,accel=kvm -cpu host -smp 2 -m 2048 "
                        f"-display none -vga std {fw}"
                        "-drive file=/vm/disk.qcow2,if=virtio -drive file=/vm/seed.iso,if=virtio,format=raw,readonly=on "
                        f"-netdev user,id=n0,hostfwd=tcp:127.0.0.1:{SSH_PORT}-:22 -device virtio-net-pci,netdev=n0 "
                        "-chardev socket,id=s0,path=/vm/serial.sock,server=on,wait=off,logfile=/vm/serial.log -serial chardev:s0 "
                        "-device virtio-serial-pci -chardev socket,id=qga0,path=/vm/qga.sock,server=on,wait=off "
                        "-device virtserialport,chardev=qga0,name=org.qemu.guest_agent.0")
        if out:
            print("  ", out[-300:])
        self.wait()

    def sh(self, cmd, timeout=900, stdin=None):
        return run(QEMU, f"ssh -q -p {SSH_PORT} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 "
                         f"root@127.0.0.1 {shlex.quote(cmd)}", timeout, stdin)

    def wait(self, boot=None):
        for _ in range(90):
            b = self.sh("cat /proc/sys/kernel/random/boot_id")
            if len(b) == 36 and b != boot:
                self.sh("cloud-init status --wait >/dev/null 2>&1; systemctl is-system-running --wait >/dev/null 2>&1")
                return
            time.sleep(3)
        raise RuntimeError("no SSH into the machine; its port said: " + self.port()[-400:])

    def reboot(self):
        """Restart, with the port's log empty from before the start."""
        boot = self.sh("cat /proc/sys/kernel/random/boot_id")
        self.sh("sync; systemctl reboot")
        # The last messages of the shutdown belong to the system that stops.
        time.sleep(2)
        self.wait(boot)

    def clear(self):
        run(QEMU, ": > /vm/serial.log")

    def port(self):
        return run(QEMU, "tr -d '\\000' < /vm/serial.log")

    def sync(self):
        return self.sh(f"{AGENT} sync 2>&1")

    def host_ping(self):
        """What Proxmox VE does: ask the guest agent over the channel."""
        out = run(QEMU, "(printf '{\"execute\":\"guest-ping\"}\\n'; sleep 2) | socat -t3 - UNIX-CONNECT:/vm/qga.sock")
        return '"return"' in out


def machine_run(name, gateway):
    print(f"--- {name}", flush=True)
    m = Machine(name)
    group = api("/device-groups", {"name": f"VM {name}"})["id"]
    policy = api("/policies", {"name": f"VM {name}"})["id"]

    def assign(settings):
        v = api(f"/policies/{policy}/versions", {"settings": settings})
        if "http_error" in v:
            raise RuntimeError(f"publishing: {v}")
        api(f"/device-groups/{group}/policies",
            {"assignments": [{"policy_id": policy, "version": v["version"], "priority": 10}]}, "PUT")

    # 1. as after a normal installation
    m.sh(PLAIN[name])
    m.reboot()
    m.clear()
    m.reboot()
    ok("Linux version" not in m.port() and "login:" not in m.port(), f"{name}: the port is silent to begin with")
    before = m.sh("cat /proc/cmdline")
    grub_before = m.sh("cat /etc/default/grub; ls /etc/default/grub.d 2>/dev/null")
    run(QEMU, f"scp -q -P {SSH_PORT} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
              "/target/debug/mdm-agent root@127.0.0.1:/opt/mdm-agent")
    t = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group})["token"]
    m.sh("umask 077; cat > /root/token", stdin=t + "\n")
    out = m.sh(f"{AGENT} enroll --server http://{gateway}:18897 --token-file /root/token --allow-http 2>&1; rm -f /root/token")
    out += m.sync()
    dev = next((d["id"] for d in api("/devices?hide_retired=true")["items"] if d.get("device_group_id") == group), None)
    ok(dev is not None, f"{name}: enrolled")
    if dev is None:
        raise RuntimeError(out[-300:])
    v = json.loads(m.sh(f"{AGENT} inventory virtualization 2>/dev/null") or "{}")
    v = v.get("virtualization", v)
    ok((v.get("kind"), v.get("platform"), v.get("guest_tools"), v.get("agent_channel"), v.get("serial_ports")) ==
       ("vm", "kvm", [], True, ["ttyS0"]), f"{name}: reports a KVM machine with a channel and a port ({json.dumps(v)})")
    ok(not m.host_ping(), f"{name}: no guest agent answers the host yet")

    # 2. both settings
    assign([TOOLS, CONSOLE])
    m.clear()
    out = m.sync()
    print("  ", line(out, "linux.vm_guest_tools"))
    print("  ", line(out, "desktop.serial_console"))
    ok(m.host_ping(), f"{name}: the guest agent answers the host")
    time.sleep(3)
    ok("login:" in m.port(), f"{name}: sign-in prompt on the port before any restart")
    ok("next restart" in line(out, "desktop.serial_console"), f"{name}: the rest is announced for the next restart")

    # 3. restart
    m.clear()
    m.reboot()
    time.sleep(3)
    p = m.port()
    ok("GRUB" in p or "Booting" in p, f"{name}: boot menu on the port")
    cmdline = m.sh("cat /proc/cmdline")
    # `quiet` (the admin's choice, kept) hides the kernel's notices; the console is still on the port
    ok("console=ttyS0" in cmdline and ("Linux version" in p or " quiet" in f" {cmdline}"),
       f"{name}: the kernel's console on the port ({cmdline})")
    ok("login:" in p, f"{name}: the prompt after the restart")
    ok(m.host_ping(), f"{name}: the guest agent answers after the restart")
    out = m.sync()
    c = line(out, "desktop.serial_console")
    ok("Compliant" in c and "restart" not in c, f"{name}: compliant without a note ({c})")

    # 4. drift
    m.sh("f=/etc/default/grub.d/90-mydm-serial.cfg; test -f $f && rm $f || sed -i '/GRUB_SERIAL_COMMAND/d' /etc/default/grub")
    out = m.sync()
    ok(m.sh("grep -rhs GRUB_SERIAL_COMMAND /etc/default/grub /etc/default/grub.d | grep -c unit=0") == "1",
       f"{name}: a changed start-up file is put back ({line(out, 'desktop.serial_console')})")

    # 5. dropped
    assign([])
    m.sync()
    ok(m.sh("test -x /usr/sbin/qemu-ga -o -x /usr/bin/qemu-ga && echo there || echo gone") == "gone", f"{name}: the guest agent is gone")
    ok(m.sh("cat /etc/default/grub; ls /etc/default/grub.d 2>/dev/null") == grub_before, f"{name}: GRUB's settings as before")
    m.clear()
    m.reboot()
    time.sleep(3)
    p = m.port()
    ok("Linux version" not in p and "login:" not in p, f"{name}: the port is silent again")
    ok(m.sh("cat /proc/cmdline").split()[1:] == before.split()[1:], f"{name}: the kernel's command line as before")


args = sys.argv[1:]
if args == ["--down"]:
    down()
    sys.exit(0)
if args == ["build"]:
    build()
    sys.exit(0)
serve_only = args == ["--serve"]
if serve_only:
    args = []
elif any(a not in OS for a in args):
    sys.exit(__doc__)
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
    # QEMU's user network reaches the Podman machine's loopback as 10.0.2.2.
    gateway = "10.0.2.2"
    wsl(f"podman run -d --name {CT} --network host -v {VOL}:/target:ro -v {wslpath(ROOT)}:/src "
        "docker.io/library/debian:bookworm sleep infinity")
    run(CT, "apt-get update -q >/dev/null && apt-get install -y -q curl >/dev/null 2>&1; mkdir -p /opt/st /tmp/content; "
            "for b in mdm-api mdm-device mdm-keytool; do cp /target/debug/$b /opt/st/; done")
    if not serve_only:
        wsl(f"podman run -d --name {QEMU} --network host --device /dev/kvm -v {VOL}:/target:ro -v {wslpath(IMAGES)}:/images:ro "
            "docker.io/library/debian:bookworm sleep infinity")
        run(QEMU, "apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "
                  "qemu-system-x86 qemu-utils ovmf genisoimage openssh-client socat procps >/dev/null 2>&1; mkdir -p /root/.ssh")
    kek = "kek-1:" + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    env = f"MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/{DB} MDM_KEK={kek} MDM_CONTENT_DIR=/tmp/content RUST_LOG=info"
    run(CT, f"{env} MDM_API_LISTEN=127.0.0.1:18896 MDM_ADMIN_TOKENS={ADMIN} MDM_DEFAULT_FEEDS=none MDM_APP_UPDATES_TICK_SECS=0 "
            f"MDM_PUBLIC_URL=http://{gateway}:18897 nohup /opt/st/mdm-api > /tmp/api.log 2>&1 &")
    run(CT, f"{env} MDM_DEVICE_LISTEN=127.0.0.1:18897 nohup /opt/st/mdm-device > /tmp/device.log 2>&1 &")
    up = False
    for _ in range(60):
        up = "v1" in run(CT, f"curl -fsS {API}/api/versions")
        if up:
            break
        time.sleep(2)
    ok(up, "branch test server up")
    print("  ", run(CT, f"cd /src && API={API} ADMIN={ADMIN} LAB=.lab-vmguest KEYTOOL=/opt/st/mdm-keytool sh server/deploy/lab-setup.sh 2>&1 | tail -1"))
    for name in [] if serve_only else args or list(OS):
        try:
            machine_run(name, gateway)
        except Exception as e:  # noqa: BLE001
            ok(False, f"{name}: stopped by {e!r}")
finally:
    if "KEEP" not in os.environ and not (serve_only and not failed):
        down()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
