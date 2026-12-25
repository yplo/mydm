# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: USB device control on Linux (desktop.usb_control@1, docs/contracts/v1.md §59) on real
KVM machines, with QEMU's USB stick and keyboard plugged in and out through its monitor.

    python server/deploy/lab-usb-test.py build            # in rust:1-bookworm
    python server/deploy/lab-usb-test.py build-windows    # cargo on the Windows host
    python server/deploy/lab-usb-test.py [ubuntu rocky windows]
    python server/deploy/lab-usb-test.py --down

`windows` boots a copy-on-write overlay of WINIMAGE (default
E:/VirtualMachines/mydm-lab/qemu-win11/disk.qcow2, the mdm-win11 lab VM converted, BIOS, SATA,
OpenSSH for `lab` with .lab/vm_ed25519) with the same emulated sticks, points its MyDMAgent service
at the branch's agent, and checks Windows' device installation restrictions the same way (no
fail_closed there: Windows keeps its restrictions while the agent is stopped).

The server (mdm-api 18950, mdm-device 18951, database mdm_usb_lab) runs in one container on the
Podman machine's network, QEMU in another one that gets /dev/kvm and nothing else of the host. The
machines are Ubuntu 24.04 (BIOS) and Rocky 10 (UEFI) cloud images from
E:/VirtualMachines/mydm-lab/images (IMAGES overrides), used through a copy, each with an xHCI
controller and a USB keyboard. The agent runs as a transient systemd service with the
`ExecStopPost` line of the real unit. Run `build` through scripts/with-build-lock.ps1. Checks on
each:

1. monitor: a stick plugged in works and its `connected` event reaches the server with its serial;
2. audit: a `would_block` event, the stick still works;
3. enforce with storage blocked: the stick already plugged in is taken out (`apply_to_connected`),
   the keyboard keeps working, the root hubs take no new device by themselves, the block is on the
   server; a second stick plugged in now stays out;
4. the person asks through the local socket, as the tray does; the request is approved in the API
   for that stick's serial; the second stick works, the first stays out;
5. storage read-only: a stick is let in with its disk read-only, and a write fails;
6. the agent stopped: ports take new devices again; with `fail_closed` they don't;
7. the setting dropped: every device let in again, the udev rule gone, the hubs as before.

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
LAB = os.path.join(ROOT, ".lab-usb")
IMAGES = os.environ.get("IMAGES", "E:/VirtualMachines/mydm-lab/images")
WINIMAGE = os.environ.get("WINIMAGE", "E:/VirtualMachines/mydm-lab/qemu-win11/disk.qcow2")
WINBIN = os.environ.get("WINBIN", "E:/BuildCache/mydm-usb-control-target/debug")
WINKEY = os.path.join(os.path.abspath(os.path.join(ROOT, "..", "mydm")), ".lab", "vm_ed25519")
API = "http://127.0.0.1:18950"
DB = "mdm_usb_lab"
CT = "mydm-usb"
QEMU = "mydm-usb-qemu"
VOL = "mydm-usb-target"
D = "/var/lib/usb-agent"
AGENT = f"/opt/mdm-agent --dir {D}"
SOCK = "/run/mdm/agent.sock"
SSH_PORT = 18952
OS = {
    "ubuntu": ("noble-server-cloudimg-amd64.img", False),
    "rocky": ("Rocky-10-GenericCloud-Base.latest.x86_64.qcow2", True),
}
# QEMU's USB devices: usb-storage is 46f4:0001, usb-kbd 0627:0001.
STICK = ("46f4", "0001")
SERIAL1, SERIAL2 = "MYDMLAB0001", "MYDMLAB0002"
SETTING = "desktop.usb_control@1"
UNIT = "mydm-lab-agent"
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


CLIENT = r"""import json,socket,sys
req=json.loads(sys.stdin.read())
s=socket.socket(socket.AF_UNIX);s.connect('%s');s.sendall(json.dumps(req).encode()+b'\n')
b=b''
while not b.endswith(b'\n'):
  c=s.recv(65536)
  if not c: break
  b+=c
print(b.decode().strip())""" % SOCK


# A QEMU left running (KEEP=1) holds its disk until it has really ended, which takes longer than a second.
STOP_QEMU = ("pkill qemu-system; for i in $(seq 30); do pgrep qemu-system >/dev/null || break; sleep 1; done; "
             "pkill -9 qemu-system; sleep 1")


class Machine:
    def __init__(self, name):
        self.name = name
        image, uefi = OS[name]
        run(QEMU, f"{STOP_QEMU}; rm -rf /vm; mkdir -p /vm/seed")
        print(run(QEMU, f"qemu-img convert -O qcow2 /images/{image} /vm/disk.qcow2 && qemu-img resize -q /vm/disk.qcow2 12G; "
                        "for s in 1 2; do qemu-img create -q -f raw /vm/stick$s.img 64M; done; ls /vm", 1800))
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
        out = run(QEMU, "qemu-system-x86_64 -daemonize -pidfile /vm/pid -machine q35,accel=kvm -cpu host -smp 2 -m 2048 "
                        f"-display none -vga std {fw}"
                        "-drive file=/vm/disk.qcow2,if=virtio -drive file=/vm/seed.iso,if=virtio,format=raw,readonly=on "
                        f"-netdev user,id=n0,hostfwd=tcp:127.0.0.1:{SSH_PORT}-:22 -device virtio-net-pci,netdev=n0 "
                        "-device qemu-xhci,id=xhci -device usb-kbd,bus=xhci.0,id=kbd0 "
                        "-monitor unix:/vm/mon.sock,server=on,wait=off "
                        "-serial file:/vm/serial.log")
        if out:
            print("  ", out[-300:])
        self.wait()
        run(QEMU, "cat > /tmp/call.py", stdin=CLIENT)
        run(QEMU, f"scp -q -P {SSH_PORT} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null /tmp/call.py root@127.0.0.1:/opt/call.py")

    def sh(self, cmd, timeout=900, stdin=None):
        return run(QEMU, f"ssh -q -p {SSH_PORT} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 "
                         f"root@127.0.0.1 {shlex.quote(cmd)}", timeout, stdin)

    def wait(self):
        for _ in range(90):
            if len(self.sh("cat /proc/sys/kernel/random/boot_id")) == 36:
                self.sh("cloud-init status --wait >/dev/null 2>&1; systemctl is-system-running --wait >/dev/null 2>&1")
                return
            time.sleep(3)
        raise RuntimeError("no SSH into the machine")

    def monitor(self, cmd):
        return run(QEMU, f"printf '%s\\n' {shlex.quote(cmd)} | socat -t2 - UNIX-CONNECT:/vm/mon.sock")

    def plug(self, n, serial):
        self.monitor(f"drive_add 0 if=none,id=stick{n},file=/vm/stick{n}.img,format=raw")
        self.monitor(f"device_add usb-storage,bus=xhci.0,drive=stick{n},id=usb{n},serial={serial}")

    def unplug(self, n):
        self.monitor(f"device_del usb{n}")
        time.sleep(2)

    def disks(self):
        """Serial numbers of the USB disks the system has now."""
        out = self.sh("lsblk -dno TRAN,SERIAL 2>/dev/null")
        return sorted(ln.split()[1] for ln in out.splitlines() if ln.startswith("usb") and len(ln.split()) > 1)

    def wait_disks(self, want, secs=8):
        for _ in range(secs * 2):
            if self.disks() == want:
                return True
            time.sleep(0.5)
        return False

    def keyboard(self):
        """`authorized` of QEMU's keyboard (0627:0001)."""
        return self.sh("for d in /sys/bus/usb/devices/*; do [ \"$(cat $d/idVendor 2>/dev/null)\" = 0627 ] && cat $d/authorized; done")

    def hubs(self):
        return self.sh("cat /sys/bus/usb/devices/usb*/authorized_default | sort -u | tr '\\n' ' '").strip()

    def sock(self, req):
        out = self.sh("python3 /opt/call.py", stdin=json.dumps(dict(req, v=1)))
        try:
            return json.loads(out.splitlines()[-1])
        except (ValueError, IndexError):
            return {"result": "client", "message": out[-300:]}

    def round(self):
        """One round of the running service, finished."""
        before = self.sh(f"stat -c %Y {D}/state.json 2>/dev/null")
        # The agent starts at most one round every 10 seconds, and none while one runs.
        for _ in range(20):
            if (self.sock({"op": "sync_now"}).get("sync") or {}).get("started"):
                break
            time.sleep(2)
        for _ in range(60):
            time.sleep(1)
            if self.sh(f"stat -c %Y {D}/state.json 2>/dev/null") != before:
                time.sleep(2)
                return
        print("   (no round finished within a minute)")

    def service(self, on):
        if on:
            self.sh(f"systemd-run --unit={UNIT} -p 'ExecStopPost={AGENT} usb-release' -E NO_COLOR=1 {AGENT} run >/dev/null 2>&1")
            for _ in range(30):
                if self.sh(f"test -S {SOCK} && echo yes") == "yes":
                    return
                time.sleep(1)
        else:
            self.sh(f"systemctl stop {UNIT} 2>/dev/null; systemctl reset-failed {UNIT} 2>/dev/null; true")


def events(device, kind):
    return (api(f"/usb/events?device_id={device}&kind={kind}&limit=100") or {}).get("items") or []


def machine_run(name, gateway):
    print(f"--- {name}", flush=True)
    m = Machine(name)
    group = api("/device-groups", {"name": f"USB {name}"})["id"]
    policy = api("/policies", {"name": f"USB {name}"})["id"]

    def assign(value):
        settings = [{"type": SETTING, "value": value}] if value is not None else []
        v = api(f"/policies/{policy}/versions", {"settings": settings})
        if "http_error" in v:
            raise RuntimeError(f"publishing: {v}")
        api(f"/device-groups/{group}/policies",
            {"assignments": [{"policy_id": policy, "version": v["version"], "priority": 10}]}, "PUT")

    run(QEMU, f"scp -q -P {SSH_PORT} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
              "/target/debug/mdm-agent root@127.0.0.1:/opt/mdm-agent")
    t = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group})["token"]
    m.sh("umask 077; cat > /root/token", stdin=t + "\n")
    out = m.sh(f"{AGENT} enroll --server http://{gateway}:18951 --token-file /root/token --allow-http 2>&1; rm -f /root/token")
    dev = next((d["id"] for d in api("/devices?hide_retired=true")["items"] if d.get("device_group_id") == group), None)
    ok(dev is not None, f"{name}: enrolled")
    if dev is None:
        raise RuntimeError(out[-300:])
    hubs_before = m.hubs()
    m.service(True)

    # 1. monitor
    assign({"mode": "monitor"})
    m.round()
    m.plug(1, SERIAL1)
    ok(m.wait_disks([SERIAL1]), f"{name}: monitor: the stick works ({m.disks()})")
    m.round()
    ev = events(dev, "connected")
    ok(any(e["usb_id"] == ":".join(STICK) and e.get("serial") == SERIAL1 for e in ev),
       f"{name}: monitor: plugged in, on the server with its serial ({[(e['usb_id'], e.get('serial')) for e in ev]})")

    # 2. audit
    assign({"mode": "audit", "storage": "block"})
    m.round()
    m.round()
    ok(m.disks() == [SERIAL1], f"{name}: audit: the stick still works")
    ok(events(dev, "would_block"), f"{name}: audit: a would-block event")

    # 3. enforce
    assign({"mode": "enforce", "storage": "block", "exceptions_allowed": True})
    m.round()
    ok(m.wait_disks([]), f"{name}: enforce: the stick already plugged in is taken out ({m.disks()})")
    ok(m.keyboard() == "1", f"{name}: enforce: the keyboard keeps working")
    ok(m.hubs() == "0", f"{name}: enforce: the hubs take no new device by themselves ({m.hubs()})")
    m.plug(2, SERIAL2)
    time.sleep(3)
    ok(m.disks() == [], f"{name}: enforce: a stick plugged in now stays out ({m.disks()})")
    m.round()
    blocked = events(dev, "blocked")
    ok({e.get("serial") for e in blocked} >= {SERIAL1, SERIAL2}, f"{name}: enforce: both blocks on the server")

    # 4. a request through the socket, approved for that stick
    status = m.sock({"op": "status"}).get("status") or {}
    items = ((status.get("blocked") or {}).get("items")) or []
    mine = next((i for i in items if i.get("kind") == "usb" and (i.get("device") or {}).get("serial") == SERIAL2), None)
    ok(mine is not None, f"{name}: the tray's list names the blocked stick ({[i.get('name') for i in items]})")
    if mine:
        r = m.sock({"op": "request_approval", "block_id": mine["id"], "reason": "lab", "minutes": 60})
        ok((r.get("approval") or {}).get("state") == "pending", f"{name}: request sent ({r})")
        m.round()
        reqs = api("/usb/requests?open=true") or []
        req = next((q for q in reqs if q["device_id"] == dev), None)
        ok(req is not None and req.get("serial") == SERIAL2, f"{name}: the request is in the console")
        if req:
            a = api(f"/usb/requests/{req['id']}/approve", {"minutes": 60})
            ok(a.get("status") == "approved", f"{name}: approved ({a})")
            m.round()
            m.round()
            ok(m.wait_disks([SERIAL2]), f"{name}: the approved stick works, the other stays out ({m.disks()})")
            st = (m.sock({"op": "status"}).get("status") or {}).get("blocked") or {}
            ok(any((i.get("request") or {}).get("state") == "approved" for i in st.get("items") or []),
               f"{name}: the tray shows the approval")

    # 5. read-only
    m.unplug(2)
    m.unplug(1)
    assign({"mode": "enforce", "storage": "read_only"})
    m.round()
    m.plug(1, SERIAL1)
    ok(m.wait_disks([SERIAL1]), f"{name}: read-only: the stick is let in")
    dev1 = m.sh("lsblk -dnpo NAME,TRAN | awk '$2==\"usb\"{print $1}'")
    ok(m.sh(f"blockdev --getro {dev1}") == "1", f"{name}: read-only: its disk is read-only")
    ok("ok" not in m.sh(f"dd if=/dev/zero of={dev1} bs=512 count=1 oflag=direct 2>/dev/null && echo ok"),
       f"{name}: read-only: a write fails")
    ok(m.sh("test -f /etc/udev/rules.d/61-mydm-usb.rules && echo yes") == "yes", f"{name}: read-only: the udev rule is there")

    # 6. the agent stopped
    assign({"mode": "enforce", "storage": "block"})
    m.round()
    m.service(False)
    ok(m.hubs() == "1", f"{name}: agent stopped: ports take new devices again ({m.hubs()})")
    m.unplug(1)
    m.plug(2, SERIAL2)
    ok(m.wait_disks([SERIAL2]), f"{name}: agent stopped: a stick works")
    m.unplug(2)
    m.service(True)
    assign({"mode": "enforce", "storage": "block", "fail_closed": True})
    m.round()
    m.service(False)
    ok(m.hubs() == "0", f"{name}: fail_closed: ports stay closed while the agent is stopped ({m.hubs()})")
    m.plug(2, SERIAL2)
    time.sleep(3)
    ok(m.disks() == [], f"{name}: fail_closed: a stick stays out")
    m.service(True)

    # 7. dropped
    assign(None)
    m.round()
    ok(m.wait_disks([SERIAL2]), f"{name}: dropped: the stick is let in again ({m.disks()})")
    ok(m.hubs() == hubs_before, f"{name}: dropped: the hubs as before ({m.hubs()})")
    ok(m.sh("test -f /etc/udev/rules.d/61-mydm-usb.rules && echo yes || echo no") == "no", f"{name}: dropped: no udev rule")
    m.service(False)




# --------------------------------------------------------------------------------------------
# Windows 11 under QEMU (the person's choice: an emulated stick, 22 Dec 2026)
# --------------------------------------------------------------------------------------------
WIN_DIR = r"C:\lab\state"
WIN_EXE = r"C:\lab\mdm-agent.exe"
WIN_SVC = r"HKLM:\SYSTEM\CurrentControlSet\Services\MyDMAgent"
# The service's command line, built with [char]34: quote marks don't survive ssh into PowerShell.
WIN_IMAGE = f"([string][char]34 + '{WIN_EXE}' + [char]34 + ' service')"
RESTRICTIONS = r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions"

WIN_PIPE = r"""$req = [Console]::In.ReadToEnd()
$p = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'MyDM.Agent', [System.IO.Pipes.PipeDirection]::InOut)
$p.Connect(10000)
$w = New-Object System.IO.StreamWriter($p); $w.AutoFlush = $true
$r = New-Object System.IO.StreamReader($p)
$w.WriteLine($req.Trim())
$r.ReadLine()"""


class WinMachine(Machine):
    """The Windows lab VM's disk under QEMU, through an overlay so the image stays as it is."""

    def __init__(self):  # noqa: super().__init__ boots Linux; this boots Windows
        self.name = "windows"
        run(QEMU, f"{STOP_QEMU}; rm -rf /vm; mkdir -p /vm")
        run(QEMU, "qemu-img create -q -f qcow2 -F qcow2 -b /winimg/disk.qcow2 /vm/disk.qcow2; "
                  "for s in 1 2; do qemu-img create -q -f raw /vm/stick$s.img 64M; done")
        # Through base64: stdin from Windows turns line ends into CRLF, which OpenSSH can't read in a key.
        key = base64.b64encode(open(WINKEY, "rb").read().replace(b"\r\n", b"\n")).decode()
        run(QEMU, f"echo {key} | base64 -d > /root/.ssh/win && chmod 600 /root/.ssh/win")
        out = run(QEMU, "qemu-system-x86_64 -daemonize -pidfile /vm/pid -machine q35,accel=kvm -cpu host -smp 2 -m 4096 "
                        "-rtc base=localtime -display none -vnc 127.0.0.1:15 "
                        "-drive file=/vm/disk.qcow2,if=none,id=d0 -device ahci,id=ahci -device ide-hd,drive=d0,bus=ahci.0 "
                        f"-netdev user,id=n0,hostfwd=tcp:127.0.0.1:{SSH_PORT}-:22 -device e1000e,netdev=n0 "
                        "-device qemu-xhci,id=xhci -device usb-kbd,bus=xhci.0,id=kbd0 -device usb-tablet,bus=xhci.0 "
                        "-monitor unix:/vm/mon.sock,server=on,wait=off")
        if out:
            print("  ", out[-300:])
        self.wait()

    def put(self, text, path):
        """Writes a file on the VM through scp: Windows' OpenSSH hands no standard input to a remote PowerShell
        command, and a secret must not go on a command line."""
        run(QEMU, "cat > /tmp/win-put && chmod 600 /tmp/win-put", stdin=text)
        run(QEMU, f"scp -q -i /root/.ssh/win -P {SSH_PORT} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
                  f"/tmp/win-put lab@127.0.0.1:{shlex.quote(path)}; rm -f /tmp/win-put")

    def sh(self, cmd, timeout=900, stdin=None):
        """PowerShell on the VM (the lab user's SSH shell)."""
        # One line: Windows' OpenSSH hands PowerShell only the command's first line and leaves it reading the
        # rest from standard input, which -n closes.
        cmd = "; ".join(x.strip() for x in cmd.splitlines() if x.strip())
        return run(QEMU, f"ssh -n -q -i /root/.ssh/win -p {SSH_PORT} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
                         f"-o ConnectTimeout=5 lab@127.0.0.1 {shlex.quote(cmd)}", timeout, stdin)

    def wait(self):
        # The first start on QEMU's hardware finds new devices and may restart once.
        for _ in range(300):
            if "mydm-ssh-ok" in self.sh("'mydm-ssh-ok'"):
                return
            time.sleep(3)
        self.monitor("screendump /vm/screen.ppm")
        raise RuntimeError("no SSH into Windows (screen in the QEMU container at /vm/screen.ppm)")

    def disks(self):
        out = self.sh("Get-Disk | Where-Object BusType -eq 'USB' | ForEach-Object { $_.SerialNumber.Trim() }")
        return sorted(x.strip() for x in out.splitlines() if x.strip())

    def keyboard(self):
        """Status of QEMU's keyboard (0627:0001): OK while it works."""
        return self.sh("(Get-PnpDevice -PresentOnly | Where-Object InstanceId -like 'USB\\VID_0627&PID_0001*' | "
                       "Select-Object -First 1).Status").strip()

    def deny_ids(self):
        return self.sh(f"$k = '{RESTRICTIONS}\\DenyDeviceIDs'; if (Test-Path $k) {{ (Get-Item $k).GetValueNames() | "
                       "ForEach-Object { (Get-ItemProperty $k).$_ } }")

    def sock(self, req):
        # Requests hold no secret: they go in the command, base64 against quoting.
        b64 = base64.b64encode(json.dumps(dict(req, v=1)).encode()).decode()
        out = self.sh(WIN_PIPE.replace("[Console]::In.ReadToEnd()",
                                       f"[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}'))"),
                      timeout=120)
        try:
            return json.loads(out.splitlines()[-1])
        except (ValueError, IndexError):
            return {"result": "client", "message": out[-300:]}

    def stamp(self):
        return self.sh(f"(Get-Item '{WIN_DIR}\\state.json' -ErrorAction SilentlyContinue).LastWriteTimeUtc.Ticks")

    def round(self):
        before = self.stamp()
        for _ in range(20):
            if (self.sock({"op": "sync_now"}).get("sync") or {}).get("started"):
                break
            time.sleep(2)
        for _ in range(90):
            time.sleep(1)
            if self.stamp() != before:
                time.sleep(4)
                return
        print("   (no round finished within 90 seconds)")

    def service(self, on):
        self.sh("Start-Service MyDMAgent" if on else "Stop-Service MyDMAgent -Force")
        if on:
            for _ in range(30):
                if self.sock({"op": "status"}).get("status"):
                    return
                time.sleep(1)
            raise RuntimeError("the agent service doesn't answer on its pipe: " +
                               self.sh("(Get-Service MyDMAgent -ErrorAction SilentlyContinue).Status"))


def windows_run(gateway):
    print("--- windows", flush=True)
    m = WinMachine()
    group = api("/device-groups", {"name": "USB windows"})["id"]
    policy = api("/policies", {"name": "USB windows"})["id"]

    def assign(value):
        settings = [{"type": SETTING, "value": value}] if value is not None else []
        v = api(f"/policies/{policy}/versions", {"settings": settings})
        if "http_error" in v:
            raise RuntimeError(f"publishing: {v}")
        api(f"/device-groups/{group}/policies",
            {"assignments": [{"policy_id": policy, "version": v["version"], "priority": 10}]}, "PUT")

    # The copy's own agent and its watchdog stay out of the way; its service runs the branch's agent.
    m.sh("Stop-Service MyDMAgent -Force -ErrorAction SilentlyContinue; "
         "Get-ScheduledTask | Where-Object TaskName -like '*MyDM*' | Disable-ScheduledTask -ErrorAction SilentlyContinue | Out-Null; "
         "New-Item -ItemType Directory -Force C:\\lab | Out-Null")
    run(QEMU, f"scp -q -i /root/.ssh/win -P {SSH_PORT} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
              "/winbin/mdm-agent.exe lab@127.0.0.1:C:/lab/mdm-agent.exe")
    t = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group})["token"]
    m.put(t, "C:/lab/token")
    out = m.sh(f"& '{WIN_EXE}' --dir '{WIN_DIR}' enroll --server http://{gateway}:18951 --token-file C:\\lab\\token "
               "--allow-http 2>&1; Remove-Item C:\\lab\\token -ErrorAction SilentlyContinue")
    dev = next((d["id"] for d in api("/devices?hide_retired=true")["items"] if d.get("device_group_id") == group), None)
    ok(dev is not None, "windows: enrolled")
    if dev is None:
        raise RuntimeError(out[-300:])
    # The disk may have no agent installed: the service is then made here.
    m.sh(f"if (-not (Get-Service MyDMAgent -ErrorAction SilentlyContinue)) {{ New-Service -Name MyDMAgent "
         f"-BinaryPathName {WIN_IMAGE} -StartupType Manual | Out-Null }}")
    m.sh(f"Set-ItemProperty '{WIN_SVC}' ImagePath {WIN_IMAGE}; "
         f"New-ItemProperty '{WIN_SVC}' Environment -PropertyType MultiString -Value 'MDM_AGENT_DIR={WIN_DIR}','MDM_LOG=info,mdm_agent::usb_control=debug' -Force | Out-Null")
    m.service(True)

    # 1. monitor
    assign({"mode": "monitor"})
    m.round()
    m.plug(1, SERIAL1)
    ok(m.wait_disks([SERIAL1], 30), f"windows: monitor: the stick works ({m.disks()})")
    # A volume to write to later (read-only): an administrator can clear a disk's read-only flag, so the
    # check is a file written through the volume, as a person would.
    m.sh("$d = Get-Disk | Where-Object BusType -eq 'USB' | Select-Object -First 1; "
         "Initialize-Disk -Number $d.Number -PartitionStyle MBR -ErrorAction SilentlyContinue; "
         "New-Partition -DiskNumber $d.Number -UseMaximumSize -AssignDriveLetter | "
         "Format-Volume -FileSystem FAT32 -Confirm:$false | Out-Null")
    m.round()
    ev = events(dev, "connected")
    ok(any(e.get("serial") == SERIAL1 for e in ev), f"windows: monitor: plugged in, on the server with its serial")

    # 2. audit
    assign({"mode": "audit", "storage": "block"})
    m.round()
    m.round()
    ok(m.disks() == [SERIAL1], "windows: audit: the stick still works")
    ok(events(dev, "would_block"), "windows: audit: a would-block event")

    # 3. enforce
    assign({"mode": "enforce", "storage": "block", "exceptions_allowed": True})
    m.round()
    ok(m.wait_disks([], 30), f"windows: enforce: the stick already plugged in is taken out ({m.disks()})")
    ok(m.keyboard() == "OK", f"windows: enforce: the keyboard keeps working ({m.keyboard()})")
    ok("USB\\Class_08" in m.deny_ids(), f"windows: enforce: Windows denies the storage class ({m.deny_ids()!r})")
    m.plug(2, SERIAL2)
    time.sleep(8)
    ok(m.disks() == [], f"windows: enforce: a stick plugged in now stays out ({m.disks()})")
    m.round()
    blocked = events(dev, "blocked")
    ok({e.get("serial") for e in blocked} >= {SERIAL2}, "windows: enforce: the block is on the server")

    # 4. a request through the pipe, approved for that stick
    status = m.sock({"op": "status"}).get("status") or {}
    items = ((status.get("blocked") or {}).get("items")) or []
    mine = next((i for i in items if i.get("kind") == "usb" and (i.get("device") or {}).get("serial") == SERIAL2), None)
    ok(mine is not None, f"windows: the tray's list names the blocked stick ({[i.get('name') for i in items]})")
    if mine:
        r = m.sock({"op": "request_approval", "block_id": mine["id"], "reason": "lab", "minutes": 60})
        ok((r.get("approval") or {}).get("state") == "pending", f"windows: request sent ({r})")
        m.round()
        req = next((q for q in api("/usb/requests?open=true") or [] if q["device_id"] == dev), None)
        ok(req is not None and req.get("serial") == SERIAL2, "windows: the request is in the console")
        if req:
            a = api(f"/usb/requests/{req['id']}/approve", {"minutes": 60})
            ok(a.get("status") == "approved", f"windows: approved ({a})")
            m.round()
            m.round()
            ok(m.wait_disks([SERIAL2], 30), f"windows: the approved stick works, the other stays out ({m.disks()})")

    # 5. read-only
    m.unplug(2)
    m.unplug(1)
    assign({"mode": "enforce", "storage": "read_only"})
    m.round()
    m.plug(1, SERIAL1)
    ok(m.wait_disks([SERIAL1], 30), "windows: read-only: the stick is let in")
    time.sleep(3)
    ro = m.sh("(Get-Disk | Where-Object BusType -eq 'USB' | Select-Object -First 1).IsReadOnly").strip()
    ok(ro == "True", f"windows: read-only: its disk is read-only ({ro})")
    w = m.sh("$d = Get-Disk | Where-Object BusType -eq 'USB' | Select-Object -First 1; "
             "$l = ($d | Get-Partition | Where-Object DriveLetter | Select-Object -First 1).DriveLetter; "
             "if (-not $l) { $d | Get-Partition | Select-Object -First 1 | Add-PartitionAccessPath -AssignDriveLetter -ErrorAction SilentlyContinue; "
             "$l = ($d | Get-Partition | Where-Object DriveLetter | Select-Object -First 1).DriveLetter }; "
             "if (-not $l) { 'no volume' } else { try { Set-Content -Path ($l + ':\\mydm-lab.txt') -Value x -ErrorAction Stop; 'wrote' } "
             "catch { 'refused' } }")
    ok(w.strip().endswith("refused"), f"windows: read-only: a file write fails ({w.strip()[-80:]})")

    # 6. the agent stopped: Windows keeps the restrictions
    assign({"mode": "enforce", "storage": "block"})
    m.round()
    m.unplug(1)
    m.service(False)
    # Stick 1: stick 2's approval still runs, so Windows rightly lets that one in.
    m.plug(1, SERIAL1)
    time.sleep(8)
    ok(m.disks() == [], f"windows: agent stopped: a stick still stays out ({m.disks()})")
    m.unplug(1)
    m.service(True)

    # 7. dropped
    assign(None)
    m.round()
    m.plug(2, SERIAL2)
    ok(m.wait_disks([SERIAL2], 30), f"windows: dropped: the stick is let in again ({m.disks()})")
    ok(m.deny_ids() == "", f"windows: dropped: no device installation restriction left ({m.deny_ids()!r})")
    m.service(False)
    if failed:
        print(m.sh(f"Select-String -Path '{WIN_DIR}\\agent.log' -Pattern 'usb_control' | Select-Object -Last 60 | "
                   "ForEach-Object Line"))


def main():
    global ADMIN
    args = sys.argv[1:]
    if args == ["build-windows"]:
        subprocess.run(["cargo", "build", "-j2", "-p", "mdm-agent", "--bins"], cwd=os.path.join(ROOT, "server"), check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=os.path.dirname(WINBIN), CARGO_PROFILE_DEV_DEBUG="0"))
        sys.exit(0)
    if args == ["--down"]:
        down()
        sys.exit(0)
    if args == ["build"]:
        build()
        sys.exit(0)
    if any(a not in OS and a != "windows" for a in args):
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
        wsl(f"podman run -d --name {CT} --memory 2g --network host -v {VOL}:/target:ro -v {wslpath(ROOT)}:/src "
            "docker.io/library/debian:bookworm sleep infinity")
        run(CT, "apt-get update -q >/dev/null && apt-get install -y -q curl >/dev/null 2>&1; mkdir -p /opt/st /tmp/content; "
                "for b in mdm-api mdm-device mdm-keytool; do cp /target/debug/$b /opt/st/; done")
        wsl(f"podman run -d --name {QEMU} --memory 5g --network host --device /dev/kvm -v {VOL}:/target:ro -v {wslpath(IMAGES)}:/images:ro "
            f"-v {wslpath(os.path.dirname(WINIMAGE))}:/winimg:ro -v {wslpath(WINBIN)}:/winbin:ro "
            "docker.io/library/debian:bookworm sleep infinity")
        run(QEMU, "apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "
                  "qemu-system-x86 qemu-utils ovmf genisoimage openssh-client socat procps >/dev/null 2>&1; mkdir -p /root/.ssh")
        kek = "kek-1:" + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
        env = f"MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/{DB} MDM_KEK={kek} MDM_CONTENT_DIR=/tmp/content RUST_LOG=info"
        run(CT, f"{env} MDM_API_LISTEN=127.0.0.1:18950 MDM_ADMIN_TOKENS={ADMIN} MDM_DEFAULT_FEEDS=none MDM_APP_UPDATES_TICK_SECS=0 "
                f"MDM_PUBLIC_URL=http://{gateway}:18951 nohup /opt/st/mdm-api > /tmp/api.log 2>&1 &")
        run(CT, f"{env} MDM_DEVICE_LISTEN=127.0.0.1:18951 nohup /opt/st/mdm-device > /tmp/device.log 2>&1 &")
        up = False
        for _ in range(60):
            up = "v1" in run(CT, f"curl -fsS {API}/api/versions")
            if up:
                break
            time.sleep(2)
        ok(up, "branch test server up")
        print("  ", run(CT, f"cd /src && API={API} ADMIN={ADMIN} LAB=.lab-usb KEYTOOL=/opt/st/mdm-keytool sh server/deploy/lab-setup.sh 2>&1 | tail -1"))
        for name in args or list(OS):
            try:
                if name == "windows":
                    windows_run(gateway)
                else:
                    machine_run(name, gateway)
            except Exception as e:  # noqa: BLE001
                ok(False, f"{name}: stopped by {e!r}")
    finally:
        if "KEEP" not in os.environ:
            down()
        print(f"{passed}/{passed + failed} passed", flush=True)
        sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
