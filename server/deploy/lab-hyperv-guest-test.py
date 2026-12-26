# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: virtual machine guests (docs/contracts/v1.md §49) on Hyper-V, on this PC's own Hyper-V
(the account must be in Hyper-V Administrators; nothing here needs an elevated shell).

    python server/deploy/lab-vm-guest-test.py build          # through scripts/with-build-lock.ps1
    python server/deploy/lab-hyperv-guest-test.py [ubuntu] [rocky]

Starts the branch test server of lab-vm-guest-test.py (`--serve`: mdm-api 18896, mdm-device 18897),
which the machine reaches through an SSH reverse tunnel. Each machine is a fresh Generation 2 VM
(UEFI, Secure Boot with Microsoft's UEFI CA) made from a copy of the Ubuntu 24.04 or Rocky 10 cloud
image in E:/VirtualMachines/mydm-lab/images, on the Default Switch, with COM1 on a named pipe as a
Hyper-V admin sets up a serial console. The VM and its files are deleted at the end (KEEP=1 not).

Checks on each, as on KVM and VMware:

1. the image's own serial console and any Hyper-V daemons are taken out; the machine enrolls and
   reports a Hyper-V machine with a port and no tools, and Hyper-V has no contact with its
   key-value pair exchange;
2. one round with both settings: the Hyper-V daemons installed and running, Hyper-V reads the
   machine's addresses through them, a sign-in prompt on the port before any restart;
3. after a restart the boot menu, the kernel's console and the prompt are on the port, compliant;
4. a changed start-up file is put back;
5. the settings dropped: the daemons gone, GRUB as before, the port silent after another restart.

Prints PASS / FAIL lines and a total; stops the server at the end (KEEP=1 not).
"""
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.environ.get("MAIN", os.path.abspath(os.path.join(ROOT, "..", "mydm")))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-vmguest")
API = "http://127.0.0.1:18896"
IMAGES = os.environ.get("IMAGES", r"E:\VirtualMachines\mydm-lab\images")
VMS = r"E:\VirtualMachines\mydm-lab\hyperv"
SWITCH = "Default Switch"
# Windows' own OpenSSH refuses the lab key's permissions; Git's takes it
GIT = r"C:\Program Files\Git\usr\bin"
SSH, SCP = ((os.path.join(GIT, "ssh.exe"), os.path.join(GIT, "scp.exe")) if os.path.exists(os.path.join(GIT, "ssh.exe"))
            else ("ssh", "scp"))
OS = {
    "ubuntu": "noble-server-cloudimg-amd64.img",
    "rocky": "Rocky-10-GenericCloud-Base.latest.x86_64.qcow2",
}
# The images come with a serial console of their own; a machine installed from an ISO doesn't.
PLAIN = {
    "ubuntu": "rm -f /etc/default/grub.d/50-cloudimg-settings.cfg; "
              "sed -i 's/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=2/; s/^GRUB_TIMEOUT_STYLE=.*/GRUB_TIMEOUT_STYLE=menu/' /etc/default/grub; "
              "sed -i 's/console=[^ \"]*//g' /etc/default/grub; update-grub 2>&1 | tail -1; "
              "DEBIAN_FRONTEND=noninteractive apt-get -y -q -o DPkg::Lock::Timeout=300 purge "
              "hyperv-daemons 'linux-cloud-tools-*' >/dev/null 2>&1; true",
    "rocky": "sed -i 's/console=[^ \"]*//g; s/^GRUB_TERMINAL.*/GRUB_TERMINAL_OUTPUT=console/; /^GRUB_SERIAL_COMMAND/d; "
             "s/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=2/' /etc/default/grub; "
             "for a in $(grubby --info=DEFAULT | grep -o 'console=[^ \"]*'); do grubby --update-kernel=ALL --remove-args=$a; done; "
             "grub2-mkconfig -o /boot/grub2/grub.cfg 2>&1 | tail -1; "
             # the agent never removes what it didn't install, so the image's own copy goes first
             "dnf -y -q remove hyperv-daemons hypervkvpd hypervvssd hypervfcopyd 2>&1 | tail -1; true",
}
DAEMON = "for u in hv-kvp-daemon hypervkvpd hv_kvp_daemon; do systemctl is-active -q $u.service && echo active && exit; done; echo inactive"
GONE = "test -x /usr/sbin/hv_kvp_daemon -o -x /usr/sbin/hypervkvpd -o -x /usr/lib/hyper-v/bin/hv_kvp_daemon && echo there || echo gone"
TOOLS = {"type": "linux.vm_guest_tools@1", "value": {}}
CONSOLE = {"type": "desktop.serial_console@1", "value": {}}
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def ps(cmd, timeout=900):
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                        "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; " + cmd],
                       capture_output=True, text=True, timeout=timeout)
    if r.returncode:
        raise RuntimeError(f"PowerShell: {cmd[:120]}: {(r.stderr or r.stdout).strip()[-400:]}")
    return r.stdout.strip()


def wsl(cmd, timeout=1800):
    r = subprocess.run(["wsl", "-d", "podman-machine-default", "-u", "root", "-e", "sh", "-c", cmd],
                       capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")
    return (r.stdout + r.stderr).strip()


def wslpath(p):
    p = os.path.abspath(p).replace("\\", "/")
    return "/mnt/" + p[0].lower() + p[2:]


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


class Machine:
    def __init__(self, name):
        self.name = name
        self.vm = f"mydm-hv-{name}"
        self.dir = os.path.join(VMS, self.vm)
        self.pipe = rf"\\.\pipe\{self.vm}-com1"
        self.log = bytearray()
        self.mark = 0
        self.ip = None
        self.tunnel = None
        self.made = False
        self.stop = False

    # --- the VM's life ------------------------------------------------------------------------
    def make(self):
        if ps(f"@(Get-VM -Name '{self.vm}' -ErrorAction SilentlyContinue).Count") != "0":
            raise RuntimeError(f"{self.vm} exists already: remove it first")
        os.makedirs(self.dir, exist_ok=True)
        pub = open(KEY + ".pub").read().strip()
        seed = os.path.join(self.dir, "seed")
        os.makedirs(seed, exist_ok=True)
        with open(os.path.join(seed, "user-data"), "w", newline="\n") as f:
            f.write("#cloud-config\nusers:\n  - name: lab\n    sudo: ALL=(ALL) NOPASSWD:ALL\n    shell: /bin/bash\n"
                    f"    ssh_authorized_keys: ['{pub}']\n")
        with open(os.path.join(seed, "meta-data"), "w", newline="\n") as f:
            f.write(f"instance-id: {self.vm}\nlocal-hostname: {self.vm}\n")
        d = wslpath(self.dir)
        out = wsl("podman run --rm -v " + wslpath(IMAGES) + ":/images:ro -v " + d + ":/vm docker.io/library/debian:bookworm sh -c '"
                  "apt-get update -q >/dev/null && apt-get install -y -q --no-install-recommends qemu-utils genisoimage >/dev/null 2>&1 && "
                  f"qemu-img convert -O vhdx -o subformat=dynamic /images/{OS[self.name]} /vm/disk.vhdx && "
                  "cd /vm/seed && genisoimage -quiet -output /vm/seed.iso -volid cidata -joliet -rock user-data meta-data && ls -la /vm'")
        print("  ", out.splitlines()[-1] if out else "")
        disk, iso = os.path.join(self.dir, "disk.vhdx"), os.path.join(self.dir, "seed.iso")
        if not (os.path.exists(disk) and os.path.exists(iso)):
            raise RuntimeError("the disk or the seed was not made: " + out[-300:])
        ps(f"Resize-VHD -Path '{disk}' -SizeBytes 16GB")
        self.made = True
        ps(f"$v = New-VM -Name '{self.vm}' -Generation 2 -MemoryStartupBytes 2GB -VHDPath '{disk}' -Path '{self.dir}' -SwitchName '{SWITCH}'; "
           f"Set-VM -VM $v -ProcessorCount 2 -StaticMemory -CheckpointType Disabled -AutomaticCheckpointsEnabled $false "
           f"-AutomaticStartAction Nothing -AutomaticStopAction TurnOff; "
           f"Set-VMFirmware -VM $v -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority; "
           f"Add-VMDvdDrive -VM $v -Path '{iso}'; "
           f"Set-VMFirmware -VM $v -FirstBootDevice (Get-VMHardDiskDrive -VM $v); "
           f"Set-VMComPort -VM $v -Number 1 -Path '{self.pipe}'")
        ps(f"Start-VM -Name '{self.vm}'")
        threading.Thread(target=self.read_port, daemon=True).start()
        self.wait()

    def read_port(self):
        """Hyper-V's end of the pipe keeps no buffer: stay connected for the whole run."""
        while not self.stop:
            try:
                with open(self.pipe, "rb", buffering=0) as f:
                    while not self.stop:
                        b = f.read(4096)
                        if not b:
                            break
                        self.log += b
            except OSError:
                pass
            time.sleep(0.5)

    def remove(self):
        self.stop = True
        if self.tunnel:
            self.tunnel.terminate()
        if not self.made or "KEEP" in os.environ:
            return
        try:
            ps(f"$v = Get-VM -Name '{self.vm}' -ErrorAction SilentlyContinue; "
               f"if ($v) {{ Stop-VM -VM $v -TurnOff -Force; Remove-VM -VM $v -Force }}")
        finally:
            time.sleep(3)
            ps(f"Remove-Item -Recurse -Force '{self.dir}'")

    # --- reaching it ---------------------------------------------------------------------------
    def addresses(self):
        """The guest's IPv4 address: Hyper-V's own view once its daemon runs, else the host's
        neighbour table on the Default Switch (the guest asks the switch for DNS and time), else
        cloud-init's table on the port at the first start."""
        found = []
        # a dynamic MAC address is all zeros until the VM has started
        m = ps(f"(Get-VMNetworkAdapter -VMName '{self.vm}').MacAddress")
        mac = "-".join(m[i:i + 2] for i in range(0, 12, 2)).upper()
        out = ps(f"(Get-VMNetworkAdapter -VMName '{self.vm}').IPAddresses | ? {{ $_ -match '^\\d+\\.' }}; "
                 f"Get-NetNeighbor -LinkLayerAddress '{mac}' -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
                 f"? State -ne 'Unreachable' | % IPAddress; exit 0")
        found += [x for x in out.split() if x]
        net = ps("(Get-NetIPAddress -InterfaceAlias 'vEthernet (Default Switch)' -AddressFamily IPv4).IPAddress")
        prefix = ".".join(net.split(".")[:2]) + "."
        seen = re.findall(r"\b(\d+\.\d+\.\d+\.\d+)\b", self.log.decode(errors="replace"))
        found += [a for a in reversed(seen) if a.startswith(prefix) and a != net and not a.endswith((".0", ".255"))]
        return list(dict.fromkeys(found))

    def ssh_base(self, ip):
        return [SSH, "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=15",
                "-o", "LogLevel=ERROR", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", f"lab@{ip}"]

    def sh(self, cmd, timeout=900, stdin=None):
        r = subprocess.run(self.ssh_base(self.ip) + ["sudo sh -c " + quote(cmd)], capture_output=True, timeout=timeout,
                           input=stdin.encode() if stdin is not None else None)
        return (r.stdout.decode(errors="replace").strip() or r.stderr.decode(errors="replace").strip())

    def wait(self, boot=None):
        for _ in range(150):
            for ip in ([self.ip] if self.ip else []) + self.addresses():
                try:
                    r = subprocess.run(self.ssh_base(ip) + ["cat /proc/sys/kernel/random/boot_id"], capture_output=True, timeout=30)
                except subprocess.TimeoutExpired:
                    continue
                b = r.stdout.decode().strip()
                if r.returncode == 0 and len(b) == 36 and b != boot:
                    self.ip = ip
                    self.sh("cloud-init status --wait >/dev/null 2>&1; systemctl is-system-running --wait >/dev/null 2>&1")
                    self.open_tunnel()
                    return
            time.sleep(4)
        raise RuntimeError("no SSH into the machine; its port said: " + self.port()[-400:])

    def reboot(self):
        boot = self.sh("cat /proc/sys/kernel/random/boot_id")
        try:
            self.sh("sync; systemctl reboot", timeout=30)
        except subprocess.TimeoutExpired:
            pass
        time.sleep(5)
        self.wait(boot)

    def open_tunnel(self):
        if self.tunnel:
            self.tunnel.terminate()
        self.tunnel = subprocess.Popen(self.ssh_base(self.ip)[:-1] + ["-N", "-R", "18897:127.0.0.1:18897", f"lab@{self.ip}"],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(3)

    def scp(self, local, remote):
        subprocess.run([SCP, "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", local, f"lab@{self.ip}:{remote}"],
                       check=True, timeout=900)

    def clear(self):
        self.mark = len(self.log)

    def port(self):
        return bytes(self.log[self.mark:]).replace(b"\0", b"").decode(errors="replace")

    def kvp(self):
        """Hyper-V's side: does the key-value pair exchange reach a daemon in the guest?"""
        return ps(f"(Get-VMIntegrationService -VMName '{self.vm}' -Name 'Key-Value Pair Exchange').PrimaryStatusDescription")

    def kvp_ip(self, want=True):
        for _ in range(30):
            ips = ps(f"(Get-VMNetworkAdapter -VMName '{self.vm}').IPAddresses")
            if bool(ips.strip()) == want:
                return ips.split()
            time.sleep(4)
        return ips.split()


def quote(s):
    return "'" + s.replace("'", "'\"'\"'") + "'"


def machine_run(name, agent):
    print(f"--- {name}", flush=True)
    m = Machine(name)
    try:
        A = "/opt/mdm-vmguest/mdm-agent --dir /var/lib/mdm-vmguest"
        group = api("/device-groups", {"name": f"Hyper-V {name}"})["id"]
        policy = api("/policies", {"name": f"Hyper-V {name}"})["id"]

        def assign(settings):
            v = api(f"/policies/{policy}/versions", {"settings": settings})
            if "http_error" in v:
                raise RuntimeError(f"publishing: {v}")
            api(f"/device-groups/{group}/policies",
                {"assignments": [{"policy_id": policy, "version": v["version"], "priority": 10}]}, "PUT")

        m.make()
        # 1. as after a normal installation
        print("  ", m.sh(PLAIN[name], timeout=1800)[-200:])
        ok(m.sh(DAEMON) == "inactive" and m.sh(GONE) == "gone", f"{name}: no Hyper-V daemons to begin with")
        m.reboot()
        m.clear()
        m.reboot()
        time.sleep(5)
        p = m.port()
        ok("Linux version" not in p and "login:" not in p, f"{name}: the port is silent to begin with")
        ok(m.kvp() != "OK", f"{name}: Hyper-V has no contact with the guest's key-value exchange ({m.kvp()})")
        before = m.sh("cat /proc/cmdline")
        grub_before = m.sh("cat /etc/default/grub; ls /etc/default/grub.d 2>/dev/null")
        m.sh("mkdir -p /opt/mdm-vmguest")
        m.scp(agent, "/tmp/mdm-agent-vmguest")
        m.sh("install -m 755 /tmp/mdm-agent-vmguest /opt/mdm-vmguest/mdm-agent; rm /tmp/mdm-agent-vmguest")
        t = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group})["token"]
        m.sh("umask 077; cat > /root/token", stdin=t + "\n")
        out = m.sh(f"{A} enroll --server http://127.0.0.1:18897 --token-file /root/token --allow-http 2>&1; rm -f /root/token")
        out += m.sh(f"{A} sync 2>&1")
        dev = next((d["id"] for d in api("/devices?hide_retired=true")["items"] if d.get("device_group_id") == group), None)
        ok(dev is not None, f"{name}: enrolled")
        if dev is None:
            raise RuntimeError(out[-300:])
        v = json.loads(m.sh(f"{A} inventory virtualization 2>/dev/null") or "{}")
        v = v.get("virtualization", v)
        ok((v.get("kind"), v.get("platform"), v.get("guest_tools")) == ("vm", "hyperv", []) and "ttyS0" in (v.get("serial_ports") or []),
           f"{name}: reports a Hyper-V machine with a port and no tools ({json.dumps(v)})")

        # 2. both settings
        assign([TOOLS, CONSOLE])
        m.clear()
        out = m.sh(f"{A} sync 2>&1", timeout=1800)
        print("  ", line(out, "linux.vm_guest_tools"))
        print("  ", line(out, "desktop.serial_console"))
        ok(m.sh(DAEMON) == "active", f"{name}: the Hyper-V daemons installed and running")
        ips = m.kvp_ip(True)
        ok(m.ip in ips, f"{name}: Hyper-V reads the machine's addresses through them ({ips}, {m.kvp()})")
        for _ in range(30):
            if "login:" in m.port():
                break
            time.sleep(2)
        ok("login:" in m.port(), f"{name}: sign-in prompt on the port before any restart")

        # 3. restart
        m.clear()
        m.reboot()
        time.sleep(5)
        p = m.port()
        ok("GRUB" in p or "Booting" in p, f"{name}: boot menu on the port")
        cmdline = m.sh("cat /proc/cmdline")
        ok("console=ttyS0" in cmdline and ("Linux version" in p or " quiet" in f" {cmdline}"),
           f"{name}: the kernel's console on the port ({cmdline})")
        ok("login:" in p, f"{name}: the prompt after the restart")
        out = m.sh(f"{A} sync 2>&1")
        t, c = line(out, "linux.vm_guest_tools"), line(out, "desktop.serial_console")
        ok("Compliant" in t and "Compliant" in c and "restart" not in c, f"{name}: compliant ({t}; {c})")
        v = json.loads(m.sh(f"{A} inventory virtualization 2>/dev/null") or "{}")
        v = v.get("virtualization", v)
        ok(bool(v.get("guest_tools")) and v.get("serial_console") is True,
           f"{name}: the inventory shows the tools and the console ({json.dumps(v)})")

        # 4. drift
        m.sh("f=/etc/default/grub.d/90-mydm-serial.cfg; test -f $f && rm $f || sed -i '/GRUB_SERIAL_COMMAND/d' /etc/default/grub")
        out = m.sh(f"{A} sync 2>&1")
        ok(m.sh("grep -rhs GRUB_SERIAL_COMMAND /etc/default/grub /etc/default/grub.d | grep -c unit=0") == "1",
           f"{name}: a changed start-up file is put back ({line(out, 'desktop.serial_console')})")

        # 5. dropped
        assign([])
        out = m.sh(f"{A} sync 2>&1", timeout=1800)
        gone = m.sh(GONE) == "gone" and m.sh(DAEMON) == "inactive"
        if not gone:
            print("  ", out[-1500:])
            print("  ", m.sh("cat /var/lib/mdm-vmguest/device-setup.json"))
        ok(gone, f"{name}: the Hyper-V daemons gone")
        ok(m.sh("cat /etc/default/grub; ls /etc/default/grub.d 2>/dev/null") == grub_before, f"{name}: GRUB's settings as before")
        m.clear()
        m.reboot()
        time.sleep(5)
        p = m.port()
        ok("Linux version" not in p and "login:" not in p, f"{name}: the port is silent again")
        ok(m.sh("cat /proc/cmdline").split()[1:] == before.split()[1:], f"{name}: the kernel's command line as before")
    finally:
        m.remove()


args = sys.argv[1:] or list(OS)
if any(a not in OS for a in args):
    sys.exit(__doc__)
r = subprocess.run([sys.executable, os.path.join(HERE, "lab-vm-guest-test.py"), "--serve"], capture_output=True, text=True)
print(r.stdout.strip())
if r.returncode:
    sys.exit("the server did not start: " + r.stderr[-500:])
ADMIN = open(os.path.join(LAB, "admin.txt")).read().strip()
try:
    agent = os.path.join(LAB, "mdm-agent-linux")
    wsl(f"podman run --rm -v mydm-vmguest-target:/t:ro -v {wslpath(LAB)}:/o docker.io/library/debian:bookworm "
        "cp /t/debug/mdm-agent /o/mdm-agent-linux")
    if not os.path.exists(agent):
        raise RuntimeError("no Linux agent in the build volume: run `lab-vm-guest-test.py build` first")
    for name in args:
        try:
            machine_run(name, agent)
        except Exception as e:  # noqa: BLE001
            ok(False, f"{name}: stopped by {e!r}")
finally:
    if "KEEP" not in os.environ:
        subprocess.run([sys.executable, os.path.join(HERE, "lab-vm-guest-test.py"), "--down"])
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
