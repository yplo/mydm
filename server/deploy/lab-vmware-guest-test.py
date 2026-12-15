# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: virtual machine guests (docs/contracts/v1.md §49) on VMware Workstation, with the lab
VMs mdm-ubuntu (Ubuntu 24.04) and mdm-win11 (Windows 11).

    python server/deploy/lab-vm-guest-test.py build          # through scripts/with-build-lock.ps1
    python server/deploy/lab-vmware-guest-test.py [ubuntu] [windows]

Starts the branch test server of lab-vm-guest-test.py (`--serve`: mdm-api 18896, mdm-device 18897),
which the VM reaches through an SSH reverse tunnel, and runs a second agent copy beside the VM's own
with its own state folder. Each VM must be off: the script takes a snapshot, adds a serial port
written to a file (as an ESXi or Workstation admin would for a serial console), starts the VM, and at
the end stops it, goes back to the snapshot, deletes the snapshot and restores its .vmx, so the VM
is as before (mdm-win11 must stay without the VC++ runtime VMware Tools brings).

Ubuntu: the image's own serial console and open-vm-tools are taken out first; then detection
(VMware, port ttyS0, no tools), both settings in one round (open-vm-tools installed, VMware sees the
tools running, a sign-in prompt on the port), a restart (boot menu, the kernel's console and the
prompt on the port), compliance, and the settings dropped (package gone, start-up files as before).

Windows: detection, `windows.vm_guest_app@1` with VMware Tools 11.3.5 from
E:/VirtualMachines/mydm-lab/vmtools for `vmware` and a second one for `kvm` (left alone and
compliant), `desktop.serial_console@1` (Emergency Management Services, the SAC banner on the port
after a restart), and both dropped (Tools removed, EMS off again).

Prints PASS / FAIL lines and a total; stops the server at the end (KEEP=1 not).
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-vmguest")
API = "http://127.0.0.1:18896"
VMRUN = next((p for p in (r"C:\Program Files\VMware\VMware Workstation\vmrun.exe", r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe") if os.path.exists(p)), "vmrun")
VMS = r"E:\VirtualMachines\mydm-lab"
TOOLS_EXE = os.path.join(VMS, "vmtools", "VMware-tools-11.3.5-18557794-x86_64.exe")
TARGET = os.environ.get("CARGO_TARGET_DIR", r"C:\Users\yplo\.cache\mydm-vm-guest-target")
SNAP = "before-vmguest-test"
GUESTS = {
    "ubuntu": ("mdm-ubuntu", ["192.168.243.133", "192.168.243.130"]),
    "windows": ("mdm-win11", ["192.168.243.132"]),
}
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def vmrun(*a, timeout=600):
    r = subprocess.run([VMRUN, "-T", "ws", *a], capture_output=True, text=True, timeout=timeout)
    return (r.stdout + r.stderr).strip()


def api(path, body=None, method=None, raw=None, name=None):
    headers = {"Authorization": f"Bearer {ADMIN}"}
    if raw is not None:
        data, headers["Content-Type"], headers["x-filename"] = raw, "application/octet-stream", name
    else:
        data = json.dumps(body).encode() if body is not None else None
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if data is not None else "GET"),
                                 data=data, headers=headers)
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        return {"http_error": e.code, "body": e.read().decode(errors="replace")[:300]}


def line(out, kind):
    return next((ln.strip() for ln in out.splitlines() if kind in ln), out[-200:])


class Guest:
    def __init__(self, name):
        self.name = name
        vm, self.candidates = GUESTS[name]
        self.vmx = os.path.join(VMS, vm, vm + ".vmx")
        self.serial = os.path.join(VMS, vm, "serial0-vmguest.log")
        self.windows = name == "windows"
        self.ip = None
        self.tunnel = None
        self.snapshot = False
        self.mark = 0

    def ssh_base(self, ip):
        return ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=15",
                "-o", "LogLevel=ERROR", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", f"lab@{ip}"]

    def sh(self, cmd, timeout=900, stdin=None):
        r = subprocess.run(self.ssh_base(self.ip) + [cmd], capture_output=True, timeout=timeout,
                           input=stdin.encode() if stdin is not None else None)
        return (r.stdout.decode(errors="replace").strip() or r.stderr.decode(errors="replace").strip())

    # --- the VM's life ------------------------------------------------------------------------
    def prepare(self):
        if self.vmx.lower() in vmrun("list").lower():
            raise RuntimeError(f"{self.vmx} is running: shut it down first")
        with open(self.vmx, encoding="utf-8") as f:
            self.vmx_before = f.read()
        print("  ", vmrun("snapshot", self.vmx, SNAP))
        self.snapshot = True
        # The snapshot points the disk at a new delta file: add the port to that file, never to the
        # text read before it (the VM would then write to the snapshot's own disk).
        with open(self.vmx, encoding="utf-8") as f:
            after = f.read()
        if after == self.vmx_before or "000001.vmdk" not in after:
            raise RuntimeError("the snapshot did not move the disk to a delta file")
        lines = [ln for ln in after.splitlines() if not ln.startswith("serial0.")]
        lines += ['serial0.present = "TRUE"', 'serial0.fileType = "file"', f'serial0.fileName = "{self.serial}"',
                  'serial0.yieldOnMsrRead = "TRUE"', 'serial0.startConnected = "TRUE"']
        with open(self.vmx, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(lines) + "\n")
        if os.path.exists(self.serial):
            os.remove(self.serial)
        print("  ", vmrun("start", self.vmx, "nogui"))
        self.find()

    def find(self):
        # Windows on the lab's USB disk can take half an hour before sshd answers
        for _ in range(480 if self.windows else 120):
            for ip in self.candidates:
                try:
                    r = subprocess.run(self.ssh_base(ip) + ["hostname"], capture_output=True, timeout=30)
                except subprocess.TimeoutExpired:
                    continue
                if r.returncode == 0:
                    self.ip = ip
                    return
            time.sleep(5)
        raise RuntimeError("no SSH into " + self.vmx)

    def restore(self):
        if not self.snapshot:
            return
        if self.tunnel:
            self.tunnel.terminate()
        try:
            if self.ip:
                self.sh("Stop-Computer -Force" if self.windows else "sudo systemctl poweroff", timeout=30)
        except subprocess.TimeoutExpired:
            pass
        for _ in range(60):
            if self.vmx.lower() not in vmrun("list").lower():
                break
            time.sleep(5)
        else:
            vmrun("stop", self.vmx, "hard")
        out = vmrun("revertToSnapshot", self.vmx, SNAP)
        if "Error" in out:
            # never delete (= merge) a snapshot that could not be reverted to: that keeps the changes
            raise RuntimeError(f"reverting {self.vmx}: {out}")
        print("  ", vmrun("deleteSnapshot", self.vmx, SNAP))
        with open(self.vmx, "w", encoding="utf-8", newline="\n") as f:
            f.write(self.vmx_before)
        if os.path.exists(self.serial):
            os.remove(self.serial)

    def boot_id(self):
        if self.windows:
            return self.sh("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')")
        return self.sh("cat /proc/sys/kernel/random/boot_id")

    def reboot(self):
        before = self.boot_id()
        self.clear()
        self.sh("shutdown /r /t 0" if self.windows else "sudo systemctl reboot", timeout=30)
        time.sleep(20)
        for _ in range(480 if self.windows else 120):
            try:
                b = self.boot_id()
            except subprocess.TimeoutExpired:
                b = ""
            if b and b != before and ("ssh:" not in b and "Connection" not in b):
                break
            time.sleep(5)
        if not self.windows:
            self.sh("systemctl is-system-running --wait >/dev/null 2>&1")
        time.sleep(10)
        self.open_tunnel()

    def clear(self):
        """Read the port from here on (VMware keeps the file open)."""
        self.mark = os.path.getsize(self.serial) if os.path.exists(self.serial) else 0

    def port(self):
        if not os.path.exists(self.serial):
            return ""
        with open(self.serial, "rb") as f:
            f.seek(self.mark)
            return f.read().replace(b"\0", b"").decode(errors="replace")

    def tools_state(self, want=None):
        """VMware's view of the tools; with `want`, wait up to two minutes for it."""
        for _ in range(24):
            s = vmrun("checkToolsState", self.vmx).strip()
            if want is None or want in s:
                return s
            time.sleep(5)
        return s

    def open_tunnel(self):
        if self.tunnel:
            self.tunnel.terminate()
        self.tunnel = subprocess.Popen(self.ssh_base(self.ip)[:-1] + ["-N", "-R", "18897:127.0.0.1:18897", f"lab@{self.ip}"],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(3)

    def scp(self, local, remote):
        subprocess.run(["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", local, f"lab@{self.ip}:{remote}"],
                       check=True, timeout=900)


def policy_for(name):
    group = api("/device-groups", {"name": f"VMware {name}"})["id"]
    policy = api("/policies", {"name": f"VMware {name}"})["id"]

    def assign(settings):
        v = api(f"/policies/{policy}/versions", {"settings": settings})
        if "http_error" in v:
            raise RuntimeError(f"publishing: {v}")
        api(f"/device-groups/{group}/policies",
            {"assignments": [{"policy_id": policy, "version": v["version"], "priority": 10}]}, "PUT")
    return group, assign


def enroll(g, agent, group):
    t = api("/enrollment-tokens", {"platform": "windows" if g.windows else "linux", "device_group_id": group})["token"]
    if g.windows:
        g.sh(rf'Set-Content -NoNewline C:\ProgramData\MDM-vmguest\token -Value ([Console]::In.ReadToEnd().Trim())', stdin=t)
        out = g.sh(rf'{agent} enroll --server http://127.0.0.1:18897 --token-file C:\ProgramData\MDM-vmguest\token '
                   rf'--allow-http 2>&1 | Select-Object -Last 2; Remove-Item C:\ProgramData\MDM-vmguest\token')
    else:
        g.sh("umask 077; cat > /tmp/vmguest-token", stdin=t + "\n")
        out = g.sh(f"sudo {agent} enroll --server http://127.0.0.1:18897 --token-file /tmp/vmguest-token --allow-http 2>&1 | tail -2; "
                   "rm -f /tmp/vmguest-token")
    dev = next((d["id"] for d in api("/devices?hide_retired=true")["items"] if d.get("device_group_id") == group), None)
    ok(dev is not None, f"{g.name}: enrolled")
    if dev is None:
        raise RuntimeError(out[-300:])


TOOLS = {"type": "linux.vm_guest_tools@1", "value": {}}
CONSOLE = {"type": "desktop.serial_console@1", "value": {}}


def ubuntu(agent_bin):
    g = Guest("ubuntu")
    try:
        g.prepare()
        A = "sudo /opt/mdm-vmguest/mdm-agent --dir /var/lib/mdm-vmguest"
        group, assign = policy_for("ubuntu")
        # as after a normal installation: no serial console, no open-vm-tools
        g.sh("sudo rm -f /etc/default/grub.d/50-cloudimg-settings.cfg; "
             "sudo sed -i 's/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=2/; s/^GRUB_TIMEOUT_STYLE=.*/GRUB_TIMEOUT_STYLE=menu/; "
             "s/console=[^ \"]*//g' /etc/default/grub; sudo update-grub >/dev/null 2>&1; "
             "sudo DEBIAN_FRONTEND=noninteractive apt-get -y -q -o DPkg::Lock::Timeout=300 purge open-vm-tools >/dev/null 2>&1")
        if "install ok installed" in g.sh("dpkg-query -W -f='${Status}' open-vm-tools 2>/dev/null"):
            raise RuntimeError("open-vm-tools could not be removed before the test")
        g.reboot()
        time.sleep(5)
        p = g.port()
        ok("login:" not in p and "Linux version" not in p, "ubuntu: the port is silent to begin with")
        s = g.tools_state()
        ok(s not in ("installed", "running"), f"ubuntu: VMware sees no tools ({s})")
        before = g.sh("cat /proc/cmdline")
        grub_before = g.sh("cat /etc/default/grub; ls /etc/default/grub.d 2>/dev/null")
        g.sh("sudo mkdir -p /opt/mdm-vmguest")
        g.scp(agent_bin, "/tmp/mdm-agent-vmguest")
        g.sh("sudo install -m 755 /tmp/mdm-agent-vmguest /opt/mdm-vmguest/mdm-agent; rm /tmp/mdm-agent-vmguest")
        enroll(g, A, group)
        g.sh(f"{A} sync 2>&1")
        v = json.loads(g.sh(f"{A} inventory virtualization 2>/dev/null") or "{}")
        v = v.get("virtualization", v)
        ok((v.get("kind"), v.get("platform"), v.get("guest_tools"), v.get("serial_ports")) == ("vm", "vmware", [], ["ttyS0"]),
           f"ubuntu: reports a VMware machine with a port and no tools ({json.dumps(v)})")

        assign([TOOLS, CONSOLE])
        g.clear()
        out = g.sh(f"{A} sync 2>&1")
        print("  ", line(out, "linux.vm_guest_tools"))
        print("  ", line(out, "desktop.serial_console"))
        ok(g.sh("systemctl is-active open-vm-tools") == "active", "ubuntu: open-vm-tools installed and running")
        # open-vm-tools reports "installed" to Workstation's vmrun, VMware Tools "running"
        s = g.tools_state("installed")
        ok(s in ("installed", "running"), f"ubuntu: VMware sees the tools ({s})")
        # serial-getty starts on its own after the sync; give it up to a minute
        for _ in range(30):
            if "login:" in g.port():
                break
            time.sleep(2)
        ok("login:" in g.port(), "ubuntu: sign-in prompt on the port before any restart")

        g.reboot()
        time.sleep(5)
        p = g.port()
        cmdline = g.sh("cat /proc/cmdline")
        ok("GRUB" in p or "Booting" in p, "ubuntu: boot menu on the port")
        ok("console=ttyS0" in cmdline and ("Linux version" in p or " quiet" in f" {cmdline}"),
           f"ubuntu: the kernel's console on the port ({cmdline})")
        ok("login:" in p, "ubuntu: the prompt after the restart")
        out = g.sh(f"{A} sync 2>&1")
        t, c = line(out, "linux.vm_guest_tools"), line(out, "desktop.serial_console")
        ok("Compliant" in t and "Compliant" in c and "restart" not in c, f"ubuntu: compliant ({t}; {c})")
        v = json.loads(g.sh(f"{A} inventory virtualization 2>/dev/null") or "{}")
        v = v.get("virtualization", v)
        ok(any("vm tools" in x.get("name", "").lower().replace("-", " ") or "vmware" in x.get("name", "").lower()
               for x in v.get("guest_tools") or []) and v.get("serial_console") is True,
           f"ubuntu: the inventory shows the tools and the console ({json.dumps(v)})")

        assign([])
        out = g.sh(f"{A} sync 2>&1")
        gone = "install ok installed" not in g.sh("dpkg-query -W -f='${Status}' open-vm-tools 2>/dev/null")
        if not gone:
            print("  ", out[-1500:])
            print("  ", g.sh("sudo cat /var/lib/mdm-vmguest/device-setup.json"))
        ok(gone, "ubuntu: open-vm-tools gone")
        ok(g.sh("cat /etc/default/grub; ls /etc/default/grub.d 2>/dev/null") == grub_before, "ubuntu: GRUB's settings as before")
        g.reboot()
        time.sleep(5)
        p = g.port()
        ok("login:" not in p and "Linux version" not in p, "ubuntu: the port is silent again")
        ok(g.sh("cat /proc/cmdline").split()[1:] == before.split()[1:], "ubuntu: the kernel's command line as before")
    finally:
        g.restore()


def windows(agent_exe):
    g = Guest("windows")
    try:
        g.prepare()
        D = r"C:\ProgramData\MDM-vmguest"
        A = rf'& "{D}\mdm-agent.exe" --dir "{D}"'
        group, assign = policy_for("windows")
        tools_there = g.sh(r'Test-Path "C:\Program Files\VMware\VMware Tools\vmtoolsd.exe"')
        ok(tools_there == "False", f"windows: no VMware Tools to begin with ({tools_there})")
        g.sh(f'New-Item -ItemType Directory -Force "{D}" | Out-Null')
        g.scp(agent_exe, "C:/ProgramData/MDM-vmguest/mdm-agent.exe")
        g.open_tunnel()
        enroll(g, A, group)
        g.sh(f"{A} sync 2>&1")
        v = json.loads(g.sh(f"{A} inventory virtualization 2>$null") or "{}")
        v = v.get("virtualization", v)
        ok((v.get("kind"), v.get("platform"), v.get("guest_tools")) == ("vm", "vmware", []) and "COM1" in (v.get("serial_ports") or []),
           f"windows: reports a VMware machine with COM1 and no tools ({json.dumps(v)})")

        data = open(TOOLS_EXE, "rb").read()
        sha = api("/content", raw=data, name=os.path.basename(TOOLS_EXE))["sha256"]
        ok(sha == hashlib.sha256(data).hexdigest(), "windows: VMware Tools in the content store")
        vmware = {"type": "windows.vm_guest_app@1", "id": "vmware-tools", "value": {
            "name": "VMware Tools", "environments": ["vmware"], "format": "exe", "version": "11.3.5.18557794",
            "install_args": ["/S", "/v", "/qn REBOOT=R"], "display_name": "VMware Tools", "uninstall_on_removal": True,
            "mdm": {"sha256": sha, "size": len(data)}}}
        kvm = {"type": "windows.vm_guest_app@1", "id": "qemu-guest-agent", "value": {
            "name": "QEMU guest agent", "environments": ["kvm"], "format": "exe", "install_args": ["/S"],
            "display_name": "QEMU guest agent", "mdm": {"sha256": sha, "size": len(data)}}}
        assign([vmware, kvm, CONSOLE])
        out = g.sh(f"{A} sync 2>&1", timeout=1800)
        for ln in out.splitlines():
            if "vm_guest_app" in ln or "serial_console" in ln:
                print("  ", ln.strip())
        ok(g.sh("(Get-Service VMTools -ErrorAction SilentlyContinue).Status") == "Running", "windows: VMware Tools installed and running")
        ok("QEMU guest agent" not in g.sh("Get-Package -ErrorAction SilentlyContinue | Select-Object -Expand Name"),
           "windows: the KVM package is left alone")
        bcd = g.sh("bcdedit /enum '{current}'")
        ok(re.search(r"ems\s+Yes", bcd) is not None, "windows: EMS on for the system")

        g.reboot()
        time.sleep(30)
        p = g.port()
        # without the optional SAC feature only the boot manager writes to the port (EMS)
        ok(p.strip() != "", f"windows: the boot manager on the port after the restart ({p[-120:]!r})")
        # Workstation 26's vmrun says "installed" for running tools too (the service is checked above)
        s = g.tools_state("installed")
        ok(s in ("installed", "running"), f"windows: VMware sees the tools after the restart ({s})")
        out = g.sh(f"{A} sync 2>&1")
        lines = [ln.strip() for ln in out.splitlines() if "vm_guest_app" in ln or "serial_console" in ln]
        ok(lines and all("Compliant" in ln for ln in lines) and not any("restart" in ln for ln in lines),
           f"windows: compliant ({'; '.join(lines)})")

        assign([])
        out = g.sh(f"{A} sync 2>&1", timeout=1800)
        for ln in out.splitlines():
            if "vm_guest_app" in ln or "serial_console" in ln or "VMware" in ln:
                print("  ", ln.strip())
        gone = False
        for _ in range(30):
            if g.sh("(Get-Service VMTools -ErrorAction SilentlyContinue) -eq $null") == "True":
                gone = True
                break
            time.sleep(10)
        if not gone:
            print("  ", g.sh(r"Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\* | ? DisplayName -like 'VMware Tools*' | fl DisplayName,UninstallString,QuietUninstallString | Out-String"))
        ok(gone, "windows: VMware Tools removed")
        bcd = g.sh("bcdedit /enum '{current}'")
        ok(re.search(r"ems\s+Yes", bcd) is None, "windows: EMS off again")
    finally:
        g.restore()


args = sys.argv[1:] or ["ubuntu", "windows"]
if any(a not in GUESTS for a in args):
    sys.exit(__doc__)
r = subprocess.run([sys.executable, os.path.join(HERE, "lab-vm-guest-test.py"), "--serve"], capture_output=True, text=True)
print(r.stdout.strip())
if r.returncode:
    sys.exit("the server did not start: " + r.stderr[-500:])
ADMIN = open(os.path.join(LAB, "admin.txt")).read().strip()
try:
    linux_agent = os.path.join(LAB, "mdm-agent-linux")
    if "ubuntu" in args:
        out = os.path.abspath(LAB).replace("\\", "/")
        subprocess.run(["wsl", "-d", "podman-machine-default", "-u", "root", "-e", "sh", "-c",
                        f"podman run --rm -v mydm-vmguest-target:/t:ro -v /mnt/{out[0].lower()}{out[2:]}:/o "
                        "docker.io/library/debian:bookworm cp /t/debug/mdm-agent /o/mdm-agent-linux"], check=True)
    for name in args:
        try:
            if name == "ubuntu":
                ubuntu(linux_agent)
            else:
                windows(os.path.join(TARGET, "debug", "mdm-agent.exe"))
        except Exception as e:  # noqa: BLE001
            ok(False, f"{name}: stopped by {e!r}")
finally:
    if "KEEP" not in os.environ:
        subprocess.run([sys.executable, os.path.join(HERE, "lab-vm-guest-test.py"), "--down"])
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
