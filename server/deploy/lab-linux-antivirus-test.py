# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: ClamAV on Linux, the inventory section `security_tools` and the compliance check
`antimalware` (docs/design/third-party-antivirus.md) with the real ClamAV and the real agent.

    python server/deploy/lab-linux-antivirus-test.py build      # the agent, in rust:1-bookworm
    python server/deploy/lab-linux-antivirus-test.py [ubuntu rocky]

Run `build` through scripts/with-build-lock.ps1. No server: the agent only prints what it sees. Each
device is a container that runs systemd as its first process (Ubuntu 24.04, Rocky 9 with EPEL).
Checks on each: without ClamAV nothing is reported; with only its updater running the PC is not
protected; with the scanner running it is, with the date of the signatures, and the scanner finds the
EICAR test file; with the scanner stopped it is not. ClamAV's database comes from its own mirror.
Prints PASS / FAIL lines and a total; removes its containers at the end.
"""
import json
import os
import shlex
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
VOL = "mydm-antivirus-target"
OS = {
    "ubuntu": ("docker.io/library/ubuntu:24.04",
               "apt-get update -q >/dev/null; DEBIAN_FRONTEND=noninteractive apt-get install -y -q systemd systemd-sysv dbus ca-certificates",
               "DEBIAN_FRONTEND=noninteractive apt-get install -y -q clamav clamav-daemon",
               "clamav-freshclam.service", "clamav-daemon.service", "/etc/clamav/clamd.conf"),
    "rocky": ("docker.io/rockylinux/rockylinux:9",
              "dnf install -y -q systemd epel-release ca-certificates",
              "dnf install -y -q clamav clamd clamav-freshclam && "
              "sed -i 's/^Example/#Example/; s/^#LocalSocket /LocalSocket /' /etc/clamd.d/scan.conf",
              "clamav-freshclam.service", "clamd@scan.service", "/etc/clamd.d/scan.conf"),
}
PROFILE = {"id": "av", "version": 1, "name": "Anti-malware", "rules": [
    {"id": "antimalware-on", "title": "Anti-malware protection is on", "severity": "high", "check": {"type": "antimalware"}}]}
# Antivirus makers' harmless test file, in two halves so that this script isn't taken for it.
EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def wsl(cmd, timeout=1800, stdin=""):
    r = subprocess.run(["wsl", "-d", "podman-machine-default", "-u", "root", "-e", "sh", "-c", cmd],
                       capture_output=True, timeout=timeout, input=stdin.encode())
    return (r.stdout + r.stderr).decode(errors="replace").strip()


def build():
    p = ROOT.replace("\\", "/")
    print(wsl("nice -n 10 podman run --rm -e CARGO_BUILD_JOBS=2 -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_TARGET_DIR=/target "
              f"-v /mnt/{p[0].lower()}{p[2:]}:/src -v mydm-cargo:/usr/local/cargo/registry -v {VOL}:/target "
              "-w /src/server docker.io/library/rust:1-bookworm "
              "sh -c 'cargo build --locked -p mdm-agent 2>&1 | tail -5'", 10800))


def device(name):
    image, base, clam, updater, scanner, conf = OS[name]
    ct = f"mydm-av-{name}"
    print(f"--- {name}", flush=True)

    def sh(cmd, stdin=""):
        return wsl(f"podman exec -i {ct} sh -c {shlex.quote(cmd)}", stdin=stdin)

    def seen():
        """ClamAV in the inventory, and whether the check passes."""
        out = sh("/opt/mdm-agent inventory security_tools 2>/dev/null")
        text = out[out.index("{"):] if "{" in out else "{}"
        data = json.loads(text)
        data = data.get("security_tools", data)
        items = data if isinstance(data, list) else data.get("tools", data.get("items", []))
        tool = next((t for t in items if t.get("product_key") == "clamav"), None)
        return tool, sh("/opt/mdm-agent compliance /opt/profile.json 2>&1")

    def wait(unit, state, tries=60):
        for _ in range(tries):
            if sh(f"systemctl is-active {unit}").split("\n")[0] == state:
                return True
            time.sleep(3)
        return False

    wsl(f"podman rm -f {ct} {ct}-base >/dev/null 2>&1")
    wsl(f"podman run --name {ct}-base {image} sh -c {shlex.quote(base)} 2>&1 | tail -3; "
        f"podman commit -q {ct}-base localhost/{ct}:lab >/dev/null; podman rm -f {ct}-base >/dev/null")
    wsl(f"podman run -d --name {ct} --systemd=always -v {VOL}:/target:ro localhost/{ct}:lab /sbin/init")
    try:
        for _ in range(30):
            if sh("systemctl is-system-running 2>&1") in ("running", "degraded"):
                break
            time.sleep(1)
        sh("cp /target/debug/mdm-agent /opt/mdm-agent; cat > /opt/profile.json", json.dumps(PROFILE))
        tool, check = seen()
        ok(tool is None and "fail" in check.lower(), f"{name}: without ClamAV nothing is reported and the check fails | {check[:200]}")

        sh(clam)
        # The updater fetches the database; the scanner can't start before it is there.
        sh(f"systemctl stop {scanner}; systemctl enable --now {updater}")
        there = False
        for _ in range(120):
            there = "yes" in sh("ls /var/lib/clamav/daily.c?d /var/lib/clamav/main.c?d >/dev/null 2>&1 && echo yes")
            if there:
                break
            time.sleep(5)
        ok(there, f"{name}: ClamAV's database arrived")
        tool, check = seen()
        ok(tool and tool.get("running") is False and "fail" in check.lower(),
           f"{name}: the updater alone is no protection | {json.dumps(tool)} | {check[:200]}")

        sh(f"systemctl enable --now {scanner}")
        up = wait(scanner, "active")
        tool, check = seen()
        sig = (tool or {}).get("signatures") or {}
        ok(up and tool and tool.get("running") and tool.get("enabled") and "pass" in check.lower(),
           f"{name}: the scanner runs and the check passes | {json.dumps(tool)} | {check[:200]}")
        ok(sig.get("updated_at") and sig.get("version"), f"{name}: date and version of the signatures {sig}")
        sh("cat > /tmp/eicar.com; chmod 644 /tmp/eicar.com", EICAR)
        for _ in range(40):
            scan = sh(f"clamdscan -c {conf} --fdpass /tmp/eicar.com 2>&1")
            if "FOUND" in scan:
                break
            time.sleep(3)
        ok("FOUND" in scan, f"{name}: the scanner finds the test file | {scan[:150]}")

        sh(f"systemctl stop {scanner} clamav-daemon.socket 2>/dev/null")
        wait(scanner, "inactive", 20)
        tool, check = seen()
        ok(tool and tool.get("running") is False and "fail" in check.lower(), f"{name}: stopped again, the check fails | {check[:200]}")
        print("  version:", sh("clamd --version"))
    finally:
        wsl(f"podman rm -f {ct} >/dev/null 2>&1; podman rmi localhost/{ct}:lab >/dev/null 2>&1")


if sys.argv[1:] == ["build"]:
    build()
else:
    for n in sys.argv[1:] or list(OS):
        device(n)
    print(f"{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
