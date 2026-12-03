# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: a Linux kiosk (linux.kiosk@1, template linux-kiosk-autologon) and its offline exit on
the tty6 unlock console, against a branch test server.

    python server/deploy/lab-linux-kiosk-test.py <vm ip> <lab dir> --vnc PORT --deb <agent .deb>

<lab dir> holds admin.txt, ca_sha256.txt and token-kiosk-linux.txt. The VM reaches the server's
TLS device port 18643 through an SSH reverse tunnel; the branch agent runs beside the VM's own.
Checks: the agent installs cage from the distribution's repositories, creates the kiosk account
without a password, the cage session and its script, AccountsService entry, polkit rule, SysRq
off, the unlock console on tty6 and logind's drop-in; then on tty6 (over VMware's VNC) the device
ID and challenge, a wrong code refused, the console's Exit kiosk code accepted and the kiosk
paused (session file gone), and back when the pause is ended by a Pause kiosk 0 command. A cloud
image has no display manager, so the session itself isn't started. Run it from a snapshot.
"""
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
DIR = "/var/lib/mdm-kiosk"

ip, lab = sys.argv[1], sys.argv[2]
vnc = int(sys.argv[sys.argv.index("--vnc") + 1])
deb = sys.argv[sys.argv.index("--deb") + 1]
shots = os.path.join(lab, "shots")
os.makedirs(shots, exist_ok=True)
admin = open(os.path.join(lab, "admin.txt")).read().strip()
token = open(os.path.join(lab, "token-kiosk-linux.txt")).read().strip()
ca = open(os.path.join(lab, "ca_sha256.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
SSH = ["ssh"] + OPTS + [f"lab@{ip}"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed, failed = (passed + 1, failed) if cond else (passed, failed + 1)
    print("PASS:" if cond else "FAIL:", what, flush=True)


def vm(cmd, timeout=900):
    r = subprocess.run(SSH + ["sudo sh -c " + json.dumps(cmd)], capture_output=True, text=True, timeout=timeout)
    return (r.stdout + r.stderr).strip()


def api(path, body=None):
    req = urllib.request.Request("http://127.0.0.1:18180/api/v1" + path, method="POST" if body is not None else "GET",
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


def shot(name, keys=None):
    args = [sys.executable, os.path.join(HERE, "lab-vnc-shot.py"), "127.0.0.1", str(vnc), os.path.join(shots, name)]
    if keys:
        args += ["--keys", keys]
    subprocess.run(args, check=False, timeout=120, capture_output=True)
    return os.path.join(shots, name)


def sync():
    vm(f"MDM_AGENT_SOCKET=/run/mdm/agent-kiosk.sock /opt/mdm-kiosk/mdm-agent --dir {DIR} sync")


tunnel = subprocess.Popen(["ssh"] + OPTS + ["-N", "-R", "18643:127.0.0.1:18643", f"lab@{ip}"])
try:
    time.sleep(3)
    subprocess.run(["scp", "-q"] + OPTS + [deb, f"lab@{ip}:/tmp/mdm-kiosk.deb"], check=True)
    vm("rm -rf /tmp/x && dpkg-deb -x /tmp/mdm-kiosk.deb /tmp/x && mkdir -p /opt/mdm-kiosk "
       "&& install -m 0755 /tmp/x/usr/bin/mydm-agent /opt/mdm-kiosk/mdm-agent")
    vm(f"/opt/mdm-kiosk/mdm-agent --dir {DIR} enroll --server https://127.0.0.1:18643 --token {token} --ca-sha256 {ca}")
    gid = open(os.path.join(lab, "group-kiosk-linux.txt")).read().strip()
    devs = api(f"/devices?device_group_id={gid}")["items"]
    dev = devs[0]["id"]
    ok(bool(dev), "the branch agent enrolled")
    vm("systemctl stop mdm-kiosk 2>/dev/null; systemd-run --unit=mdm-kiosk "
       "--setenv=MDM_AGENT_SOCKET=/run/mdm/agent-kiosk.sock "
       f"/opt/mdm-kiosk/mdm-agent --dir {DIR} run")
    # The first round installs cage (apt) and sets the kiosk up.
    for _ in range(30):
        time.sleep(10)
        if vm("test -f /usr/share/wayland-sessions/mydm-kiosk.desktop && echo yes").endswith("yes"):
            break
    ok(vm("command -v cage").endswith("cage"), "cage installed from the repositories")
    ok(vm("id -nu kiosk").endswith("kiosk"), "kiosk account created")
    ok(vm("passwd -S kiosk").split()[1:2] == ["L"], "the kiosk account has no usable password")
    ok("cage -s" in vm("cat /usr/local/lib/mydm/kiosk-session"), "cage session script")
    ok("Session=mydm-kiosk" in vm("cat /var/lib/AccountsService/users/kiosk"), "AccountsService pins the session")
    ok("udisks2" in vm("cat /etc/polkit-1/rules.d/90-mydm-kiosk.rules"), "removable media refused by polkit")
    ok(vm("sysctl -n kernel.sysrq").endswith("0"), "SysRq off")
    ok(vm("systemctl is-active mydm-kiosk-unlock").endswith("active"), "unlock console running on tty6")
    ok("NAutoVTs=0" in vm("cat /etc/systemd/logind.conf.d/90-mydm-kiosk.conf"), "no other login prompts")

    # Offline exit on tty6.
    vm("chvt 6")
    time.sleep(3)
    p = shot("lx-kiosk-01-unlock.png")
    text = vm("journalctl -u mydm-kiosk-unlock --no-pager -n 0 >/dev/null; cat /dev/vcs6")
    m = re.search(r"Challenge:\s+(\d{4}) (\d{4})", text)
    ok(m is not None, "the unlock console shows a challenge")
    challenge = (m.group(1) + m.group(2)) if m else "00000000"
    shot("lx-kiosk-02-wrong.png", keys="12345678\\n")
    time.sleep(12)
    text = vm("cat /dev/vcs6")
    m = re.search(r"Challenge:\s+(\d{4}) (\d{4})", text)
    challenge = (m.group(1) + m.group(2)) if m else challenge
    code = api(f"/devices/{dev}/unlock-codes", {"action": "exit_kiosk", "challenge": challenge})["code"]
    shot("lx-kiosk-03-code.png", keys=code + "\\n")
    time.sleep(5)
    shot("lx-kiosk-04-paused.png")
    ok("paused until" in vm("cat /dev/vcs6"), "the right code pauses the kiosk")
    ok(not vm("test -f /usr/share/wayland-sessions/mydm-kiosk.desktop && echo yes").endswith("yes"),
       "the kiosk session is off while paused")
    # Remote: end the pause.
    api(f"/devices/{dev}/commands", {"type": "pause_kiosk", "params": {"minutes": 0}})
    sync()
    ok(vm("test -f /usr/share/wayland-sessions/mydm-kiosk.desktop && echo yes").endswith("yes"), "back after Pause kiosk 0")
finally:
    tunnel.terminate()
print(f"== Linux kiosk: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
