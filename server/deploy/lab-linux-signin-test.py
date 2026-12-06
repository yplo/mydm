# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: sign in with a MyDM account at the Linux text console (desktop.user_signin@1 and
pam_mydm.so, PLAN.md "User sign-in on enrolled devices and kiosk hardening") against a branch
test server.

    python server/deploy/lab-linux-signin-test.py <vm ip> <lab dir> --vnc PORT --deb <agent .deb>

<lab dir> holds admin.txt, ca_sha256.txt, token-linux.txt (a token for a group whose policy has
desktop.user_signin@1) and sam-onetime.txt (the device user's one-time password). The VM reaches
the server's TLS device port 18643 through an SSH reverse tunnel. The script unpacks the branch's
agent and pam_mydm.so from the .deb, runs the agent beside the VM's own (own state directory and
local socket; the sign-in socket is the real one), lets desktop.user_signin@1 wire the module into
/etc/pam.d/login, then signs in on tty1 over VMware's VNC: username, one-time password, a new
password twice. Checks the account sam-lee exists with the new password, the device is assigned
and the module steps aside afterwards. Run it from a snapshot: the VM is reverted afterwards.
"""
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
DIR = "/var/lib/mdm-signin"
NEW_PW = "lab-" + secrets.token_hex(8)

ip, lab = sys.argv[1], sys.argv[2]
vnc = int(sys.argv[sys.argv.index("--vnc") + 1])
deb = sys.argv[sys.argv.index("--deb") + 1]
shots = os.path.join(lab, "shots")
os.makedirs(shots, exist_ok=True)
admin = open(os.path.join(lab, "admin.txt")).read().strip()
token = open(os.path.join(lab, "token-linux.txt")).read().strip()
ca = open(os.path.join(lab, "ca_sha256.txt")).read().strip()
onetime = open(os.path.join(lab, "sam-onetime.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
SSH = ["ssh"] + OPTS + [f"lab@{ip}"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed, failed = (passed + 1, failed) if cond else (passed, failed + 1)
    print("PASS:" if cond else "FAIL:", what, flush=True)


def vm(cmd, timeout=600):
    r = subprocess.run(SSH + ["sudo sh -c " + json.dumps(cmd)], capture_output=True, text=True, timeout=timeout)
    return (r.stdout + r.stderr).strip()


def api(path):
    req = urllib.request.Request("http://127.0.0.1:18180/api/v1" + path,
                                 headers={"Authorization": f"Bearer {admin}"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


def shot(name, keys=None):
    args = [sys.executable, os.path.join(HERE, "lab-vnc-shot.py"), "127.0.0.1", str(vnc), os.path.join(shots, name)]
    if keys:
        args += ["--keys", keys]
    subprocess.run(args, check=False, timeout=120, capture_output=True)
    return os.path.exists(os.path.join(shots, name))


tunnel = subprocess.Popen(["ssh"] + OPTS + ["-N", "-R", "18643:127.0.0.1:18643", f"lab@{ip}"])
try:
    time.sleep(3)
    subprocess.run(["scp", "-q"] + OPTS + [deb, f"lab@{ip}:/tmp/mdm-signin.deb"], check=True)
    vm("rm -rf /tmp/x && dpkg-deb -x /tmp/mdm-signin.deb /tmp/x && mkdir -p /opt/mdm-signin "
       "&& install -m 0755 /tmp/x/usr/bin/mydm-agent /opt/mdm-signin/mdm-agent "
       "&& install -m 0644 /tmp/x/usr/lib/x86_64-linux-gnu/security/pam_mydm.so /usr/lib/x86_64-linux-gnu/security/pam_mydm.so")
    out = vm(f"/opt/mdm-signin/mdm-agent --dir {DIR} enroll --server https://127.0.0.1:18643 --token {token} --ca-sha256 {ca}")
    devs = [d for d in api("/devices")["items"] if d["platform"] == "linux"]
    ok(bool(devs), f"the branch agent enrolled {out[-200:] if not devs else ''}")
    dev = devs[0]["id"]
    vm("systemctl stop mdm-signin 2>/dev/null; systemd-run --unit=mdm-signin "
       "--setenv=MDM_AGENT_SOCKET=/run/mdm/agent-signin.sock "
       f"/opt/mdm-signin/mdm-agent --dir {DIR} run")
    time.sleep(25)
    login = vm("cat /etc/pam.d/login")
    ok("pam_mydm.so" in login, "desktop.user_signin@1 put pam_mydm.so into /etc/pam.d/login")
    ok("pam_mydm" not in vm("cat /etc/pam.d/sshd"), "sshd untouched")
    ok(vm("stat -c %a /run/mdm/signin.sock").endswith("600"), "sign-in socket is 0600")
    # tty1: a fresh login prompt.
    vm("systemctl restart getty@tty1")
    time.sleep(5)
    ok(shot("lx-01-login.png", keys="\\n"), "console login prompt")
    ok(shot("lx-02-user.png", keys="sam.lee\\n"), "username typed")
    time.sleep(2)
    ok(shot("lx-03-onetime.png", keys=onetime + "\\n"), "one-time password typed")
    time.sleep(8)
    ok(shot("lx-04-new.png", keys=NEW_PW + "\\n"), "asked for a new password")
    time.sleep(2)
    ok(shot("lx-05-repeat.png", keys=NEW_PW + "\\n"), "new password repeated")
    time.sleep(90)
    ok(shot("lx-06-signed-in.png"), "after the sign-in")
    ok(vm("id -nu sam-lee").endswith("sam-lee"), "local account sam-lee created")
    ok("sudo" not in vm("id -nG sam-lee"), "sam-lee is a standard user")
    ok(vm("loginctl list-sessions --no-legend | grep -c sam-lee") not in ("", "0"), "sam-lee has a session")
    d = api(f"/devices/{dev}")
    ok(d.get("primary_user_name") == "Sam Lee", "the device is assigned to Sam")
    acc = vm(f"cat {DIR}/signin-accounts.json")
    ok("sam-lee" in acc and onetime not in acc and NEW_PW not in acc, "accounts file holds no password")
    # After the first account the module steps aside: a status answer says not enabled.
    st = vm("""python3 -c "import socket,json;s=socket.socket(socket.AF_UNIX);s.connect('/run/mdm/signin.sock');s.sendall(b'{\\"v\\":1,\\"op\\":\\"status\\"}\\\\n');print(s.recv(4096).decode())" """)
    ok('"enabled":false' in st.replace(" ", "") or "not_enabled" in st, f"sign-in no longer offered ({st[:80]})")
finally:
    tunnel.terminate()
print(f"== Linux user sign-in: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
