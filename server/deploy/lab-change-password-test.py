# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: changing the MyDM password from the user's session on Linux (agent_local@1
`change_password`, contract §19 and §23) against the branch test server of lab-pw-run.sh.

    python server/deploy/lab-change-password-test.py <vm ip> <agent binary>

Seeds the test server (group, device user sam.lee with a password, a policy with
desktop.user_signin@1, an enrollment token), copies the branch's Linux agent to the VM and runs
it beside the VM's own (own state directory and local socket; the sign-in socket is the real one),
through an SSH reverse tunnel to 127.0.0.1:18643. Signs sam.lee in through the sign-in socket
(as pam_mydm.so would), then, as the new account, asks the agent's socket to change the password:
the status names the account, a wrong current password is refused and changes nothing, the right
one changes the server's and the local account's password; another account (lab) is refused and
sent to the system's settings. Checks no password reaches the agent's files or the audit log.
Run it from a snapshot: the VM is reverted afterwards.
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
LAB = os.path.join(ROOT, ".lab-pw")
DIR = "/var/lib/mdm-pw"
SOCK = "/run/mdm/agent-pw.sock"
PW1 = "lab-first-" + secrets.token_hex(6)
PW2 = "lab-second-" + secrets.token_hex(6)
PW3 = "lab-third-" + secrets.token_hex(6)

ip, agent = sys.argv[1], sys.argv[2]
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
ca = open(os.path.join(LAB, "ca_sha256.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
SSH = ["ssh"] + OPTS + [f"lab@{ip}"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed, failed = (passed + 1, failed) if cond else (passed, failed + 1)
    print("PASS:" if cond else "FAIL:", what, flush=True)


def vm(cmd, timeout=600, stdin=None):
    r = subprocess.run(SSH + ["sudo sh -c " + json.dumps(cmd)], capture_output=True, text=True,
                       timeout=timeout, input=stdin)
    return (r.stdout + r.stderr).strip()


def api(path, body=None, method=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request("http://127.0.0.1:18180/api/v1" + path, data=data,
                                 method=method or ("POST" if data else "GET"),
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


# One JSON line to a Unix socket and the answer, as the user `who` (runuser), from stdin.
TALK = r'''
import json, socket, sys
path, line = sys.argv[1], sys.stdin.read()
s = socket.socket(socket.AF_UNIX)
s.settimeout(600)
s.connect(path)
s.sendall(line.encode() + b"\n")
buf = b""
while not buf.endswith(b"\n"):
    c = s.recv(65536)
    if not c:
        break
    buf += c
print(buf.decode().strip())
'''


def talk(who, path, req):
    out = vm(f"runuser -u {who} -- python3 /tmp/mdm-talk.py {path}", stdin=json.dumps(req))
    try:
        return json.loads(out.splitlines()[-1])
    except (ValueError, IndexError):
        return {"raw": out}


def shadow_is(account, pw):
    script = ("import warnings; warnings.simplefilter('ignore'); import crypt, spwd; "
              f"h = spwd.getspnam('{account}').sp_pwdp; print(crypt.crypt(input().rstrip(chr(13)), h) == h)")
    return vm(f"python3 -c \"{script}\"", stdin=pw + "\n").endswith("True")


# Seed the test server.
group = api("/device-groups", {"name": f"Passwords {secrets.token_hex(3)}"})["id"]
user = api("/end-users", {"username": "sam.lee", "display_name": "Sam Lee"})["id"]
api(f"/end-users/{user}/password", {"password": PW1, "must_change": False})
pol = api("/policies", {"name": f"Sign-in {secrets.token_hex(3)}"})["id"]
api(f"/policies/{pol}/versions", {"settings": [{"type": "desktop.user_signin@1", "value": {"who": "any_user"}}]})
api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": 1}]}, method="PUT")
token = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group})["token"]

tunnel = subprocess.Popen(["ssh"] + OPTS + ["-N", "-R", "18643:127.0.0.1:18643", f"lab@{ip}"])
try:
    time.sleep(3)
    subprocess.run(["scp", "-q"] + OPTS + [agent, f"lab@{ip}:/tmp/mdm-agent-pw"], check=True)
    vm("cat > /tmp/mdm-talk.py && chmod 0644 /tmp/mdm-talk.py", stdin=TALK)
    vm("mkdir -p /opt/mdm-pw && install -m 0755 /tmp/mdm-agent-pw /opt/mdm-pw/mdm-agent")
    out = vm(f"/opt/mdm-pw/mdm-agent --dir {DIR} enroll --server https://127.0.0.1:18643 --token {token} --ca-sha256 {ca}")
    devs = [d for d in api("/devices")["items"] if d["platform"] == "linux" and d.get("device_group_id") == group]
    ok(bool(devs), f"the branch agent enrolled {out[-200:] if not devs else ''}")
    vm("systemctl stop mdm-pw 2>/dev/null; systemctl reset-failed mdm-pw 2>/dev/null; "
       f"systemd-run --unit=mdm-pw --setenv=MDM_AGENT_SOCKET={SOCK} /opt/mdm-pw/mdm-agent --dir {DIR} run")
    time.sleep(25)
    # As the lab user (an account MyDM didn't make): no MyDM password change.
    st = talk("lab", SOCK, {"v": 1, "op": "status"})
    ok("status" in st and "password_change" not in st["status"], f"lab's status offers no MyDM password change ({str(st)[:120]})")
    r = talk("lab", SOCK, {"v": 1, "op": "change_password", "password": "x", "new_password": PW2})
    ok((r.get("error") or {}).get("code") == "not_allowed", f"lab: not_allowed ({r})")
    # Sign sam.lee in through the sign-in socket (as pam_mydm.so does at the console).
    r = talk("root", "/run/mdm/signin.sock", {"v": 1, "op": "signin", "username": "sam.lee", "password": PW1})
    acc = r.get("account")
    ok(r.get("result") == "ok" and acc, f"sam.lee signed in, account {acc} ({str(r)[:160]})")
    acc = acc or "sam-lee"
    ok(shadow_is(acc, PW1), "the account has the first password")
    st = talk(acc, SOCK, {"v": 1, "op": "status"})
    ok((st.get("status", {}).get("password_change") or {}).get("username") == "sam.lee",
       f"{acc}'s status offers the change for sam.lee ({st.get('status', {}).get('password_change')})")
    # Wrong current password: refused, nothing changes.
    r = talk(acc, SOCK, {"v": 1, "op": "change_password", "password": "wrong-password", "new_password": PW2})
    ok((r.get("error") or {}).get("code") == "bad_credentials", f"wrong current password refused ({r})")
    ok(shadow_is(acc, PW1), "the local password is unchanged after the refusal")
    # Too short a new password: the server's rules.
    r = talk(acc, SOCK, {"v": 1, "op": "change_password", "password": PW1, "new_password": "short"})
    ok((r.get("error") or {}).get("code") == "password_rejected" and r.get("password_min_length"),
       f"a short password is rejected with the minimum length ({r})")
    # The right one.
    r = talk(acc, SOCK, {"v": 1, "op": "change_password", "password": PW1, "new_password": PW2})
    ok(r.get("password_changed") is True, f"password changed ({r})")
    ok(shadow_is(acc, PW2) and not shadow_is(acc, PW1), "the local account has the new password")
    # The server took it: the old one no longer works there, the new one does.
    r = talk(acc, SOCK, {"v": 1, "op": "change_password", "password": PW1, "new_password": PW3})
    ok((r.get("error") or {}).get("code") == "bad_credentials", "the server refuses the old password now")
    r = talk(acc, SOCK, {"v": 1, "op": "change_password", "password": PW2, "new_password": PW3})
    ok(r.get("password_changed") is True and shadow_is(acc, PW3), "and changes again with the new one")
    # Nothing kept or logged.
    # The patterns go in on stdin: sudo logs command lines, so they never name a password.
    vm("cat > /tmp/mdm-pats", stdin="\n".join((PW1, PW2, PW3)) + "\n")
    files = vm(f"grep -rl -F -f /tmp/mdm-pats {DIR} /var/log /opt/mdm-pw 2>/dev/null; journalctl --no-pager --since -1h | grep -c -F -f /tmp/mdm-pats; rm -f /tmp/mdm-pats")
    ok(files.strip() == "0", f"no password in the agent's files, logs or the journal ({files[:120]})")
    audit = json.dumps(api("/audit?limit=200"))
    ok(all(p not in audit for p in (PW1, PW2, PW3)) and "end_user.password_changed" in audit,
       "the audit log records the change without the password")
finally:
    vm("systemctl stop mdm-pw 2>/dev/null")
    tunnel.terminate()
print(f"== Linux password change: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
