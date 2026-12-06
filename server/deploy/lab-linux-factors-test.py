# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: second factors at the Linux sign-in through pam_mydm.so (desktop.signin_factor@1,
contract §35) on the Ubuntu lab VM, against the branch test server of lab-factors-run.sh.

    sh server/deploy/lab-factors-run.sh up
    ARCHES=x86_64 sh agent/packaging/build.sh linux       # the branch's .deb with pam_mydm.so
    python server/deploy/lab-linux-factors-test.py <vm ip> <step> [--deb <agent .deb>]

Steps (state in .lab-factors/linux.json):

  setup   group and policy (required; console and elevation), token; a local test account `ana`
          (in sudo); the branch agent and pam_mydm.so from the .deb; the VM's own agent stopped
          (the module talks to the real sign-in socket); the agent as root in a transient unit;
          checks the factor line went into /etc/pam.d/login and /etc/pam.d/sudo, after the password
  tray    as ana over the agent socket, what the tray does: add an app factor (code made here),
          confirm it, recovery codes
  checks  sudo as ana with the password and a code (sudo -S reads both answers), a wrong code,
          a reused code, a recovery code; the sign-in socket's lockout; offline (tunnel closed)
  bypass  an offline bypass_signin_factor code lets ana use sudo without a code
  reset   the admin's reset from the console API; ana must register again
  down    the module's lines removed by dropping the setting; the VM's own agent started again

The text console (login on tty1) is driven by hand over VMware's VNC with lab-vnc-shot.py, and so
is fail-closed: with the agent stopped, ana can't sign in at tty1 or use sudo; root still can.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-factors")
API = "http://127.0.0.1:19280/api/v1"
PORT = 19281
DIR = "/var/lib/mdm-factors"
OPT = "/opt/mdm-factors"
ADMIN = open(os.path.join(LAB, "admin.txt")).read().strip()
STATE = os.path.join(LAB, "linux.json")
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
ip, step = sys.argv[1], sys.argv[2]
passed = failed = 0
state = json.load(open(STATE)) if os.path.exists(STATE) else {}


def save():
    json.dump(state, open(STATE, "w"), indent=1)


def check(cond, msg):
    global passed, failed
    passed, failed = (passed + 1, failed) if cond else (passed, failed + 1)
    print("PASS:" if cond else "FAIL:", msg, flush=True)


def call(method, path, body=None, token=ADMIN):
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = "Bearer " + token
    req = urllib.request.Request(API + path, method=method, headers=h,
                                 data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read()
            return r.status, json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def api(method, path, body=None):
    s, r = call(method, path, body)
    if s >= 300:
        raise SystemExit(f"{method} {path}: {s} {r}")
    return r


def root(cmd, timeout=600):
    """A shell command as root on the VM; the script goes in on standard input."""
    # Bytes, not text: on Windows text mode would send CRLF line ends to sh.
    r = subprocess.run(["ssh", *OPTS, f"lab@{ip}", "sudo sh -s"], capture_output=True,
                       timeout=timeout, input=cmd.encode())
    return (r.stdout + r.stderr).decode(errors="replace").strip()


def totp(b32, at=None):
    key = base64.b32decode(b32.upper() + "=" * (-len(b32) % 8))
    h = hmac.new(key, struct.pack(">Q", int((at or time.time()) // 30)), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def next_window(b32, used):
    while totp(b32) == used:
        time.sleep(1)
    return totp(b32)


SOCK_PY = r"""import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect(sys.argv[1])
except OSError:
    print('{"result":"socket_error"}'); sys.exit()
s.sendall(sys.stdin.buffer.read().strip() + b"\n")
buf = b""
while not buf.endswith(b"\n"):
    c = s.recv(65536)
    if not c:
        break
    buf += c
print(buf.decode().strip())
"""


def sock(path, req, user=None):
    req = json.dumps(dict(req, v=1))
    who = f"sudo -u {user} " if user else ""
    # The request (it can hold a password) reaches the client on standard input only.
    out = root(f"cat > /tmp/factors-req.json <<'EOF_REQ'\n{req}\nEOF_REQ\n"
               f"chmod 0644 /tmp/factors-req.json\n"
               f"{who}python3 /tmp/factors-sock.py {path} < /tmp/factors-req.json; rm -f /tmp/factors-req.json")
    try:
        return json.loads(out.splitlines()[-1])
    except (ValueError, IndexError):
        return {"result": "bad_answer", "raw": out}


def tray(req):
    return sock("/run/mdm/agent.sock", req, user="ana")


def signin(req):
    return sock("/run/mdm/signin.sock", req)


def sudo_as_ana(*answers):
    """`sudo -S -k true` as ana, every PAM prompt answered from standard input in turn."""
    lines = "\\n".join(answers)
    out = root(f"printf '{lines}\\n' | su - ana -c 'sudo -S -k -p \"\" true' >/dev/null 2>&1; echo rc=$?")
    return out.splitlines()[-1] if out else ""


def open_tunnel():
    t = subprocess.Popen(["ssh", *OPTS, "-o", "ExitOnForwardFailure=yes", "-N", "-R",
                          f"{PORT}:127.0.0.1:{PORT}", "lab@" + ip],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(4)
    return t


def sync_now():
    r = tray({"op": "sync_now"})
    time.sleep(20)
    return r


def publish(value):
    v = api("POST", f"/policies/{state['policy']}/versions",
            {"settings": [{"type": "desktop.signin_factor@1", "id": "default", "value": value}]})["version"]
    api("PUT", f"/device-groups/{state['group']}/policies",
        {"assignments": [{"policy_id": state["policy"], "version": v, "priority": 10}]})


POLICY = {"mode": "required", "factors": ["totp", "hotp", "security_key"], "accounts": "all_interactive",
          "surfaces": ["console", "elevation"], "grace_days": 0, "require_pin": True,
          "exempt_vault_admin": True}

tunnel = open_tunnel() if step != "down-offline" else None
try:
    if step == "setup":
        deb = sys.argv[sys.argv.index("--deb") + 1]
        stamp = time.strftime("%H%M%S")
        state["group"] = api("POST", "/device-groups", {"name": "Factors Linux lab " + stamp})["id"]
        state["policy"] = api("POST", "/policies", {"name": "Sign-in factors Linux " + stamp})["id"]
        publish(POLICY)
        tok = api("POST", "/enrollment-tokens", {"device_group_id": state["group"], "platform": "linux",
                                                  "description": "factors lab"})["token"]
        state["ana_pw"] = "Ana-" + secrets.token_urlsafe(12)
        save()
        sp = os.path.join(LAB, "factors-sock.py")
        open(sp, "w", newline="\n").write(SOCK_PY)
        subprocess.run(["scp", "-q", *OPTS, sp, f"lab@{ip}:/tmp/factors-sock.py"], check=True)
        subprocess.run(["scp", "-q", *OPTS, deb, f"lab@{ip}:/tmp/mdm-factors.deb"], check=True)
        out = root(f"""set -e
id ana >/dev/null 2>&1 || useradd -m -s /bin/bash -G sudo ana
printf 'ana:%s\\n' '{state['ana_pw']}' | chpasswd
systemctl stop mydm-agent 2>/dev/null || true
systemctl disable mydm-agent 2>/dev/null || true
rm -rf /tmp/x && dpkg-deb -x /tmp/mdm-factors.deb /tmp/x
mkdir -p {OPT} && install -m 0755 /tmp/x/usr/bin/mydm-agent {OPT}/mydm-agent
install -m 0644 /tmp/x/usr/lib/x86_64-linux-gnu/security/pam_mydm.so /usr/lib/x86_64-linux-gnu/security/pam_mydm.so
{OPT}/mydm-agent --dir {DIR} enroll --server http://127.0.0.1:{PORT} --token {tok} --allow-http --reenroll 2>&1 | tail -1
systemctl reset-failed mydm-factors 2>/dev/null || true
systemd-run --unit=mydm-factors {OPT}/mydm-agent --dir {DIR} run
sleep 30
echo agent=$(systemctl is-active mydm-factors)
""")
        print(out)
        check("agent=active" in out, "the branch agent runs as root")
        devs = [d for d in api("GET", "/devices?limit=200")["items"]
                if d.get("device_group_id") == state["group"] and d.get("status") != "retired"]
        check(len(devs) == 1, "enrolled")
        state["device"] = devs[0]["id"] if devs else None
        save()
        login = root("cat /etc/pam.d/login")
        sudo = root("cat /etc/pam.d/sudo")
        check("pam_mydm.so factor surface=console" in login, "the factor line is in /etc/pam.d/login")
        check("pam_mydm.so factor surface=elevation" in sudo, "the factor line is in /etc/pam.d/sudo")
        lines = login.splitlines()
        at = [i for i, l in enumerate(lines) if "pam_mydm.so factor" in l]
        inc = [i for i, l in enumerate(lines) if l.startswith("@include common-auth")]
        check(at and inc and at[0] > inc[0], "the factor line comes after the password check")
        check("pam_mydm" not in root("cat /etc/pam.d/sshd"), "sshd untouched (not listed)")
        st = tray({"op": "status", "brief": True})
        check((st.get("status") or {}).get("signin_factors") is True, "the tray is told to offer Sign-in security…")

    elif step == "tray":
        f = tray({"op": "factor_list"}).get("factors") or {}
        check(f.get("account") == "ana" and f.get("need") == "register", f"ana must register ({f.get('need')})")
        bad = tray({"op": "factor_start", "factor_kind": "totp", "label": "Phone", "password": "wrong"})
        check(not bad.get("factor_started"), "a wrong password adds nothing")
        fs = tray({"op": "factor_start", "factor_kind": "totp", "label": "Phone",
                   "password": state["ana_pw"]}).get("factor_started") or {}
        check(bool(fs.get("secret")), "factor started")
        code = totp(fs.get("secret", "AAAA"))
        fc = tray({"op": "factor_confirm", "factor_id": fs.get("id"), "code": code}).get("factor_confirmed") or {}
        check(len(fc.get("recovery_codes", [])) >= 8, "confirmed, with recovery codes")
        state.update(secret=fs.get("secret"), recovery=fc.get("recovery_codes", []), last_code=code)
        save()
        f = tray({"op": "factor_list"}).get("factors") or {}
        check(f.get("need") == "factor" and len(f.get("factors", [])) == 1, "a factor is now asked")
        sync_now()

    elif step == "checks":
        check(sudo_as_ana(state["ana_pw"], "") != "rc=0", "sudo with the password and no code is refused")
        code = next_window(state["secret"], state.get("last_code"))
        check(sudo_as_ana(state["ana_pw"], code) == "rc=0", "sudo with the password and a code works")
        check(sudo_as_ana(state["ana_pw"], code) != "rc=0", "the same code again is refused")
        rc = state["recovery"].pop(0)
        save()
        check(sudo_as_ana(state["ana_pw"], rc) == "rc=0", "a recovery code works")
        check(sudo_as_ana("wrong-password", code) != "rc=0", "a wrong password is refused before the code")
        for i in range(5):
            r = signin({"op": "factor_check", "username": "ana", "surface": "elevation", "code": "%06d" % (900000 + i)})
        check(r.get("result") == "locked", f"wrong codes lock ana ({r.get('result')}, {r.get('retry_after_secs')} s)")
        good = next_window(state["secret"], code)
        check(sudo_as_ana(state["ana_pw"], good) != "rc=0", "while locked, sudo with a right code is refused")
        time.sleep(r.get("retry_after_secs", 60) + 5)
        tunnel.terminate()
        tunnel = None
        time.sleep(3)
        code = next_window(state["secret"], good)
        check(sudo_as_ana(state["ana_pw"], code) == "rc=0", "offline, after the lock: sudo with a code works")
        state["last_code"] = code
        save()

    elif step == "bypass":
        c = signin({"op": "unlock_challenge", "action": "bypass_signin_factor"})
        code = api("POST", f"/devices/{state['device']}/unlock-codes",
                   {"action": "bypass_signin_factor", "challenge": c.get("challenge")}).get("code", "")
        r = signin({"op": "unlock", "action": "bypass_signin_factor", "challenge": c.get("challenge"),
                    "code": code, "username": "ana"})
        check(r.get("result") == "unlocked", f"the offline code is accepted for ana ({r.get('result')})")
        check(sudo_as_ana(state["ana_pw"]) == "rc=0", "sudo with only the password while the bypass runs")
        root(f"python3 - <<'EOF'\nimport json\np='{DIR}/signin-factors.json'\nb=json.load(open(p))\nb['bypass']={{}}\njson.dump(b,open(p,'w'))\nEOF")

    elif step == "reset":
        u = state.get("console") or json.load(open(os.path.join(LAB, "win.json"))).get("console")
        s, r = call("POST", "/auth/login", {"username": u["username"], "password": u["password"]}, token=None)
        code = next_window(u["totp"], None)
        s, r2 = call("POST", "/auth/login/verify", {"challenge": r["challenge"], "kind": "totp", "code": code}, token=None)
        session = r2["token"]
        holders = (call("GET", f"/devices/{state['device']}/signin-factors", token=session)[1] or {}).get("holders", [])
        ana = [h for h in holders if "ana" in json.dumps(h)]
        check(len(ana) == 1, "the device lists ana's factors")
        step_code = next_window(u["totp"], code)
        s, r = call("POST", f"/devices/{state['device']}/signin-factors/reset",
                    {"holder_id": ana[0]["holder_id"] if ana else None, "reason": "lab: lost phone",
                     "second_factor": {"kind": "totp", "code": step_code}}, token=session)
        check(s == 200, f"reset: {s} {r}")
        sync_now()
        sync_now()
        f = tray({"op": "factor_list"}).get("factors") or {}
        check(not f.get("factors") and f.get("need") == "register", f"ana must register again ({f.get('need')})")
        check(sudo_as_ana(state["ana_pw"], totp(state["secret"])) != "rc=0",
              "required with no factor: sudo is refused until ana adds one")

    elif step == "agent-stop":
        root("systemctl stop mydm-factors")
        check(sudo_as_ana(state["ana_pw"], totp(state["secret"])) != "rc=0", "agent stopped: sudo as ana is refused")
        check("rc=0" in root("su -c true root </dev/null; echo rc=$?"), "root itself is not affected")

    elif step == "agent-start":
        root(f"systemctl reset-failed mydm-factors 2>/dev/null; systemd-run --unit=mydm-factors {OPT}/mydm-agent --dir {DIR} run")
        time.sleep(20)
        check(signin({"op": "status"}).get("result") not in ("socket_error", "bad_answer"), "the agent answers again")

    elif step == "down":
        api("PUT", f"/device-groups/{state['group']}/policies", {"assignments": []})
        sync_now()
        check("pam_mydm.so factor" not in root("cat /etc/pam.d/login /etc/pam.d/sudo"),
              "dropping the setting takes the lines out again")
        root("systemctl stop mydm-factors; systemctl enable --now mydm-agent 2>/dev/null; true")
    else:
        raise SystemExit("unknown step " + step)
finally:
    if tunnel:
        tunnel.terminate()
print(f"\n{step}: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
