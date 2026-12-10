# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: silent sign-in to web apps with a real browser (docs/contracts/v1.md section 41,
docs/WEB-ADMIN.md "Signing in silently on managed devices").

    python server/deploy/lab-devsso-browser-test.py build   # Linux binaries in a rust container
    python server/deploy/lab-devsso-browser-test.py         # the run
    python server/deploy/lab-devsso-browser-test.py --down

`build` compiles the server, agent and tray in docker.io/library/rust:1-bookworm (target in the podman
volume mydm-devsso-target, 4 jobs at nice 10: a heavy job, one at a time). The run starts a
debian:bookworm container (podman, host network) with Debian's Chromium, chromedriver and NSS's
certutil, a branch test server (console http://localhost:19780, device API https://localhost:19782,
certificate address https://sso-device.localhost:19783, database mdm_devsso_lab), an enrolled agent as
root and a person's account made by the MyDM sign-in. The tray's `--sso-once` runs as that person;
their Chromium opens a small OpenID Connect app (http://localhost:19784) and must come back signed in
with nothing clicked or typed.

Only `loginctl` is faked (there is no logind in a container): it reads /tmp/session. The rest is the
real agent, tray, browser policy, NSS database and TLS. Prints PASS / FAIL lines and a total; removes
the container and the database at the end. Secrets are made per run.
"""
import base64
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
LAB = os.path.join(ROOT, ".lab-devsso")
CONSOLE = "http://localhost:19780"
DEVICE = "https://localhost:19782"
CERT = "https://sso-device.localhost:19783"
APP = "http://localhost:19784"
DB = "mdm_devsso_lab"
CT = "mydm-devsso"
VOL = "mydm-devsso-target"
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


# ---- inside the container: the app, then the person's browser ------------------------------------

APP_PY = r'''
import base64, hashlib, http.server, json, secrets, urllib.error, urllib.parse, urllib.request
C = json.load(open("/opt/d/app.json"))
V = {}
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = dict(urllib.parse.parse_qsl(u.query))
        if u.path == "/":
            s, v = secrets.token_urlsafe(16), secrets.token_urlsafe(40); V[s] = v
            p = {"response_type": "code", "client_id": C["client_id"], "redirect_uri": C["app"] + "/cb",
                 "scope": "openid profile", "state": s, "nonce": s, "code_challenge_method": "S256",
                 "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).decode().rstrip("=")}
            self.send_response(302)
            self.send_header("Location", C["console"] + "/sso/authorize?" + urllib.parse.urlencode(p))
            self.send_header("Cache-Control", "no-store"); self.end_headers(); return
        out = {"error": q.get("error", "no code")}
        if u.path == "/cb" and q.get("code") and q.get("state") in V:
            d = urllib.parse.urlencode({"grant_type": "authorization_code", "code": q["code"],
                                        "redirect_uri": C["app"] + "/cb", "code_verifier": V.pop(q["state"])}).encode()
            b = base64.b64encode((C["client_id"] + ":" + C["client_secret"]).encode()).decode()
            r = urllib.request.Request(C["console"] + "/sso/token", data=d, headers={"Authorization": "Basic " + b})
            try:
                t = json.load(urllib.request.urlopen(r))["id_token"].split(".")[1]
                out = json.loads(base64.urlsafe_b64decode(t + "=" * (-len(t) % 4)))
            except urllib.error.HTTPError as e:
                out = {"error": e.read().decode()}
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
        self.wfile.write(("<title>app</title><pre id=claims>" + json.dumps(out) + "</pre>").encode())
http.server.ThreadingHTTPServer(("127.0.0.1", 19784), H).serve_forever()
'''

RUN_PY = r'''
import json, os, pathlib, pwd, re, socket, subprocess, sys, time
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.by import By
C = json.load(open("/opt/d/app.json"))
ANA = C["account"]
HOME = pwd.getpwnam(ANA).pw_dir
DB = "sql:" + HOME + "/.pki/nssdb"
def ok(c, what): print(("PASS: " if c else "FAIL: ") + what, flush=True)
def ana(*a, timeout=120):
    r = subprocess.run(["runuser", "-u", ANA, "--", "env", "HOME=" + HOME, *a], capture_output=True, text=True,
                       timeout=timeout, stdin=subprocess.DEVNULL)
    return (r.stdout + r.stderr).strip()
def tray():
    o = ana("/opt/d/mdm-tray", "--sso-once")
    try: return json.loads(o)
    except ValueError: return {"status": {"state": o}, "held": []}
def op(name):
    """What the tray's menu does, as the person."""
    code = ("import socket,sys;s=socket.socket(socket.AF_UNIX);s.connect('/run/mdm/agent.sock');"
            "s.sendall(b'{\"v\":1,\"op\":\"%s\"}\\n');print(s.makefile().readline())" % name)
    o = ana("python3", "-c", code)
    try: return json.loads(o)
    except ValueError: return {"error": o}
def session(text):
    pathlib.Path("/tmp/session").write_text(text)
def keys(): return len(re.findall(r"^<\s*\d+>", ana("certutil", "-d", DB, "-K"), re.M))

class Browser:
    def __init__(self, port):
        prof = "%s/prof%d" % (HOME, port)
        self.p = subprocess.Popen(["runuser", "-u", ANA, "--", "env", "HOME=" + HOME, "DISPLAY=:7",
                                   "chromedriver", "--port=%d" % port, "--log-path=/tmp/chromedriver%d.log" % port],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        o = Options()
        o.binary_location = "/usr/bin/chromium"
        for a in ("--no-sandbox", "--disable-dev-shm-usage", "--no-first-run", "--user-data-dir=" + prof):
            o.add_argument(a)
        for _ in range(60):
            try: socket.create_connection(("127.0.0.1", port), 1).close(); break
            except OSError: time.sleep(0.5)
        self.d = webdriver.Remote("http://127.0.0.1:%d" % port, options=o)
        self.d.set_page_load_timeout(60)
    def open(self, fresh=True, wait=20):
        """Open the app; its claims, or where the browser stayed. Nothing is clicked or typed."""
        if fresh:
            self.d.get(C["console"] + "/sso/jwks"); self.d.delete_all_cookies()
        self.d.get(C["app"] + "/")
        end = time.time() + wait
        while time.time() < end:
            e = self.d.find_elements(By.ID, "claims")
            if e: return json.loads(e[0].text)
            time.sleep(0.5)
        return {"stayed": self.d.current_url.split("?")[0], "page": self.d.find_element(By.TAG_NAME, "body").text[:200]}
    def close(self):
        try: self.d.quit()
        finally: self.p.terminate()

def signed_in(r): return r.get("preferred_username") == C["username"]
def at_page(r): return str(r.get("stayed", "")).endswith("/sso/signin")

subprocess.Popen(["Xvfb", ":7", "-screen", "0", "1200x900x24"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(2)
t = tray()
ok(t["status"]["state"] == "active", "tray: signed in to work apps (%s)" % t["status"])
ok(len(t["held"]) == 1 and keys() == 1, "a key and certificate in the person's NSS database (%s)" % t["held"])
first = t["held"][0]["sha256"] if t["held"] else ""
print("  " + ana("certutil", "-d", DB, "-A", "-n", "lab root", "-t", "C,,", "-a", "-i", "/opt/d/root.pem"))

b = Browser(9515)
print("  " + b.d.capabilities.get("browserName", "") + " " + b.d.capabilities.get("browserVersion", ""))
r = b.open()
ok(signed_in(r), "Chromium opens the app with nothing clicked or typed (%s)" % r)
ok("device" in r.get("amr", []) and "mfa" not in r.get("amr", []), "the token says how: %s" % r.get("amr"))
ok(signed_in(b.open()), "again without its cookies")

# Renewal: make the tray think the certificate ends soon.
idx = pathlib.Path(HOME + "/.local/share/mydm/work-apps.json")
if idx.exists():
    items = json.loads(idx.read_text()); items[0]["not_after"] = int(time.time()) + 86400
    idx.write_text(json.dumps(items))
t = tray()
ok(len(t["held"]) == 2 and any(h["sha256"] != first for h in t["held"]), "renewed: a second certificate, the first stays")
ok(signed_in(b.open()), "the running browser still signs in")
b2 = Browser(9516)
ok(signed_in(b2.open()), "so does a newly started one, holding two certificates, without asking which")
b2.close()

# Another user takes the screen.
session("c1 online 400000000")
time.sleep(25)
r = b.open(fresh=False)
ok(at_page(r), "another user at the screen: the sign-in page, also with the browser's old cookies (%s)" % r)
session("c1 active 400000000")
time.sleep(25)
ok(signed_in(b.open()), "back at the screen: signed in again")

# Sign out of work apps.
r = op("sso_signout")
ok(r.get("sso", {}).get("state") == "signed_out", "Sign out of work apps (%s)" % r)
t = tray()
ok(t["held"] == [] and keys() == 0, "the certificates and keys are gone (%s, %d keys)" % (t["held"], keys()))
r = b.open(fresh=False)
ok(at_page(r), "then the sign-in page (%s)" % r)
r = op("sso_signin")
ok(r.get("sso", {}).get("state") == "active", "Sign in to work apps (%s)" % r)
t = tray()
ok(len(t["held"]) == 1, "with a new certificate")
r = b.open()
ok(signed_in(r), "the running browser signs in again after a sign-out and sign-in (%s)" % r)
# Sign-outs the browser doesn't notice, then ones it does, several times: this depends on timing.
good = 0
for n in range(6):
    op("sso_signout"); tray()
    if n % 2: b.open(fresh=False, wait=4)
    op("sso_signin"); tray()
    good += signed_in(b.open(wait=10))
ok(good == 6, "and again, %d of 6 times" % good)
b.close()
b3 = Browser(9517)
ok(signed_in(b3.open()), "a newly started browser too")

# The person signs out of the OS.
session("")
time.sleep(25)
r = b3.open(fresh=False)
ok(at_page(r), "signed out of the OS: the sign-in page (%s)" % r)
b3.close()
'''

LOGINCTL = r'''#!/bin/sh
# Lab only: logind as /tmp/session says ("<session> <state> <began>", empty: not signed in).
read -r id state began < /tmp/session || true
case "$1" in
  show-user)
    if [ -z "$id" ]; then echo "Failed to get user: User ID $2 is not logged in or lingering" >&2; exit 1; fi
    echo "Display=$id" ;;
  show-session) printf 'User=%s\nState=%s\nTimestampMonotonic=%s\n' "$(cat /tmp/uid)" "$state" "$began" ;;
esac
'''


# ---- the host side -------------------------------------------------------------------------------


def coded(cmd):
    """The command as base64, so that no shell on the way expands anything in it."""
    return f"echo {base64.b64encode(cmd.encode()).decode()} | base64 -d"


def wsl(cmd, timeout=900):
    r = subprocess.run(["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--", "sh", "-c", coded(cmd) + " | sh"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    return (r.stdout + r.stderr).strip()


def ct(cmd, timeout=900):
    return wsl(f'podman exec {CT} sh -c "$({coded(cmd)})"', timeout)


def wslpath(p):
    p = os.path.abspath(p).replace("\\", "/")
    return "/mnt/" + p[0].lower() + p[2:]


def build():
    cmd = (f"nice -n 10 podman run --rm -e CARGO_BUILD_JOBS=4 -e CARGO_TARGET_DIR=/target -e CARGO_INCREMENTAL=0 "
           f"-e CARGO_PROFILE_DEV_DEBUG=0 -v {wslpath(ROOT)}:/src -v mydm-cargo:/usr/local/cargo/registry "
           f"-v {VOL}:/target -w /src/server docker.io/library/rust:1-bookworm sh -c '(cargo build --locked -p pam-mydm && cargo build --locked -p mdm-api "
           f"-p mdm-device -p mdm-keytool -p mdm-agent -p mdm-tray --bins) 2>&1 | grep -E \"^(warning|error|  *-->)|Finished\"'")
    print(wsl(cmd, timeout=7200))


def down():
    wsl(f"podman rm -f {CT} >/dev/null 2>&1; podman exec mdm-db psql -U mdm -d mdm -c 'DROP DATABASE IF EXISTS {DB} WITH (FORCE)'")


def write(name, text):
    with open(os.path.join(LAB, name), "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def api(path, body=None, method=None):
    """The admin API, from inside the container (its port is on the Podman machine's loopback)."""
    write("body.json", json.dumps(body) if body is not None else "")
    m = method or ("POST" if body is not None else "GET")
    data = "--data-binary @/src/.lab-devsso/body.json -H 'Content-Type: application/json'" if body is not None else ""
    o = ct(f"curl -sS -X {m} -H @/opt/d/auth {data} '{CONSOLE}/api/v1{path}'")
    try:
        return json.loads(o) if o else {}
    except ValueError:
        return {"http_error": o[:300]}


def wait(f, seconds=120, every=3):
    end = time.time() + seconds
    while time.time() < end:
        r = f()
        if r:
            return r
        time.sleep(every)
    return None


def main():
    global passed, failed
    os.makedirs(LAB, exist_ok=True)
    admin, kek = os.urandom(32).hex(), base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    person_pw = "lab " + os.urandom(9).hex()
    write("env", f"""MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:{os.environ.get('MYDM_DB_PORT', '5432')}/{DB}
MDM_KEK=kek-1:{kek}
MDM_ADMIN_TOKENS={admin}
MDM_CONTENT_DIR=/tmp/content
MDM_DEFAULT_FEEDS=none
MDM_APP_UPDATES_TICK_SECS=0
MDM_PUBLIC_URL={DEVICE}
MDM_CONSOLE_URL={CONSOLE}
MDM_API_LISTEN=127.0.0.1:19780
MDM_SSO_DEVICE_URL={CERT}
MDM_SSO_DEVICE_LISTEN=127.0.0.1:19783
MDM_DEVICE_LISTEN=127.0.0.1:19781
""")
    write("auth", f"Authorization: Bearer {admin}\n")
    write("app.py", APP_PY)
    write("run.py", RUN_PY)
    write("loginctl", LOGINCTL)
    down()
    print("  " + wsl(f"podman exec mdm-db psql -U mdm -d mdm -c 'CREATE DATABASE {DB} OWNER mdm'"))
    wsl(f"podman run -d --name {CT} --network host -v {VOL}:/target:ro -v {wslpath(ROOT)}:/src "
        f"docker.io/library/debian:bookworm sleep infinity")
    ct("apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q chromium chromium-driver "
       "python3-selenium libnss3-tools xvfb curl procps sudo >/dev/null 2>&1; mkdir -p /opt/d /tmp/content; "
       "cd /target/debug && cp mdm-api mdm-device mdm-keytool mdm-agent mdm-tray /opt/d/; "
       "install -D -m 644 libpam_mydm.so /usr/lib/x86_64-linux-gnu/security/pam_mydm.so; "
       "cp /src/.lab-devsso/app.py /src/.lab-devsso/run.py /opt/d/; "
       "install -m 600 /src/.lab-devsso/env /src/.lab-devsso/auth /opt/d/; "
       "install -m 755 /src/.lab-devsso/loginctl /usr/bin/loginctl; : > /tmp/session; "
       "rm -f /src/.lab-devsso/*.json /src/.lab-devsso/env /src/.lab-devsso/auth", timeout=1800)
    ok("Chromium" in ct("chromium --version --no-sandbox"), ct("chromium --version --no-sandbox | head -1"))
    start = "set -a; . /opt/d/env; set +a; cd /tmp; "
    ct(start + "nohup /opt/d/mdm-api > /tmp/api.log 2>&1 &")
    ok(wait(lambda: "v1" in ct(f"curl -fsS {CONSOLE}/api/versions")), "branch test server up")
    print("  " + ct(f"mkdir -p /tmp/lab && cd /tmp && set -a && . /opt/d/env && API={CONSOLE} ADMIN=$MDM_ADMIN_TOKENS "
                    f"LAB=/tmp/lab KEYTOOL=/opt/d/mdm-keytool sh /src/server/deploy/lab-setup.sh 2>&1 | tail -1"))
    ct(start + "MDM_DEVICE_TLS_LISTEN=127.0.0.1:19782 MDM_TLS_NAMES=localhost nohup /opt/d/mdm-device > /tmp/device.log 2>&1 &")
    ct("python3 -c \"import json;print(json.load(open('/tmp/lab/root-ca.json'))['certificate_pem'])\" > /opt/d/root.pem; "
       "chmod 755 /opt/d; chmod 644 /opt/d/root.pem")

    s = api("/settings", {"values": {"sso.mode": "mydm", "sso.device_signin": True}}, "PATCH")
    ok("http_error" not in s and "error" not in s, "single sign-on with silent sign-in turned on")
    gid = api("/device-groups", {"name": "PCs"})["id"]
    pid = api("/policies", {"name": "Work apps"})["id"]
    v = api(f"/policies/{pid}/versions", {"settings": [
        {"type": "desktop.user_signin@1", "value": {"who": "assigned_only", "offer": "always"}},
        {"type": "desktop.device_sso@1", "value": {"browsers": ["chromium"]}}]})
    ok("error" not in v and "http_error" not in v, f"policy published ({str(v)[:120]})")
    api(f"/device-groups/{gid}/policies", {"assignments": [{"policy_id": pid, "version": 1}]}, "PUT")
    uid = api("/end-users", {"username": "ana", "display_name": "Ana Tan"})["id"]
    api(f"/end-users/{uid}/password", {"password": person_pw, "must_change": False})
    app = api("/sso/apps", {"name": "Lab app", "redirect_uris": [APP + "/cb"], "allow_everyone": True,
                            "client_type": "confidential", "auth_method": "client_secret_basic",
                            "scopes": ["openid", "profile"]})
    ok("client_secret" in app, "app registered")
    tok = api("/enrollment-tokens", {"platform": "linux", "device_group_id": gid})

    # The device.
    write("token", tok["token"])
    print("  " + ct(f"install -m 600 /src/.lab-devsso/token /opt/d/token; rm /src/.lab-devsso/token; "
                    f"/opt/d/mdm-agent enroll --server {DEVICE} --token-file /opt/d/token "
                    f"--ca-sha256 $(cat /tmp/lab/ca_sha256.txt) 2>&1 | tail -1"))
    ct("cd /tmp && RUST_LOG=info nohup /opt/d/mdm-agent run > /tmp/agent.log 2>&1 &")
    pol = "/etc/chromium/policies/managed/mydm-device-sso.json"
    ok(wait(lambda: CERT in ct(f"cat {pol} 2>/dev/null")), "the agent wrote Chromium's policy: " + ct(f"cat {pol}"))

    # The person signs in to the device (what pam_mydm.so does).
    write("signin.json", json.dumps({"v": 1, "op": "signin", "username": "ana", "password": person_pw}))
    r = ct("install -m 600 /src/.lab-devsso/signin.json /opt/d/; rm /src/.lab-devsso/signin.json; python3 -c \"import socket;"
           "s=socket.socket(socket.AF_UNIX);s.connect('/run/mdm/signin.sock');s.sendall(open('/opt/d/signin.json','rb').read()+b'\\n');"
           "print(s.makefile().readline())\"; rm /opt/d/signin.json")
    ok('"ok"' in r, f"the person signed in to the device ({r})")
    account = (json.loads(r).get("account") if r.startswith("{") else None) or "ana"
    ct(f"id -u {account} >/dev/null 2>&1 || useradd -m {account}; id -u {account} > /tmp/uid")
    write("app.json", json.dumps({"client_id": app["client_id"], "client_secret": app["client_secret"], "app": APP,
                                  "console": CONSOLE, "account": account, "username": "ana"}))
    ct("install -m 600 /src/.lab-devsso/app.json /opt/d/; rm /src/.lab-devsso/app.json; "
       "cd /tmp && nohup python3 /opt/d/app.py > /tmp/app.log 2>&1 &")
    ct("echo 'c1 active 400000000' > /tmp/session")
    out = ct("python3 /opt/d/run.py 2>&1", timeout=1800)
    print(out)
    passed += out.count("PASS: ")
    failed += out.count("FAIL: ") + ("Traceback" in out)
    aud = api("/audit?limit=300")
    ok(all(a in json.dumps(aud) for a in ("sso.device_session_started", "sso.device_certificate_issued",
                                          "sso.device_session_ended", "sso.device_certificate_revoked")),
       "starts, certificates and endings are in the audit log")
    if failed:
        print(ct("tail -n 25 /tmp/agent.log; echo ---; tail -n 25 /tmp/api.log; echo ---; tail -n 15 /tmp/device.log"))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if "build" in sys.argv:
        build()
    elif "--down" in sys.argv:
        down()
    else:
        try:
            main()
        finally:
            if "--keep" not in sys.argv:
                down()
                for f in os.listdir(LAB):
                    os.remove(os.path.join(LAB, f))
                os.rmdir(LAB)
        print(f"{passed}/{passed + failed} passed")
        sys.exit(1 if failed else 0)
