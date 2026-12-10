# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: Linux sign-in with directory accounts (linux.directory_signin@1, contract §39) against
a Keycloak container, with each sign-in client set up, used and taken off again by the branch agent,
against the branch test server of lab-dirsignin-run.sh. No Entra tenant is needed.

    sh server/deploy/lab-dirsignin-run.sh up              # test server and Keycloak
    sh server/deploy/lab-dirsignin-run.sh fedora-up       # optional: Fedora 45 device on port 2224
    ARCHES=x86_64 sh agent/packaging/build.sh linux       # the branch's static agent
    python server/deploy/lab-linux-dirsignin-test.py keycloak
    python server/deploy/lab-linux-dirsignin-test.py <step> --target <ip[:port]> --provider <p> [options]

Providers and where they run in the lab:

  himmelblau  Ubuntu 24.04 VM or Fedora 45, packages from the content store (--debs: a folder of
              Himmelblau's release .debs or .rpms; neither distribution carries it); OpenID Connect mode
  authd       Ubuntu 24.04 VM with Canonical's authd PPA (--ppa adds it) and the authd-oidc snap
  sssd_idp    Fedora 45 (SSSD 2.13 with sssd-idp; Ubuntu 24.04's SSSD 2.9 has no idp provider),
              with a confidential Keycloak client that may look people up

Steps (state in .lab-dirsignin/<provider>-<target>.json):

  keycloak  realm `mydm`, public client `mydm-linux` and confidential `mydm-sssd` (device code on,
            `groups` and `upn` claims), group `linux-admins`, people ana (admin) and bob
  setup     group, policy, packages into the content store; on the device keycloak.lab -> 127.0.0.1
            (reached through an SSH reverse tunnel), the lab CA trusted, the device's own agent
            stopped, the branch agent enrolled
  apply     the setting: packages, configuration, NSS and PAM through the distribution's tool, the
            sshd block (or none with --ssh), the sudo rule, services, the inventory section
  drift     a hand edit of the configuration and the sudo rule removed: both put back
  signin    ana signs in through `su` as the local user lab, the PAM conversation answered here
            (password, device code completed on Keycloak's page, Enter); then id shows her groups
  drop      the setting dropped: files, authselect profile, sudoers and packages as before
  down      the branch agent removed, the device's own agent started again
"""
import html
import http.cookiejar
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-dirsignin")
API = "http://127.0.0.1:19380/api/v1"
PORT = 19381
KC_PORT = 18473
KC = f"https://keycloak.lab:{KC_PORT}"
ISSUER = KC + "/realms/mydm"
PUBLIC_CLIENT = "mydm-linux"
SSSD_CLIENT = "mydm-sssd"
DIR = "/var/lib/mdm-dirsignin"
OPT = "/opt/mdm-dirsignin"
ADMIN = open(os.path.join(LAB, "admin.txt")).read().strip()
step = sys.argv[1]
sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # himmelblaud logs emoji


def arg(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


TARGET = arg("--target", "")
HOST, _, SSH_PORT = TARGET.partition(":")
PROVIDER = arg("--provider", "himmelblau")
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", f"Port={SSH_PORT or 22}"]
STATE = os.path.join(LAB, f"{PROVIDER}-{HOST}-{SSH_PORT or 22}.json" if TARGET else "realm.json")
REALM = os.path.join(LAB, "realm.json")
passed = failed = 0
state = json.load(open(STATE)) if os.path.exists(STATE) else {}
realm = json.load(open(REALM)) if os.path.exists(REALM) else {}

# keycloak.lab is the device's name for the tunnel; here it is this PC's forwarded port.
_real_gai = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: _real_gai("127.0.0.1" if host == "keycloak.lab" else host, *a, **k)
TLS = ssl.create_default_context(cafile=os.path.join(LAB, "ca.pem"))


def save():
    json.dump(state, open(STATE, "w"), indent=1)


def check(cond, msg):
    global passed, failed
    passed, failed = (passed + 1, failed) if cond else (passed, failed + 1)
    print("PASS:" if cond else "FAIL:", msg, flush=True)


def call(method, path, body=None, raw=None):
    h = {"Authorization": "Bearer " + ADMIN,
         "Content-Type": "application/octet-stream" if raw is not None else "application/json"}
    data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
    req = urllib.request.Request(API + path, method=method, headers=h, data=data)
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read()
            return r.status, json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def api(method, path, body=None, raw=None):
    s, r = call(method, path, body, raw)
    if s >= 300:
        raise SystemExit(f"{method} {path}: {s} {r}")
    return r


def kc(method, path, body=None, token=None, form=None):
    h = {}
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        h["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    if token:
        h["Authorization"] = "Bearer " + token
    req = urllib.request.Request(KC + path, method=method, headers=h, data=data)
    try:
        with urllib.request.urlopen(req, context=TLS) as r:
            t = r.read()
            return r.status, json.loads(t) if t and t[:1] in b"[{" else None
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:300]


def root(cmd, timeout=1200):
    """A shell command as root on the device; the script goes in on standard input."""
    r = subprocess.run(["ssh", *OPTS, f"lab@{HOST}", "sudo sh -s"], capture_output=True,
                       timeout=timeout, input=cmd.encode())
    return (r.stdout + r.stderr).decode(errors="replace").strip()


def open_tunnel():
    t = subprocess.Popen(["ssh", *OPTS, "-o", "ExitOnForwardFailure=yes", "-N",
                          "-R", f"{PORT}:127.0.0.1:{PORT}", "-R", f"{KC_PORT}:127.0.0.1:{KC_PORT}", "lab@" + HOST],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(4)
    return t


def sync():
    out = root(f"{OPT}/mydm-agent --dir {DIR} sync 2>&1 | tail -80")
    line = [l for l in out.splitlines() if "linux.directory_signin" in l]
    return out, (line[-1] if line else "")


def publish(value):
    v = api("POST", f"/policies/{state['policy']}/versions",
            {"settings": [{"type": "linux.directory_signin@1", "id": "default", "value": value}]})["version"]
    api("PUT", f"/device-groups/{state['group']}/policies",
        {"assignments": [{"policy_id": state["policy"], "version": v, "priority": 10}]})


def setting():
    v = {"provider": PROVIDER, "idp": "oidc", "issuer": ISSUER, "client_id": PUBLIC_CLIENT,
         "admin_groups": ["linux-admins"], "greeters": ["console"], "ssh": "--ssh" in sys.argv,
         "hello_pin": False, "offline_days": 2, "files": state.get("files", [])}
    if PROVIDER == "sssd_idp":
        v["client_id"] = SSSD_CLIENT
        v["client_secret"] = realm["sssd_secret"]
    if PROVIDER == "authd":
        v["allowed_users"] = ["ana@mydm.lab"]
    return v


CONF = {"himmelblau": "/etc/himmelblau/himmelblau.conf", "authd": "/var/snap/authd-oidc/current/broker.conf",
        "sssd_idp": "/etc/sssd/sssd.conf"}[PROVIDER]
NSS = {"himmelblau": "himmelblau", "authd": "authd", "sssd_idp": "sss"}[PROVIDER]
PAM_MOD = {"himmelblau": "pam_himmelblau.so", "authd": "pam_authd", "sssd_idp": "pam_sss.so"}[PROVIDER]
SERVICE = {"himmelblau": "himmelblaud", "authd": "authd", "sssd_idp": "sssd"}[PROVIDER]
PACKAGES = {"himmelblau": "himmelblau nss-himmelblau pam-himmelblau", "authd": "authd cracklib-runtime",
            "sssd_idp": "sssd sssd-idp oddjob-mkhomedir"}[PROVIDER]
PAM_FILES = ("/etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-session "
             "/etc/pam.d/common-password /etc/pam.d/system-auth /etc/pam.d/password-auth "
             "/etc/pam.d/sshd /etc/pam.d/login /etc/pam.d/su")


def fingerprint():
    return root(f"""for f in /etc/nsswitch.conf {PAM_FILES}; do [ -e "$f" ] && sha256sum "$f"; done
ls /etc/sudoers.d
authselect current 2>/dev/null | head -2
for p in {PACKAGES}; do
  if command -v dpkg-query >/dev/null; then dpkg-query -W -f='${{Package}} ${{Status}}\\n' $p 2>/dev/null | grep 'install ok installed'
  else rpm -q $p 2>/dev/null | grep -v 'not installed'; fi
done
snap list authd-oidc 2>/dev/null | tail -1 | cut -d' ' -f1
true""")


def device_code_login(user, password, user_code):
    """Keycloak's device page from here, as the person would on their phone."""
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar),
                                     urllib.request.HTTPSHandler(context=TLS))
    page = op.open(f"{ISSUER}/device?user_code={urllib.parse.quote(user_code)}").read().decode()
    for _ in range(5):
        done = "device login successful" in page.lower() or "you may close" in page.lower()
        if done:
            return True
        m = re.search(r'<form[^>]*action="([^"]+)"', page)
        if not m:
            break
        action = urllib.parse.urljoin(KC + "/", html.unescape(m.group(1)))  # consent forms are relative
        if 'name="password"' in page:
            form = {"username": user, "password": password, "credentialId": ""}
        elif "device_user_code" in page:
            form = {"device_user_code": user_code}
        else:  # consent: grant
            form = {"accept": "Yes"}
        page = op.open(urllib.request.Request(action, data=urllib.parse.urlencode(form).encode())).read().decode()
    low = page.lower()
    if "device login successful" not in low and "you may close" not in low:
        print("keycloak page:", re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", page))[:600])
        return False
    return True


def pam_conversation(user, password, seconds=240):
    """`su - <user>` (authd: `login`) in a terminal; answers each PAM prompt from here."""
    # authd adds an account only during its first sign-in, and `su` looks the name up before PAM
    # runs, so authd signs in through `login` (as the console's getty would) and types the check.
    via_login = PROVIDER == "authd"
    if via_login:
        cmd = f"sudo script -qec \"login -- '{user}'\" /dev/null"
    else:
        cmd = f"script -qec \"su - '{user}' -c 'id; echo SIGNED-IN-OK'\" /dev/null"
    typed = False
    proc = subprocess.Popen(["ssh", "-tt", *OPTS, f"lab@{HOST}", cmd],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    buf = b""
    seen = 0
    codes = []
    t0 = time.time()
    threading.Timer(seconds, proc.kill).start()  # read1 blocks while the terminal is quiet
    while time.time() - t0 < seconds and proc.poll() is None:
        c = proc.stdout.read1(4096)
        if not c:
            break
        buf += c
        # authd's terminal UI asks for the cursor position and the background colour: answer both.
        if b"\x1b[6n" in c:
            proc.stdin.write(b"\x1b[1;1R")
            proc.stdin.flush()
        if b"\x1b]11;?" in c:
            proc.stdin.write(b"\x1b]11;rgb:0000/0000/0000\x1b\\")
            proc.stdin.flush()
        new = re.sub(r"\x1b(\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)|[@-Z\\-_])", "",
                     buf[seen:].decode(errors="replace"))
        tail = new.rstrip()
        menu = re.findall(r"^\W*(\d+)\.\s+(\S[^\n]*)$", new, re.M)
        if via_login and re.search(r"select your|choose your", new.lower()) and len(menu) >= 2:
            time.sleep(1)  # let the whole menu arrive
            names = [t.strip().lower() for _, t in menu]
            idx = next((i for i, t in enumerate(names) if any(w in t for w in ("oidc", "device", "qr", "keycloak"))), 0)
            print("menu:", names, "->", names[idx], flush=True)
            seen = len(buf)
            proc.stdin.write(b"\x1b[B" * idx + b"\r")
            proc.stdin.flush()
            continue
        code = (re.search(r"Code:\s*([A-Z0-9]{4}-?[A-Z0-9]{4})\b", new)
                or re.search(r"(?:code|user_code)[^A-Z0-9]{1,60}([A-Z0-9]{4}-?[A-Z0-9]{4})\b", new))
        if code and code.group(1) not in codes:
            codes.append(code.group(1))
            ok = device_code_login("ana", realm["people"]["ana"], code.group(1))
            check(ok, f"device code {code.group(1)} completed on Keycloak's page")
            seen = len(buf)
            if not via_login:  # authd's screen moves on by itself once the code is approved
                time.sleep(2)
                proc.stdin.write(b"\r")
                proc.stdin.flush()
            continue
        if via_login and not typed and re.search(r"@\S*:[^\n]*[$#] ", new):
            typed = True
            seen = len(buf)
            proc.stdin.write(b"\x15id; echo SIGNED-IN-$((40+2)); exit\r")  # Ctrl-U: drop stray replies
            proc.stdin.flush()
            continue
        if tail.lower().endswith("password:") or (
                via_login and re.search(r"password:\s*(\n|$)", new, re.I)):  # authd puts a hint below
            seen = len(buf)
            proc.stdin.write(password.encode() + b"\r")
            proc.stdin.flush()
        elif re.search(r"(press enter|press \[?enter\]?|continue)[^\n]*$", tail.lower()):
            seen = len(buf)
            proc.stdin.write(b"\r")
            proc.stdin.flush()
        elif re.search(r"(choose|select)[^\n]*:\s*$", tail.lower()):
            # authd's menus: take the device code (QR code) entry, else the first one
            opts = re.findall(r"(\d+)\s*[-.)]\s*([^\n]+)", new)
            pick = next((n for n, t in opts if "device" in t.lower() or "qr" in t.lower()),
                        opts[0][0] if opts else "1")
            seen = len(buf)
            proc.stdin.write(pick.encode() + b"\r")
            proc.stdin.flush()
    try:
        rest, _ = proc.communicate(timeout=20)
    except subprocess.TimeoutExpired:
        proc.kill()
        rest = b""
    text = (buf + rest).decode(errors="replace")
    return text.replace("SIGNED-IN-42", "SIGNED-IN-OK") if via_login else text


tunnel = open_tunnel() if step != "keycloak" else None
try:
    if step == "keycloak":
        pw = open(os.path.join(LAB, "kc-admin.txt")).read().strip()
        s, t = kc("POST", "/realms/master/protocol/openid-connect/token",
                  form={"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": pw})
        tok = t["access_token"]
        kc("POST", "/admin/realms", {"realm": "mydm", "enabled": True}, tok)
        mappers = [
            {"name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
             "config": {"claim.name": "groups", "full.path": "false", "id.token.claim": "true",
                        "access.token.claim": "true", "userinfo.token.claim": "true"}},
            {"name": "upn", "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-property-mapper",
             "config": {"user.attribute": "email", "claim.name": "upn", "jsonType.label": "String",
                        "id.token.claim": "true", "access.token.claim": "true", "userinfo.token.claim": "true"}}]
        device = {"oauth2.device.authorization.grant.enabled": "true"}
        s, _ = kc("POST", "/admin/realms/mydm/clients", {
            "clientId": PUBLIC_CLIENT, "publicClient": True, "standardFlowEnabled": True,
            "directAccessGrantsEnabled": True, "redirectUris": ["http://localhost/*"], "attributes": device,
            "protocolMappers": mappers}, tok)
        check(s in (201, 409), f"public client {PUBLIC_CLIENT} ({s})")
        s, _ = kc("POST", "/admin/realms/mydm/clients", {
            "clientId": SSSD_CLIENT, "publicClient": False, "serviceAccountsEnabled": True,
            "standardFlowEnabled": False, "directAccessGrantsEnabled": False, "attributes": device,
            "protocolMappers": mappers}, tok)
        check(s in (201, 409), f"confidential client {SSSD_CLIENT} ({s})")
        _, cl = kc("GET", f"/admin/realms/mydm/clients?clientId={SSSD_CLIENT}", token=tok)
        cid = cl[0]["id"]
        _, sec = kc("GET", f"/admin/realms/mydm/clients/{cid}/client-secret", token=tok)
        realm["sssd_secret"] = sec["value"]
        # The service account may look people and groups up (sssd-idp(5)).
        _, sa = kc("GET", f"/admin/realms/mydm/clients/{cid}/service-account-user", token=tok)
        _, rm = kc("GET", "/admin/realms/mydm/clients?clientId=realm-management", token=tok)
        rmid = rm[0]["id"]
        _, roles = kc("GET", f"/admin/realms/mydm/clients/{rmid}/roles", token=tok)
        want = [r for r in roles if r["name"] in ("view-users", "query-users", "query-groups")]
        s, _ = kc("POST", f"/admin/realms/mydm/users/{sa['id']}/role-mappings/clients/{rmid}", want, tok)
        check(s == 204 and len(want) == 3, "the SSSD client may view and query users and groups")
        kc("POST", "/admin/realms/mydm/groups", {"name": "linux-admins"}, tok)
        _, groups = kc("GET", "/admin/realms/mydm/groups?search=linux-admins", token=tok)
        gid = groups[0]["id"]
        people = {}
        for name in ("ana", "bob"):
            p = "Lab-" + os.urandom(9).hex()
            kc("POST", "/admin/realms/mydm/users", {
                "username": name, "email": f"{name}@mydm.lab", "emailVerified": True, "enabled": True,
                "firstName": name.title(), "lastName": "Lab",
                "credentials": [{"type": "password", "value": p, "temporary": False}]}, tok)
            _, u = kc("GET", f"/admin/realms/mydm/users?username={name}&exact=true", token=tok)
            kc("PUT", f"/admin/realms/mydm/users/{u[0]['id']}/reset-password",
               {"type": "password", "value": p, "temporary": False}, tok)
            people[name] = p
            if name == "ana":
                kc("PUT", f"/admin/realms/mydm/users/{u[0]['id']}/groups/{gid}", None, tok)
        realm["people"] = people
        json.dump(realm, open(REALM, "w"), indent=1)
        s, t = kc("POST", "/realms/mydm/protocol/openid-connect/token",
                  form={"grant_type": "password", "client_id": PUBLIC_CLIENT, "username": "ana",
                        "password": people["ana"], "scope": "openid"})
        check(s == 200 and "access_token" in (t or {}), "ana gets a token from the realm")
        s, t = kc("GET", "/realms/mydm/.well-known/openid-configuration")
        check((t or {}).get("issuer") == ISSUER and "device_authorization_endpoint" in (t or {}),
              "the realm announces the issuer and device code")

    elif step == "setup":
        agent = arg("--agent")
        debs = arg("--debs")
        stamp = time.strftime("%H%M%S")
        state["group"] = api("POST", "/device-groups", {"name": f"Directory sign-in {PROVIDER} {stamp}"})["id"]
        state["policy"] = api("POST", "/policies", {"name": f"Directory sign-in {PROVIDER} {stamp}"})["id"]
        files = []
        for n in sorted(os.listdir(debs)) if debs else []:
            if n.endswith((".deb", ".rpm")):
                data = open(os.path.join(debs, n), "rb").read()
                sha = api("POST", "/content", raw=data)["sha256"]
                files.append({"sha256": sha, "size": len(data), "name": n})
        state["files"] = files
        tok = api("POST", "/enrollment-tokens", {"device_group_id": state["group"], "platform": "linux",
                                                  "description": "directory sign-in lab"})["token"]
        save()
        subprocess.run(["scp", "-q", *OPTS, agent, f"lab@{HOST}:/tmp/mdm-dirsignin-agent"], check=True)
        subprocess.run(["scp", "-q", *OPTS, os.path.join(LAB, "ca.pem"), f"lab@{HOST}:/tmp/mydm-lab-kc-ca.crt"],
                       check=True)
        if "--ppa" in sys.argv:
            print(root("add-apt-repository -y ppa:ubuntu-enterprise-desktop/authd >/dev/null 2>&1; "
                       "apt-get update -qq >/dev/null 2>&1; apt-cache policy authd | head -3"))
        state["before"] = fingerprint()
        save()
        # The token reaches the agent from a root-only file, never on its command line.
        out = root(f"""set -e
grep -q ' keycloak.lab' /etc/hosts || echo '127.0.0.1 keycloak.lab' >> /etc/hosts
if [ -d /usr/local/share/ca-certificates ] && command -v update-ca-certificates >/dev/null; then
  install -m 0644 /tmp/mydm-lab-kc-ca.crt /usr/local/share/ca-certificates/mydm-lab-kc-ca.crt; update-ca-certificates >/dev/null 2>&1
else
  install -m 0644 /tmp/mydm-lab-kc-ca.crt /etc/pki/ca-trust/source/anchors/mydm-lab-kc-ca.crt; update-ca-trust
fi
systemctl stop mydm-agent 2>/dev/null || true
mkdir -p {OPT} && install -m 0755 /tmp/mdm-dirsignin-agent {OPT}/mydm-agent
umask 077; printf '%s' '{tok}' > /root/dirsignin-token
{OPT}/mydm-agent --dir {DIR} enroll --server http://127.0.0.1:{PORT} --token-file /root/dirsignin-token --allow-http --reenroll 2>&1 | tail -1
rm -f /root/dirsignin-token
curl -fsS -o /dev/null -w 'kc=%{{http_code}}\\n' {ISSUER}/.well-known/openid-configuration
""")
        print(out)
        check("kc=200" in out, "the device reaches Keycloak as keycloak.lab over HTTPS with the lab CA")
        devs = [d for d in api("GET", "/devices?limit=200")["items"]
                if d.get("device_group_id") == state["group"] and d.get("status") != "retired"]
        check(len(devs) == 1, "enrolled")
        state["device"] = devs[0]["id"] if devs else None
        save()

    elif step == "apply":
        publish(setting())
        out, line = sync()
        if "Applied" not in line and "Compliant" not in line:
            print(out[-4000:])
        check("Applied" in line or "Compliant" in line, f"setting applied ({line})")
        conf = root(f"cat {CONF}")
        print(re.sub(r"(idp_client_secret = ).*", r"\1<hidden>", conf))
        check(conf.startswith("# Written by the MyDM agent") and ISSUER.split("/realms")[0] in conf,
              f"{CONF} written")
        nss = root("grep -E '^(passwd|group):' /etc/nsswitch.conf")
        check(NSS in nss.split("\n")[0].split(), f"nsswitch has {NSS} ({nss.splitlines()[0] if nss else ''})")
        pam = root("cat /etc/pam.d/common-auth /etc/pam.d/system-auth 2>/dev/null")
        check(PAM_MOD in pam, f"PAM has {PAM_MOD}")
        print(root("authselect current 2>/dev/null | head -3"))
        sshd = root("cat /etc/pam.d/sshd")
        if "--ssh" in sys.argv:
            check("MyDM" not in sshd, "SSH allowed: no sshd block")
        else:
            check("MyDM" in sshd and "pam_localuser.so" in sshd, "sshd blocks directory accounts")
        sudo = root("cat /etc/sudoers.d/mydm-directory-signin; visudo -c -q && echo visudo-ok")
        check('"%linux-admins" ALL=(ALL:ALL) ALL' in sudo and "visudo-ok" in sudo, "the admin group's sudo rule")
        check(root(f"systemctl is-active {SERVICE}") == "active", f"{SERVICE} runs")
        check(root("echo ok").endswith("ok"), "a local account still signs in over SSH")
        inv = root(f"{OPT}/mydm-agent --dir {DIR} inventory directory_accounts")
        check(re.search(rf'"provider":\s*"{PROVIDER}"', inv) is not None, f"inventory names {PROVIDER}")

    elif step == "drift":
        root(f"printf '\\n# hand edit\\n' >> {CONF}; rm -f /etc/sudoers.d/mydm-directory-signin")
        out, line = sync()
        check("# hand edit" not in root(f"cat {CONF}"), "a hand edit of the configuration is put back")
        check("linux-admins" in root("cat /etc/sudoers.d/mydm-directory-signin"), "a removed sudo rule comes back")

    elif step == "signin":
        user = arg("--user", "ana@mydm.lab")
        # The clients decide at start whether the provider is reachable: restart with the tunnel up.
        root(f"systemctl restart {SERVICE}; sleep 5")
        text = pam_conversation(user, realm["people"]["ana"])
        print(text[-2500:])
        if os.environ.get("DUMP"):
            open(os.environ["DUMP"], "w", encoding="utf-8").write(text)
        ok = "SIGNED-IN-OK" in text
        check(ok, f"{user} signs in through PAM ({'login' if PROVIDER == 'authd' else 'su'})")
        # su may print an escape sequence (systemd's OSC 3008 context) before id's output.
        idline = next((m.group(0) for m in re.finditer(r"uid=\d+\([^\r\n]*", text)), "")
        if PROVIDER == "authd" and "authd-oidc" in CONF:
            # authd's generic OpenID Connect broker brings no directory groups (only the Entra
            # broker reads them from Microsoft Graph), so the admin rule has no members here.
            print("note: authd-oidc gives no directory groups:", idline)
        else:
            check("linux-admins" in idline, f"her groups include linux-admins, so the sudo rule applies ({idline})")
        print(root(f"getent passwd '{user}'; journalctl -u {SERVICE} --since -6min --no-pager 2>/dev/null | tail -15"))

    elif step == "drop":
        api("PUT", f"/device-groups/{state['group']}/policies", {"assignments": []})
        out, line = sync()
        after = fingerprint()
        before = state.get("before", "")
        check(after == before, "files, authselect profile, sudoers and packages as before the setting")
        if after != before:
            print("before:\n" + before + "\nafter:\n" + after)
        check(NSS not in root("grep -E '^(passwd|group):' /etc/nsswitch.conf").split(), f"nsswitch without {NSS}")
        check("MyDM" not in root("cat /etc/pam.d/sshd"), "sshd block gone")
        check(root("echo ok").endswith("ok"), "local SSH sign-in still works")

    elif step == "down":
        print(root(f"pkill -f '{OPT}/mydm-agent' || true; rm -rf {DIR} {OPT}; sed -i '/ keycloak.lab$/d' /etc/hosts; "
                   "systemctl start mydm-agent 2>/dev/null; systemctl is-active mydm-agent; true"))
    else:
        raise SystemExit("unknown step " + step)
finally:
    if tunnel:
        tunnel.terminate()
print(f"\n{step}: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
