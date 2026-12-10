#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: MyDM's single sign-on with a real relying party (docs/WEB-ADMIN.md "Single sign-on
for web apps", docs/design/identity-sso-and-sign-in-security.md step 10).

oauth2-proxy (a Go OpenID Connect client built on go-oidc, strict about issuer, audience, nonce,
PKCE and signatures) runs in a Podman container in front of a static page and signs people in
through a branch test server's /sso provider. The test, acting as the browser, checks: sign-in
with a MyDM password through the proxy, the ID token accepted by the proxy (RS256; ES256 in the flow test), the
person's groups reaching the app (allowed group), a person outside the group refused, sign-out
and a fresh sign-in, and an app that needs a second factor refusing a person who has none.

Usage (Git Bash on the dev PC):
    sh server/deploy/lab.sh build sso
    python server/deploy/lab-sso-rp-test.py

The test starts the server in the container mydm-lab-sso (console address http://localhost:18580)
on a new database and removes both at the end. oauth2-proxy shares its network.
"""

import argparse
import base64
import hashlib
import hmac
import http.cookiejar
import json
import os
import secrets
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ap = argparse.ArgumentParser()
ap.add_argument("--keep", action="store_true", help="leave the containers and database for a look")
args = ap.parse_args()

DB = "mdm_sso_lab"
CT = "mydm-sso-rp"
IMAGE = "quay.io/oauth2-proxy/oauth2-proxy:v7.12.0"
FWD_PORT, RP_PORT = 18580, 4180
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
CONSOLE = f"http://localhost:{FWD_PORT}"
ISSUER = CONSOLE + "/sso"
RP = f"http://localhost:{RP_PORT}"
ADMIN = ""
PASSWORD = "lab password " + secrets.token_hex(4)
failures = []


def ok(cond, what):
    print(("  ok   " if cond else "  FAIL ") + what)
    if not cond:
        failures.append(what)


def wsl(cmd, check=True, env=None):
    r = subprocess.run(["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--", "sh", "-c", cmd],
                       capture_output=True, text=True, env=env)
    if check and r.returncode != 0:
        raise SystemExit(f"{cmd}: {r.stderr.strip()}")
    return r.stdout.strip()


def lab(cmd):
    r = subprocess.run(["sh", "server/deploy/lab.sh", cmd, "sso"], cwd=ROOT, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"lab.sh {cmd} sso: {r.stderr.strip()}")


# --- HTTP helpers -------------------------------------------------------------------------------

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def browser():
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(NoRedirect, urllib.request.HTTPCookieProcessor(jar))
    return op


def req(op, url, data=None, headers=None, method=None):
    body = None
    h = dict(headers or {})
    if isinstance(data, dict):
        body = urllib.parse.urlencode(data).encode()
        h.setdefault("Content-Type", "application/x-www-form-urlencoded")
    elif data is not None:
        body = data
    r = urllib.request.Request(url, data=body, headers=h, method=method)
    try:
        resp = op.open(r, timeout=30)
        return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", "replace")


def api(method, path, body=None):
    op = urllib.request.build_opener()
    data = json.dumps(body).encode() if body is not None else None
    s, _, t = req(op, f"http://127.0.0.1:{FWD_PORT}/api/v1{path}", data,
                  {"Authorization": f"Bearer {ADMIN}", "Content-Type": "application/json"}, method)
    if s >= 300:
        raise SystemExit(f"{method} {path}: {s} {t}")
    return json.loads(t) if t else {}


def follow(op, url, limit=10):
    """Follow redirects by hand (cookies kept); returns the last answer and the URL."""
    for _ in range(limit):
        s, h, t = req(op, url)
        loc = h.get("Location") or h.get("location")
        if s in (301, 302, 303, 307) and loc:
            url = urllib.parse.urljoin(url, loc)
            continue
        return s, h, t, url
    raise SystemExit(f"too many redirects at {url}")


def totp(secret_b32, t=None):
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    c = int((t or time.time()) // 30)
    d = hmac.new(key, struct.pack(">Q", c), hashlib.sha1).digest()
    o = d[-1] & 15
    return "%06d" % ((struct.unpack(">I", d[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def sign_in(op, user, password, code=None):
    """Open the app, sign in on MyDM's page, come back. Returns the final status, body, URL."""
    s, h, t, url = follow(op, RP + "/oauth2/start?rd=%2F")
    if not url.startswith(CONSOLE + "/sso/signin"):
        return s, t, url
    flow = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)["flow"][0]
    s, h, t = req(op, CONSOLE + "/sso/signin", {"flow": flow, "action": "password",
                                                 "username": user, "password": password})
    if s == 200 and "second factor" in t and code:
        s, h, t = req(op, CONSOLE + "/sso/signin", {"flow": flow, "action": "factor", "code": code()})
    loc = h.get("Location") or h.get("location")
    if s in (302, 303) and loc:
        return follow(op, urllib.parse.urljoin(CONSOLE, loc))[0::2] + (None,)
    return s, t, url


# --- run ----------------------------------------------------------------------------------------

def main():
    global ADMIN
    try:
        wsl(f"podman rm -f {CT} >/dev/null 2>&1", check=False)
        lab("drop")
        lab("up")
        ADMIN = open(os.path.join(ROOT, ".lab-sso", "admin.txt")).read().strip()
        print("server up")

        api("PATCH", "/settings", {"values": {"sso.mode": "mydm"}})
        s, _, t = req(urllib.request.build_opener(), ISSUER + "/.well-known/openid-configuration")
        ok(s == 200 and json.loads(t)["issuer"] == ISSUER, "discovery through the console address")

        # People and groups: Ana is in "Finance laptops" through her device, Bob in nothing.
        ana = api("POST", "/end-users", {"username": "ana", "display_name": "Ana Tan", "email": "ana@example.com"})
        bob = api("POST", "/end-users", {"username": "bob", "display_name": "Bob Lim", "email": "bob@example.com"})
        for u in (ana, bob):
            api("POST", f"/end-users/{u['id']}/password", {"password": PASSWORD, "must_change": False})
        g = api("POST", "/device-groups", {"name": "Finance laptops"})
        wsl(f"podman exec mdm-db psql -U mdm -d {DB} -c \"INSERT INTO devices (id, tenant_id, platform, hostname, serial, "
            f"device_group_id, primary_user_id) SELECT gen_random_uuid(), tenant_id, 'windows', 'ana-pc', 'SN-ANA', id, "
            f"'{ana['id']}' FROM device_groups WHERE id = '{g['id']}'\"")

        results = {}
        # RS256 only: with --skip-oidc-discovery go-oidc accepts only RS256; ES256 ID tokens are checked by the flow test.
        for alg in ("RS256",):
            print(f"oauth2-proxy with {alg} ID tokens")
            app = api("POST", "/sso/apps", {
                "name": f"Finance dashboard ({alg})", "template": "oauth2-proxy",
                "client_type": "confidential", "auth_method": "client_secret_basic",
                "redirect_uris": [RP + "/oauth2/callback"], "scopes": ["openid", "profile", "email", "groups"],
                "claims": {"groups_as": "names", "email_verified": True}, "allow_everyone": True,
                "id_token_alg": alg})
            cenv = dict(os.environ)
            cenv.update({"OAUTH2_PROXY_CLIENT_SECRET": app["client_secret"],
                         "OAUTH2_PROXY_COOKIE_SECRET": base64.urlsafe_b64encode(os.urandom(32)).decode(),
                         "WSLENV": "OAUTH2_PROXY_CLIENT_SECRET:OAUTH2_PROXY_COOKIE_SECRET"})
            wsl(f"podman rm -f {CT} >/dev/null 2>&1; podman run -d --name {CT} --network host "
                f"-e OAUTH2_PROXY_CLIENT_SECRET -e OAUTH2_PROXY_COOKIE_SECRET {IMAGE} "
                f"--http-address=127.0.0.1:{RP_PORT} --provider=oidc --provider-display-name=MyDM "
                f"--oidc-issuer-url={ISSUER} --skip-oidc-discovery "
                f"--login-url={ISSUER}/authorize --redeem-url={ISSUER}/token "
                f"--oidc-jwks-url={ISSUER}/jwks --client-id={app['client_id']} "
                f"--redirect-url={RP}/oauth2/callback --code-challenge-method=S256 "
                f"--scope='openid profile email groups' --oidc-groups-claim=groups "
                f"--allowed-group='Finance laptops' --email-domain='*' --cookie-secure=false "
                f"--upstream=static://200 --skip-provider-button=true", env=cenv)
            for _ in range(60):
                try:
                    if req(urllib.request.build_opener(), RP + "/ping")[0] == 200:
                        break
                except OSError:
                    pass
                time.sleep(1)
            op = browser()
            s, t, _ = sign_in(op, "ana", PASSWORD)
            ok(s == 200, f"Ana signs in through oauth2-proxy ({alg}): {s}")
            s, _, t = req(op, RP + "/oauth2/userinfo")
            info = json.loads(t) if s == 200 else {}
            ok(info.get("email") == "ana@example.com" and "Finance laptops" in info.get("groups", []),
               f"the app sees Ana's email and group ({alg}): {info}")
            s, _, _ = req(op, RP + "/")
            ok(s == 200, f"the page behind the proxy opens ({alg})")
            op2 = browser()
            s, t, _ = sign_in(op2, "bob", PASSWORD)
            ok(s == 403, f"Bob, outside the group, is refused by the app ({alg}): {s}")
            if failures:
                print(wsl(f"podman logs {CT} 2>&1 | tail -40", check=False))
            results[alg] = app

        # Sign out at MyDM, then a fresh sign-in needs the password again.
        op = browser()
        sign_in(op, "ana", PASSWORD)
        s, _, t, url = follow(op, ISSUER + "/account")
        ok(s == 200 and "Ana Tan" in t, "Ana's account page lists her session")
        form = t.split('name=form value="')[1].split('"')[0]
        s, _, _ = req(op, ISSUER + "/account", {"form": form, "action": "signout"})
        ok(s == 200, "sign out at MyDM")
        req(op, RP + "/oauth2/sign_out")
        s, _, t, url = follow(op, RP + "/oauth2/start?rd=%2F")
        ok(url.startswith(CONSOLE + "/sso/signin"), "after signing out, the app sends Ana to the sign-in page again")

        # An app that needs a second factor refuses a person who has none (the TOTP path itself is
        # covered by mdm-device/tests/sso_flow.rs).
        app = results["RS256"]
        a = dict(app)
        a["require_second_factor"] = True
        api("PUT", f"/sso/apps/{app['id']}", a)
        op = browser()
        s, t, _ = sign_in(op, "bob", PASSWORD)
        ok(s == 400 and "second factor" in t, f"a person without a second factor is refused: {s}")
    finally:
        if not args.keep:
            wsl(f"podman rm -f {CT} >/dev/null 2>&1", check=False)
            lab("drop")
    print(f"\n{'FAILED: ' + str(len(failures)) if failures else 'all passed'}")
    sys.exit(1 if failures else 0)


main()
