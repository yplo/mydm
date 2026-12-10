# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: show a device's escrowed admin password the way an admin does in the console, through
/api/v1 with a TOTP step-up, and print it on stdout (for lab tests that check it on the VM).

    python server/deploy/lab-vault-view.py <device id> [account]

On first use it creates the local Owner account `labvault` with a random password and enrolls a
TOTP factor; both are kept in .lab/vault-user.json (git-ignored). Needs the lab server
(server/deploy/lab-container.sh) and the bootstrap admin token in .lab/admin.txt.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
API = os.environ.get("API", "http://127.0.0.1:8080/api/v1")
# MDM_LAB_DIR: a branch test server's lab directory instead of .lab (admin.txt, vault-user.json).
LAB = os.environ.get("MDM_LAB_DIR", os.path.join(ROOT, ".lab"))
ADMIN = open(os.path.join(LAB, "admin.txt")).read().strip()
STATE = os.path.join(LAB, "vault-user.json")


def call(method, path, body=None, token=ADMIN):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, method=method, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read()
            return r.status, json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def totp(b32):
    key = base64.b32decode(b32 + "=" * (-len(b32) % 8))
    h = hmac.new(key, struct.pack(">Q", int(time.time() // 30)), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def main():
    dev = sys.argv[1]
    account = sys.argv[2] if len(sys.argv) > 2 else "builtin"
    if os.path.exists(STATE):
        u = json.load(open(STATE))
    else:
        u = {"username": "labvault", "password": secrets.token_urlsafe(18)}
        s, r = call("POST", "/users", {"username": u["username"], "role": "owner", "password": u["password"]})
        if s not in (200, 201):
            sys.exit(f"creating the lab account: {s} {r}")
        json.dump(u, open(STATE, "w"))
    s, r = call("POST", "/auth/login", {"username": u["username"], "password": u["password"]}, token=None)
    if s != 200:
        sys.exit(f"sign-in: {s} {r}")
    if "enroll" in r:
        u["totp"] = r["enroll"]["secret"]
        json.dump(u, open(STATE, "w"))
    code = totp(u["totp"])
    s, r2 = call("POST", "/auth/login/verify", {"challenge": r["challenge"], "kind": "totp", "code": code}, token=None)
    if s != 200:
        sys.exit(f"second factor: {s} {r2}")
    session = r2["token"]
    # Codes are single-use: the step-up needs the next 30-second window.
    while totp(u["totp"]) == code:
        time.sleep(1)
    body = {"reason": "lab test of the credential vault", "second_factor": {"kind": "totp", "code": totp(u["totp"])}}
    s, v = call("POST", f"/devices/{dev}/credentials/{account}/view", body, token=session)
    if s != 200:
        sys.exit(f"view: {s} {v}")
    print(v["password"])


main()
