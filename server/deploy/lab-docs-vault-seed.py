#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: BitLocker recovery keys and admin passwords in the vault for the fictional fleet.

Escrows made-up items as the agents would (contract §13 and §15): sealed on this machine to the
tenant's vault public key with `vault_seal@1`, then `POST /device/v1/credentials/escrow` and
`/applied` with the device credentials lab-docs-seed.py saved in `fleet.json`. The keys and
passwords are random and belong to no real machine. Needs PyNaCl (`pip install pynacl`); the seal
is checked against `schema/test-vectors/vault-seal.json` first. Run after lab-docs-seed.py:
    python server/deploy/lab-docs-vault-seed.py
TENANT (default the default tenant, 00000000-0000-0000-0000-000000000001) names the tenant.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import urllib.error
import urllib.request
import uuid

from nacl import bindings as nb

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LAB = os.environ.get("LAB") or next(
    (d for d in (os.path.join(ROOT, ".lab"), os.path.join(ROOT, "..", "mydm", ".lab")) if os.path.isfile(os.path.join(d, "fleet.json"))),
    os.path.join(ROOT, ".lab"),
)
API = os.environ.get("API", "http://127.0.0.1:8080/api/v1")
DEV = os.environ.get("DEVICE_API", "http://127.0.0.1:8081/device/v1")
TENANT = os.environ.get("TENANT", "00000000-0000-0000-0000-000000000001")
TOKEN = open(os.path.join(LAB, "admin.txt")).read().strip()


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def hkdf(ikm, salt, info, n=32):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()[:n]


def seal(vault_pub, kid, tenant, device, account, plaintext, e=None, nonce=None):
    e = e or secrets.token_bytes(32)
    nonce = nonce or secrets.token_bytes(24)
    epk = nb.crypto_scalarmult_base(e)
    key = hkdf(nb.crypto_scalarmult(e, vault_pub), epk + vault_pub, b"mydm vault_seal@1")
    aad = f"vault_seal@1\n{tenant}\n{device}\n{account}".encode()
    ct = nb.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext.encode(), aad, nonce, key)
    return {"format": "vault_seal@1", "kid": kid, "epk": b64(epk), "nonce": b64(nonce), "ct": b64(ct)}


def self_test():
    v = json.load(open(os.path.join(ROOT, "schema", "test-vectors", "vault-seal.json"), encoding="utf-8"))
    got = seal(unb64(v["vault_public_b64url"]), v["sealed"]["kid"], v["tenant_id"], v["device_id"], v["account"],
               v["plaintext"], unb64(v["ephemeral_secret_b64url"]), unb64(v["sealed"]["nonce"]))
    if got != v["sealed"]:
        raise SystemExit("vault_seal@1 does not match the test vector")


def req(method, url, body, bearer):
    r = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None, method=method,
                               headers={"Content-Type": "application/json", "Authorization": f"Bearer {bearer}"})
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        print(method, url, e.code, e.read()[:300].decode(errors="replace"))


def recovery_password():
    """8 groups of 6 digits, each a multiple of 11 below 720 896 (contract §15)."""
    return "-".join(f"{secrets.randbelow(65536) * 11:06d}" for _ in range(8))


def admin_password():
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    return "-".join("".join(secrets.choice(alphabet) for _ in range(5)) for _ in range(4))


def escrow(dev, account, plaintext, vault, extra=None, reason="initial"):
    body = {"account": account, "epoch": secrets.token_hex(16), "reason": reason,
            "sealed": seal(unb64(vault["public_key"]), vault["kid"], TENANT, dev["id"], account, plaintext)}
    body.update(extra or {})
    r = req("POST", DEV + "/credentials/escrow", body, dev["credential"])
    if not r:
        return None
    applied = {"account": account, "counter": r["counter"], "ok": True}
    if account.startswith("bitlocker:"):
        applied["key_id"] = "{" + str(uuid.uuid4()).upper() + "}"
    req("POST", DEV + "/credentials/applied", applied, dev["credential"])
    return r["counter"]


def main():
    self_test()
    keys = req("GET", API + "/keys", None, TOKEN) or []
    vault = next((k for k in keys if k["role"] == "vault" and k["status"] == "active"), None)
    if not vault:
        raise SystemExit("no active vault key on this server")
    fleet = json.load(open(os.path.join(LAB, "fleet.json"), encoding="utf-8"))
    for host in ["FIN-LT-014", "ENG-WS-022", "SALES-LT-031", "HR-DT-008", "LOBBY-KIOSK-01"]:
        if host not in fleet:
            continue
        dev = fleet[host]
        vol = str(uuid.UUID(hashlib.sha256(host.encode()).hexdigest()[:32]))
        c = escrow(dev, f"bitlocker:{vol}", recovery_password(), vault, {"label": "C:"})
        # A key replaced after it was viewed, so the history has two versions.
        if host == "SALES-LT-031" and c:
            escrow(dev, f"bitlocker:{vol}", recovery_password(), vault, {"label": "C:"}, reason="viewed")
        if host == "ENG-WS-022":
            data = str(uuid.UUID(hashlib.sha256((host + "D").encode()).hexdigest()[:32]))
            escrow(dev, f"bitlocker:{data}", recovery_password(), vault, {"label": "D:"})
        escrow(dev, "builtin", admin_password(), vault)
        print("escrowed", host)
    for host in ["eng-build-03", "eng-lt-07", "web-rocky-01"]:
        if host in fleet:
            escrow(fleet[host], "builtin", admin_password(), vault)
            print("escrowed", host)


if __name__ == "__main__":
    sys.exit(main())
