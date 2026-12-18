# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: MyDM's roots in the FreeBSD trust store (desktop.ca_certificates@1 through certctl),
from the built-in default policy, against the branch test server `lab.sh up freebsdca`.

    sh server/deploy/lab.sh build freebsdca && sh server/deploy/lab.sh up freebsdca
    python server/deploy/lab-freebsd-ca-test.py <vm ip> <mydm-agent-<v>-freebsd-x86_64.pkg> <version>

Adds an RSA 4096 root beside the lab's ECDSA one, waits for the MyDM roots policy to carry
both (the built-in MyDM roots policy, on every group), enrolls the VM with a one-liner that names no group (so it joins "FreeBSD (default)"), and
checks: one file per root in /usr/local/share/certs, their hashed links in /etc/ssl/certs after
`certctl rehash` (and the bundle /etc/ssl/cert.pem on FreeBSD 15), that OpenSSL and fetch(1) trust
the server's HTTPS port with the system defaults (and didn't before), drift (a file deleted by hand
comes back), and unenroll, whose undo takes them out again (the MyDM roots policy can't be edited).
Prints PASS / FAIL lines and a total.
"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
KEY = os.path.join(ROOT, ".lab", "vm_ed25519")
if not os.path.exists(KEY):  # a worktree: the key is in the main checkout
    KEY = os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519")
TOPIC = "freebsdca"
LAB = os.path.join(ROOT, f".lab-{TOPIC}")
NAME = f"mydm-lab-{TOPIC}"
API_PORT, DEVICE_PORT, TLS_PORT = 21340, 21341, 21343
API = f"http://127.0.0.1:{API_PORT}"
ROOTS_ID = "default-mydm-roots"
DIR = "/usr/local/share/certs"

ip, pkgfile, version = sys.argv[1], sys.argv[2], sys.argv[3]
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
        "-o", "LogLevel=ERROR", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
SSH = ["ssh"] + OPTS + [f"lab@{ip}"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what, flush=True)
    else:
        failed += 1
        print("FAIL:", what, flush=True)


def vm(cmd, timeout=900, stdin=None):
    # Bytes, not text: on Windows a text pipe would turn "\n" into "\r\n", and sh then sees "\r".
    r = subprocess.run(SSH + [cmd], capture_output=True, timeout=timeout,
                       input=stdin.encode() if stdin is not None else None)
    out, err = r.stdout.decode(errors="replace").strip(), r.stderr.decode(errors="replace").strip()
    return out or err


def api(path, body=None, method=None, raw=None, ctype="application/json"):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if data is not None else "GET"),
                                 data=data, headers={"Authorization": f"Bearer {admin}", "Content-Type": ctype})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        print("  API", req.get_method(), path, e.code, e.read()[:500], flush=True)
        raise


def keytool(*args):
    """mdm-keytool inside the lab server's container, where .lab-freebsdca is /lab."""
    r = subprocess.run(["wsl.exe", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--exec",
                        "podman", "exec", NAME, "/target/debug/mdm-keytool", *args], capture_output=True, text=True)
    if r.returncode:
        print("   keytool:", r.stderr.strip()[-400:], flush=True)
    return r.returncode == 0


def sync():
    return vm("sudo mydm-agent sync 2>&1 | tail -40")


def in_use_roots():
    return [c for c in api("/pki")["authorities"]
            if c["role"] == "root" and c["status"] in ("active", "next", "retiring")]


def default_policy():
    """The built-in MyDM roots policy, which carries the roots for every group."""
    return next(p for p in api("/policies") if p["name"] == "MyDM roots")


def latest_settings(pol):
    return api(f"/policies/{pol['id']}/versions/{pol['latest_version']}")["policy"]["settings"]


def root_shas(settings):
    """SHA-256 (hex) of each certificate in the default policy's root setting."""
    s = next((x for x in settings if x.get("id") == ROOTS_ID), None)
    if not s:
        return set()
    return {hashlib.sha256(base64.b64decode(c["x509"])).hexdigest() for c in s["value"]["certificates"]}


def device_root_shas():
    """SHA-256 of the MyDM certificates in the local trust folder."""
    out = vm(f"for f in {DIR}/mydm-*; do [ -f \"$f\" ] && openssl x509 -in \"$f\" -noout -fingerprint -sha256; done")
    return {ln.split("=", 1)[1].replace(":", "").lower() for ln in out.splitlines() if "=" in ln}


HASHES = set()


def linked():
    """SHA-256 of the certificates behind the roots' hashed links in /etc/ssl/certs (the subject
    hashes are noted while the roots' files are there, so a check after removal still looks)."""
    HASHES.update(vm(f"for f in {DIR}/mydm-*; do [ -f \"$f\" ] && openssl x509 -in \"$f\" -noout -hash; done").split())
    out = vm("for h in " + " ".join(sorted(HASHES)) + "; do for l in /etc/ssl/certs/$h.*; do "
             "[ -e \"$l\" ] && openssl x509 -in \"$l\" -noout -fingerprint -sha256; done; done") if HASHES else ""
    return {ln.split("=", 1)[1].replace(":", "").lower() for ln in out.splitlines() if "=" in ln}


def tls_verify():
    """OpenSSL's verify result for the server's HTTPS port with the system's default trust (0 = trusted)."""
    out = vm(f"openssl s_client -connect 127.0.0.1:{TLS_PORT} -servername localhost </dev/null 2>&1 | grep 'Verify return code'")
    return out.strip()


def fetch_ok():
    out = vm(f"fetch -q -o /dev/null https://127.0.0.1:{TLS_PORT}/ 2>&1; echo rc=$?")
    return "certificate verify failed" not in out and "SSL" not in out, out[-200:]


major = int((vm("freebsd-version -u") or "0").split(".")[0] or 0)
print(f"  FreeBSD {vm('freebsd-version -u')}", flush=True)

# A clean start.
vm("sudo service mydm_agent onestop >/dev/null 2>&1; sudo pkg delete -y mydm-agent >/dev/null 2>&1; "
   "sudo rm -rf /var/db/mydm /var/log/mydm /usr/local/etc/rc.d/mydm_agent; sudo sysrc -x mydm_agent_enable >/dev/null 2>&1; "
   f"sudo rm -f {DIR}/mydm-*; sudo certctl rehash; true")
etc_before = vm("ls /usr/local/etc/ssl/certs 2>/dev/null | sort")

# Both key families: the lab made an ECDSA root, add an RSA 4096 one.
if not any(c.get("key_family") == "rsa" for c in in_use_roots()):
    if not os.path.exists(os.path.join(LAB, "root-ca-rsa.json")):
        keytool("ca-root-new", "--name", "MyDM Lab Root CA (RSA)", "--key-type", "rsa-4096", "--out", "/lab/root-ca-rsa.json")
    api("/pki/roots", {"certificate_pem": json.load(open(os.path.join(LAB, "root-ca-rsa.json")))["certificate_pem"]})
roots = in_use_roots()
want = {c["cert_sha256"].lower() for c in roots}
ok({c.get("key_family") for c in roots} >= {"ecdsa", "rsa"}, f"the server has an ECDSA and an RSA root in use ({len(roots)})")

# The FreeBSD default policy follows the roots by itself.
pol, got = default_policy(), set()
for _ in range(24):
    pol = default_policy()
    got = root_shas(latest_settings(pol))
    if got == want:
        break
    time.sleep(5)
ok(got == want, f"the MyDM roots policy carries every root in use (version {pol['latest_version']})")
s = next((x for x in latest_settings(pol) if x.get("id") == ROOTS_ID), {})
ok(s.get("type") == "desktop.ca_certificates@1" and "freebsd" in (s.get("platforms") or []), "as desktop.ca_certificates@1 for FreeBSD too")
group = next(g for g in api("/device-groups") if g["name"] == "FreeBSD (default)")

# The agent package as the current FreeBSD release, and a one-liner that names no group.
rel = api(f"/agent-releases/desktop?package=pkg&arch=x86_64&version={version}", raw=open(pkgfile, "rb").read(),
          ctype="application/octet-stream")
ok(rel.get("platform") == "freebsd", f"agent package registered as pkg-x86_64 {version}")
cmd = api("/enrollment/one-liners", {"platform": "freebsd"})["commands"].get("freebsd_sh", "")

tunnel = subprocess.Popen(["ssh"] + OPTS + ["-N", "-R", f"{DEVICE_PORT}:127.0.0.1:{DEVICE_PORT}",
                                            "-R", f"{TLS_PORT}:127.0.0.1:{TLS_PORT}", f"lab@{ip}"])
try:
    time.sleep(3)
    before = tls_verify()
    ok(before != "" and "Verify return code: 0" not in before, f"before: the system doesn't trust the server ({before})")

    secret = cmd.split("printf '%s\\n' ", 1)[1].split(" ", 1)[0] if "printf '%s\\n' " in cmd else "\0"
    out = vm("sudo sh -s 2>&1", stdin=cmd + "\n", timeout=600)
    print("  ", out.replace(secret, "<token>").replace("\n", "\n   ")[-1500:], flush=True)
    if "mydm: enrolled" not in out:
        sys.exit("the one-line install failed; stopping here")
    st = vm("sudo mydm-agent status 2>&1")
    dev = next((ln.split(":", 1)[1].strip() for ln in st.splitlines() if ln.startswith("device:")), "")
    d = api(f"/devices/{dev}")
    ok(group["id"] in json.dumps(d), "enrolled without a group: the device joined FreeBSD (default)")

    out = sync()
    out = sync()
    print("  ", "\n   ".join(ln for ln in out.splitlines() if "ca_certificates" in ln or "fail" in ln.lower()), flush=True)
    ok(device_root_shas() == want, f"one file per root in {DIR}")
    ok(vm(f"ls {DIR}/mydm-{ROOTS_ID}-*.crt | wc -l").strip() == str(len(want)), "named mydm-default-mydm-roots-<sha>.crt")
    ok(linked() >= want, "certctl rehash: each root has its hashed link in /etc/ssl/certs")
    if major >= 15:
        bundle = vm("openssl crl2pkcs7 -nocrl -certfile /etc/ssl/cert.pem | openssl pkcs7 -print_certs -noout | grep -c '^subject=.*MyDM Lab Root CA'")
        ok(bundle.strip() == str(len(want)), f"FreeBSD 15: both roots in the bundle /etc/ssl/cert.pem ({bundle})")
    ok(vm("ls /usr/local/etc/ssl/certs 2>/dev/null | sort") == etc_before, "nothing written to /usr/local/etc/ssl/certs")
    after = tls_verify()
    ok("Verify return code: 0" in after, f"OpenSSL trusts the server with the system defaults ({after})")
    f_ok, f_out = fetch_ok()
    ok(f_ok, f"fetch(1) trusts the server ({f_out})")
    names = vm("certctl list 2>/dev/null")
    ok(names.count("MyDM Lab Root CA") >= len(want), "certctl list shows both roots")

    # Drift: a root deleted by hand comes back at the next sync.
    vm(f"sudo sh -c 'rm -f $(ls {DIR}/mydm-*.crt | head -1) && certctl rehash'")
    ok(len(device_root_shas()) == len(want) - 1, "drift: one root deleted by hand")
    sync()
    ok(device_root_shas() == want and linked() >= want, "drift: put back and rehashed")

    # Unenroll: the agent's undo takes the roots out of the trust store.
    api(f"/devices/{dev}/commands", {"type": "unenroll"})
    sync()
    gone = False
    for _ in range(30):
        if vm("pkg info -e mydm-agent && echo yes || echo no") == "no":
            gone = True
            break
        time.sleep(5)
    ok(gone, "unenroll: the agent removed its own package")
    ok(device_root_shas() == set() and not (linked() & want), "unenroll: the roots left the trust store")
finally:
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed", flush=True)
