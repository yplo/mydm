# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: CA key types, roots in device trust stores, 47-day server certificates and withdrawing
a CA (docs/WEB-ADMIN.md "Certificate authorities"), against the branch test server `lab.sh up cacert`
after an upgrade from 26.12.16.

    IMAGE=ghcr.io/yplo/mydm:26.12.16 sh server/deploy/lab.sh up cacert   # the release before: P-256
    python server/deploy/lab-ca-keytypes-test.py before
    python server/deploy/lab-ca-keytypes-test.py device windows <vm ip>   # enroll and sync (old server)
    sh server/deploy/lab.sh build cacert && sh server/deploy/lab.sh up cacert   # the upgrade
    python server/deploy/lab-ca-keytypes-test.py after
    python server/deploy/lab-ca-keytypes-test.py device windows|linux <vm ip>
    python server/deploy/lab-ca-keytypes-test.py withdraw
    python server/deploy/lab-ca-keytypes-test.py device windows|linux <vm ip> gone
    python server/deploy/lab-ca-keytypes-test.py android [gone|cycle]   # the emulator, after `after`

With LAB_TOPIC=roots (server/deploy/labs/roots.env, `lab.sh up roots`) the same phases check MyDM's
roots on every device (26.12.17): the roots come from the MyDM roots policy, which `after` checks
is on every group; put devices in a custom group, or none (`UPDATE devices SET device_group_id =
NULL` in the lab database), before `device`/`android`.

`device` runs a copy of the VM's installed agent with its own state directory, through an SSH
reverse tunnel to the lab's device port (as lab-win-default-policy-test.py does), enrolls it once,
syncs, and checks which of the server's roots in use are in the machine trust store (Windows
LocalMachine\\Root, Linux /usr/local/share/ca-certificates). With `gone` it checks that withdrawn
roots left the store again. `cleanup <os> <ip>` unenrolls the copy and removes its state.
Root keys are the lab's files in .lab-cacert (root-ca.json from lab-setup.sh, root-ca-rsa.json and
root-ca-next.json made here), used by the keytool in the container. Prints PASS / FAIL lines and a
total.
"""
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519").replace("\\", "/")
# The lab topic (server/deploy/labs/<topic>.env): cacert, or roots for MyDM's roots on every device.
TOPIC = os.environ.get("LAB_TOPIC", "cacert")
_conf = dict(l.strip().split("=", 1) for l in open(os.path.join(HERE, "labs", f"{TOPIC}.env"))
             if "=" in l and not l.startswith("#"))
LAB = os.path.join(ROOT, f".lab-{TOPIC}")
API = f"http://127.0.0.1:{_conf['API_PORT']}"
DEVICE_PORT = int(_conf.get("DEVICE_PORT", int(_conf["API_PORT"]) + 1))
TLS_PORT = int(_conf["TLS_PORT"])
NAME = f"mydm-lab-{TOPIC}"
OPENSSL = r"C:\Program Files\Git\usr\bin\openssl.exe"
STATE = os.path.join(LAB, "lab-state.json")
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
passed = failed = 0


def ok(cond, what):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what, flush=True)
    else:
        failed += 1
        print("FAIL:", what, flush=True)


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def state():
    return json.load(open(STATE)) if os.path.exists(STATE) else {}


def save(s):
    json.dump(s, open(STATE, "w"), indent=1)


def keytool(*args):
    """The keytool of the running container; files under /lab are .lab-<topic>."""
    tool = "/usr/local/bin/mdm-keytool"
    probe = subprocess.run(["wsl.exe", "-d", "podman-machine-default", "-u", "root", "--exec", "podman", "exec", NAME,
                            "test", "-x", "/target/debug/mdm-keytool"], capture_output=True)
    if probe.returncode == 0:
        tool = "/target/debug/mdm-keytool"
    r = subprocess.run(["wsl.exe", "-d", "podman-machine-default", "-u", "root", "--exec", "podman", "exec", NAME, tool,
                        *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"keytool {args[0]}: {r.stderr.strip()}")
    return r.stdout


def der(pem):
    body = "".join(l for l in pem.strip().splitlines() if not l.startswith("-----"))
    return base64.b64decode(body)


def openssl(*args, data=""):
    r = subprocess.run([OPENSSL, *args], input=data, capture_output=True, text=True, timeout=60)
    return r.stdout + r.stderr


def describe(pem):
    """(key, not before, not after, subject) of a PEM certificate, from openssl."""
    t = openssl("x509", "-noout", "-text", data=pem)
    key = "RSA " + re.search(r"Public-Key: \((\d+) bit", t).group(1) if "rsaEncryption" in t else \
        "ECDSA " + (re.search(r"NIST CURVE: (P-\d+)", t) or re.search(r"ASN1 OID: (\S+)", t)).group(1)
    nb = re.search(r"Not Before: (.*)", t).group(1).strip()
    na = re.search(r"Not After : (.*)", t).group(1).strip()
    subj = re.search(r"Subject: (.*)", t).group(1).strip()
    return key, nb, na, subj


def lifetime_days(pem):
    out = openssl("x509", "-noout", "-startdate", "-enddate", data=pem)
    s = re.search(r"notBefore=(.*)", out).group(1).strip()
    e = re.search(r"notAfter=(.*)", out).group(1).strip()
    fmt = "%b %d %H:%M:%S %Y %Z"
    return round((time.mktime(time.strptime(re.sub(r"\s+", " ", e), fmt)) -
                  time.mktime(time.strptime(re.sub(r"\s+", " ", s), fmt))) / 86400)


def chain(kind):
    """The certificate chain the TLS port sends a client that offers only `kind` (ecdsa or rsa)."""
    sigalgs = "ECDSA+SHA256:ECDSA+SHA384" if kind == "ecdsa" else "RSA-PSS+SHA256:RSA+SHA256:RSA-PSS+SHA384"
    out = openssl("s_client", "-connect", f"127.0.0.1:{TLS_PORT}", "-servername", "localhost", "-showcerts",
                  "-sigalgs", sigalgs, "-client_sigalgs", sigalgs)
    return re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S), out


def cas():
    return api("/pki")[1]["authorities"]


def in_use_roots():
    return [c for c in cas() if c["role"] == "root" and c["status"] in ("active", "next", "retiring")]


def sign(root_file, role, key_type):
    s, ca = api("/pki/intermediates", {"role": role, "key_type": key_type})
    if s != 201:
        raise SystemExit(f"new intermediate {role} {key_type}: {s} {ca}")
    open(os.path.join(LAB, f"{role}-{key_type}.csr"), "w").write(ca["csr_pem"])
    keytool("ca-sign-intermediate", "--key", f"/lab/{root_file}", "--csr", f"/lab/{role}-{key_type}.csr",
            "--out", f"/lab/{role}-{key_type}.pem")
    pem = open(os.path.join(LAB, f"{role}-{key_type}.pem")).read()
    s, v = api(f"/pki/intermediates/{ca['id']}/certificate", {"certificate_pem": pem})
    if s != 200:
        raise SystemExit(f"upload {role} {key_type}: {s} {v}")
    return v


def wait_chain(kind, want, what, tries=24):
    """Waits up to two minutes for the TLS port to send a chain that `want` accepts."""
    for _ in range(tries):
        c, raw = chain(kind)
        if c and want(c):
            return c
        time.sleep(5)
    return chain(kind)[0]


def check(name):
    s, u = api("/upgrade")
    return next((c for c in u.get("checks", []) if c["id"] == name), {})


def before():
    roots = in_use_roots()
    ok(len(roots) == 1, f"one root on the old server ({len(roots)})")
    key = describe(roots[0]["cert_pem"])[0]
    ok(key == "ECDSA P-256", f"the old root is ECDSA P-256 ({key})")
    c, _ = chain("ecdsa")
    ok(len(c) >= 2, f"the old server sends an ECDSA chain ({len(c)} certificates)")
    if c:
        print("   server certificate:", describe(c[0])[0], lifetime_days(c[0]), "days", flush=True)
    st = state()
    st["old_root"] = roots[0]["cert_sha256"]
    save(st)


def after():
    st = state()
    # The upgrade kept the root, the chain and the pin.
    roots = in_use_roots()
    ok(any(r["cert_sha256"] == st.get("old_root") for r in roots), "the P-256 root is still in use after the upgrade")
    ok(all(c.get("key_family") == "ecdsa" for c in cas()), "every existing CA became key family ecdsa")
    kt = check("ca_key_types")
    what = kt.get("what", "")
    ok(kt.get("state") == "needs_attention" and "P-256" in what and "RSA 4096 root" in what,
       f"upgrade check asks for P-384 and the RSA chain ({kt.get('state')}: {what[:160]})")

    # A P-384 server TLS intermediate under the P-256 root: the server issues a 47-day certificate.
    sign("root-ca.json", "server_tls", "ecdsa-p384")
    c = wait_chain("ecdsa", lambda c: len(c) > 1 and describe(c[1])[0] == "ECDSA P-384", "P-384 chain")
    ok(len(c) > 1 and describe(c[1])[0] == "ECDSA P-384", "ECDSA clients get the new P-384 intermediate within two minutes")
    if c:
        days = lifetime_days(c[0])
        ok(days == 47, f"the new server certificate lasts 47 days ({days})")
        ok("Authority Information Access" in openssl("x509", "-noout", "-text", data=c[0]), "it carries the issuer address")

    # The RSA chain: a new RSA 4096 root and its server TLS intermediate.
    if not os.path.exists(os.path.join(LAB, "root-ca-rsa.json")):
        keytool("ca-root-new", "--name", "MyDM Lab Root CA (RSA)", "--key-type", "rsa-4096", "--out", "/lab/root-ca-rsa.json")
    rsa_root = json.load(open(os.path.join(LAB, "root-ca-rsa.json")))
    s, v = api("/pki/roots", {"certificate_pem": rsa_root["certificate_pem"]})
    ok(s in (200, 201) and v.get("key_family") == "rsa" and v.get("status") == "active",
       f"RSA root registered and in use ({s} {v.get('key_family')} {v.get('status')})")
    s, v = api("/pki/intermediates", {"role": "device_identity", "key_type": "rsa-4096"})
    ok(s == 400, f"RSA refused for device_identity ({s})")
    sign("root-ca-rsa.json", "server_tls", "rsa-4096")
    c = wait_chain("rsa", lambda c: describe(c[0])[0].startswith("RSA"), "RSA chain")
    ok(bool(c) and describe(c[0])[0] == "RSA 4096", f"RSA-only clients get an RSA chain ({c and describe(c[0])[0]})")
    if c:
        ok(lifetime_days(c[0]) == 47, f"the RSA server certificate lasts 47 days ({lifetime_days(c[0])})")
        ok(len(c) > 1 and describe(c[1])[0] == "RSA 4096", "its intermediate is RSA 4096")
    c, _ = chain("ecdsa")
    ok(bool(c) and describe(c[0])[0].startswith("ECDSA"), f"ECDSA clients still get the ECDSA chain ({c and describe(c[0])[0]})")

    # The next ECDSA root, P-384, made from the P-256 one: announced, not switched to.
    if not os.path.exists(os.path.join(LAB, "root-ca-next.json")):
        keytool("ca-root-next", "--key", "/lab/root-ca.json", "--out", "/lab/root-ca-next.json")
    nxt = json.load(open(os.path.join(LAB, "root-ca-next.json")))
    ok(describe(nxt["certificate_pem"])[0] == "ECDSA P-384", "ca-root-next makes a P-384 root from a P-256 one")
    body = {"certificate_pem": nxt["certificate_pem"]}
    if nxt.get("cross_certificate_pem"):
        body["cross_certificate_pem"] = nxt["cross_certificate_pem"]
    s, v = api("/pki/roots", body)
    ok(s in (200, 201) and v.get("status") == "next", f"P-384 root registered as next ({s} {v.get('status')})")
    kt = check("ca_key_types")
    ok("P-256: make its successor" not in kt.get("what", "") and "RSA 4096 root" not in kt.get("what", ""),
       f"upgrade check now asks only for the P-256 intermediates ({kt.get('state')}: {kt.get('what', '')[:160]})")

    # The roots policy (before 26.12.17: the default policies) carries the three roots in use.
    roots = in_use_roots()
    want = sorted(r["cert_sha256"] for r in roots)
    ok(len(want) == 3, f"three roots in use: P-256 active, P-384 next, RSA active ({len(want)})")
    for platform in ("windows", "linux", "android"):
        got = []
        for _ in range(18):
            got = policy_roots(platform)
            if sorted(got) == want:
                break
            time.sleep(10)
        ok(sorted(got) == want, f"roots for {platform} carry the three roots ({len(got)})")
    if roots_policy():
        good, what = False, ""
        for _ in range(12):
            good, what = on_every_group()
            if good:
                break
            time.sleep(10)
        ok(good, f"the MyDM roots policy is on every group at priority -1000 (missing: {what})")
    st["roots_after"] = want
    save(st)


def roots_policy():
    """The built-in MyDM roots policy (26.12.17), else None (the server before it)."""
    return next((p for p in api("/policies")[1] if p.get("root_policy")), None)


def policy_roots(platform):
    """SHA-256s of the roots that the newest version of the MyDM roots policy (or, on the server
    before it, the platform's default policy) puts in the platform's trust stores."""
    pols = api("/policies")[1]
    pol = next((p for p in pols if p.get("root_policy")), None) or \
        next((p for p in pols if p.get("default_platform") == platform), None)
    if not pol or not pol.get("latest_version"):
        return []
    s, v = api(f"/policies/{pol['id']}/versions/{pol['latest_version']}")
    found = []
    for item in (v.get("policy") or {}).get("settings", []) if s == 200 else []:
        if item.get("platforms") and platform not in item["platforms"]:
            continue
        val = item.get("value") or {}
        if item.get("type") == "desktop.ca_certificates@1":
            found += [hashlib.sha256(base64.b64decode(c["x509"])).hexdigest() for c in val.get("certificates", [])]
        elif item.get("type") == "android.ca_certificate@1" and val.get("X509"):
            found.append(hashlib.sha256(base64.b64decode(val["X509"])).hexdigest())
    return found


def on_every_group():
    """Whether every group assigns the roots policy's latest version at priority -1000."""
    pol = roots_policy()
    if not pol:
        return False, "no roots policy"
    missing = []
    for g in api("/device-groups")[1]:
        g = g if isinstance(g, dict) else {}
        a = api(f"/device-groups/{g['id']}/policies")[1].get("assignments", [])
        if not any(x["policy_id"] == pol["id"] and x["version"] == pol["latest_version"] and x["priority"] == -1000 for x in a):
            missing.append(g.get("name"))
    return not missing, ", ".join(missing) or "all groups"


def withdraw():
    st = state()
    by = cas()
    # The ECDSA intermediates in use are never withdrawn.
    di = next(c for c in by if c["role"] == "device_identity" and c["status"] == "active")
    s, v = api(f"/pki/intermediates/{di['id']}/withdraw", {})
    ok(s == 409, f"withdrawing the device_identity intermediate in use is refused ({s})")
    # The P-256 server TLS intermediate was replaced: revoke it as leaked (no device holds its certificates).
    old = next((c for c in by if c["role"] == "server_tls" and c["status"] == "retired" and c.get("key_family") == "ecdsa"), None)
    ok(old is not None, "the replaced P-256 server TLS intermediate is retired")
    if old:
        s, v = api(f"/pki/intermediates/{old['id']}/withdraw", {"compromised": True})
        ok(s == 200 and v.get("status") == "revoked", f"revoked as leaked ({s} {v.get('status') if isinstance(v, dict) else v})")
    # The RSA chain: root refused while its intermediate is in use, then intermediate, then root.
    rsa_root = next(c for c in cas() if c["role"] == "root" and c.get("key_family") == "rsa" and c["status"] == "active")
    s, v = api(f"/pki/roots/{rsa_root['id']}/retire", {})
    ok(s == 409 and "server_tls" in json.dumps(v), f"RSA root refused while it signs server_tls ({s})")
    rsa_tls = next(c for c in cas() if c["role"] == "server_tls" and c.get("key_family") == "rsa" and c["status"] == "active")
    s, v = api(f"/pki/intermediates/{rsa_tls['id']}/withdraw", {})
    ok(s == 200 and v.get("status") == "retired", f"RSA server CA withdrawn ({s})")
    gone = False
    for _ in range(24):
        c, raw = chain("rsa")
        if not c or not describe(c[0])[0].startswith("RSA"):
            gone = True
            break
        time.sleep(5)
    ok(gone, "RSA-only clients get no RSA chain within two minutes")
    c, _ = chain("ecdsa")
    ok(bool(c) and describe(c[0])[0].startswith("ECDSA"), "ECDSA clients are unaffected")
    s, v = api(f"/pki/roots/{rsa_root['id']}/retire", {})
    ok(s == 200 and v.get("status") == "retired", f"RSA root withdrawn ({s})")
    want = sorted(r["cert_sha256"] for r in in_use_roots())
    ok(len(want) == 2 and rsa_root["cert_sha256"] not in want, f"two roots left in use ({len(want)})")
    for platform in ("windows", "linux", "android"):
        got = []
        for _ in range(18):
            got = policy_roots(platform)
            if sorted(got) == want:
                break
            time.sleep(10)
        ok(sorted(got) == want, f"roots for {platform} dropped the RSA root ({len(got)})")
    st["withdrawn"] = [rsa_root["cert_sha256"]]
    st["roots_withdrawn"] = want
    save(st)


SSH_EXE = r"C:\Program Files\Git\usr\bin\ssh.exe" if os.name == "nt" else "ssh"


def ssh(ip):
    return [SSH_EXE, "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
            "-o", "LogLevel=ERROR", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", f"lab@{ip}"]


def device(os_name, ip, mode="present"):
    st = state()
    run = lambda cmd, t=900: (lambda r: (r.stdout + r.stderr).strip())(
        subprocess.run(ssh(ip) + [cmd], capture_output=True, text=True, timeout=t))
    tunnel = subprocess.Popen(ssh(ip)[:-1] + ["-N", "-R", f"{DEVICE_PORT}:127.0.0.1:{DEVICE_PORT}", f"lab@{ip}"])
    try:
        time.sleep(3)
        if os_name == "windows":
            d = rf"C:\ProgramData\MDM-{TOPIC}"
            a = rf'& "{d}\mydm-agent.exe" --dir "{d}"'
            run(f'New-Item -ItemType Directory -Force "{d}" | Out-Null; if (-not (Test-Path "{d}\\mydm-agent.exe")) '
                f'{{ Copy-Item (Get-ChildItem "C:\\Program Files*\\MyDM\\mydm-agent.exe" | Select-Object -First 1).FullName "{d}\\mydm-agent.exe" }}')
            enrolled = "yes" in run(f'if (Test-Path "{d}\\lab-enrolled") {{ "yes" }} else {{ "no" }}')
            enroll = lambda tok: run(f"{a} enroll --server http://127.0.0.1:{DEVICE_PORT} --token {tok} --allow-http 2>&1 | Select-Object -Last 2; "
                                     f'if ($LASTEXITCODE -eq 0) {{ New-Item "{d}\\lab-enrolled" | Out-Null }}')
            sync = lambda: run(f'{a} sync *> "{d}\\sync.log"; "rc=$LASTEXITCODE"; Get-Content "{d}\\sync.log" | Select-Object -Last 15')
            store = lambda: run("(Get-ChildItem Cert:\\LocalMachine\\Root).Thumbprint -join ' '").lower().split()
        else:
            d = f"/var/lib/mdm-{TOPIC}"
            a = f"sudo /usr/bin/mydm-agent --dir {d}"
            run(f"sudo mkdir -p {d}")
            enrolled = "yes" in run(f"sudo test -e {d}/lab-enrolled && echo yes || echo no")
            enroll = lambda tok: run(f"umask 077; printf '%s\\n' {tok} | sudo tee {d}/token >/dev/null; "
                                     f"{a} enroll --server http://127.0.0.1:{DEVICE_PORT} --token-file {d}/token --allow-http 2>&1 | tail -2 "
                                     f"&& sudo touch {d}/lab-enrolled; sudo rm -f {d}/token")
            sync = lambda: run(f"{a} sync > /tmp/cacert-sync.log 2>&1; echo rc=$?; tail -15 /tmp/cacert-sync.log")
            store = lambda: run("for f in /usr/local/share/ca-certificates/*.crt; do sudo openssl x509 -in $f -outform DER | sha1sum; done").lower().split()
        print("   agent:", run(f"{a} --version"), flush=True)
        if not enrolled:
            s, t = api("/enrollment-tokens", {"platform": os_name})
            print("  ", enroll(t["token"]), flush=True)
        out = sync()
        print("  ", out.replace("\n", "\n   "), flush=True)
        ok("rc=0" in out, f"{os_name}: sync succeeded")
        have = set(store())
        roots = {c["cert_sha256"]: c for c in cas() if c["role"] == "root"}
        sha1 = lambda sha256: hashlib.sha1(der(roots[sha256]["cert_pem"])).hexdigest()
        want = st.get("roots_withdrawn") if mode == "gone" else st.get("roots_after")
        if want:
            for r in want:
                ok(sha1(r) in have, f"{os_name}: root {describe(roots[r]['cert_pem'])[0]} {r[:12]} in the trust store")
        for r in st.get("withdrawn", []) if mode == "gone" else []:
            ok(sha1(r) not in have, f"{os_name}: withdrawn root {r[:12]} left the trust store")
        if not want:
            print("   (no roots expected yet: the old server)", flush=True)
    finally:
        tunnel.terminate()


ADB = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk", "platform-tools", "adb.exe")
APK = os.environ.get("APK", os.path.expanduser(r"~\.cache\mydm-android-build\app\outputs\apk\offline\debug\mydm-agent-offline-debug.apk"))
PKG = "net.yplo.mydm.agent"


def android(mode="present"):
    """The emulator (adb, rooted image): installs the agent as device owner, enrolls it once into
    Android (default), syncs, and checks the roots' settings in the newest report and the user CA
    store (/data/misc/user/0/cacerts-added). `cycle` registers one more RSA root, checks that it
    arrives, retires it and checks that it leaves again."""
    st = state()
    adb = lambda *a, t=120: (lambda r: (r.stdout + r.stderr).strip())(
        subprocess.run([ADB, *a], capture_output=True, text=True, timeout=t))
    adb("root")
    time.sleep(3)
    adb("wait-for-device")
    if PKG not in adb("shell", "pm", "list", "packages", PKG):
        print("  ", adb("install", "-r", APK, t=300), flush=True)
    if PKG not in adb("shell", "dpm", "list-owners"):
        print("  ", adb("shell", "dpm", "set-device-owner", f"{PKG}/.AdminReceiver"), flush=True)
    if not st.get("android_device"):
        before_ids = {d["id"] for d in api("/devices")[1]["items"] if d.get("platform") == "android"}
        s, t = api("/enrollment-tokens", {"platform": "android"})
        adb("shell", "am", "start", "-n", f"{PKG}/.provisioning.AdbEnrollActivity",
            "--es", "server_url", f"http://10.0.2.2:{DEVICE_PORT}", "--es", "enroll_token", t["token"])
        for _ in range(30):
            new = [d for d in api("/devices")[1]["items"] if d.get("platform") == "android" and d["id"] not in before_ids]
            if new:
                st["android_device"] = new[0]["id"]
                save(st)
                break
            time.sleep(4)
    dev = st.get("android_device")
    ok(bool(dev), "android: enrolled")
    if not dev:
        return
    store_dir = "/data/misc/user/0/cacerts-added"

    def store():
        shas = set()
        for f in adb("shell", "ls", store_dir).split():
            raw = subprocess.run([ADB, "exec-out", "cat", f"{store_dir}/{f}"], capture_output=True, timeout=60).stdout
            shas.add(hashlib.sha256(der(raw.decode()) if b"BEGIN CERTIFICATE" in raw else raw).hexdigest())
        return shas

    def check(want, gone, label):
        for i in range(40):
            if i % 5 == 0:
                adb("shell", "am", "broadcast", "-n", f"{PKG}/.sync.SyncNowReceiver")
            have = store()
            if want <= have and not (gone & have):
                break
            time.sleep(3)
        have = store()
        roots = {c["cert_sha256"]: c for c in cas() if c["role"] == "root"}
        print(f"   {label}: user CA store has {len(have)} certificates", flush=True)
        rep = json.dumps(api(f"/devices/{dev}/reports?limit=1")[1], separators=(",", ":"))
        for r in sorted(want):
            ok(r in have, f"android: root {describe(roots[r]['cert_pem'])[0]} {r[:12]} in the user CA store")
            ok(re.search(r'"id":"default-mydm-root-%s"[^{}]*"state":"(applied|compliant)"|"state":"(applied|compliant)"[^{}]*"id":"default-mydm-root-%s"'
                         % (r[:16], r[:16]), rep) is not None, f"android: root {r[:12]} setting reported applied")
        for r in sorted(gone):
            ok(r not in have, f"android: withdrawn root {r[:12]} left the user CA store")

    in_use = {c["cert_sha256"] for c in in_use_roots()}
    if mode == "cycle":
        f = "root-ca-rsa-android.json"
        if not os.path.exists(os.path.join(LAB, f)):
            keytool("ca-root-new", "--name", "MyDM Lab Root CA (RSA, Android)", "--key-type", "rsa-4096", "--out", f"/lab/{f}")
        s, v = api("/pki/roots", {"certificate_pem": json.load(open(os.path.join(LAB, f)))["certificate_pem"]})
        ok(s in (200, 201), f"android: one more RSA root registered ({s})")
        extra = v["cert_sha256"]
        check(in_use | {extra}, set(), "added")
        s, v = api(f"/pki/roots/{v['id']}/retire", {})
        ok(s == 200, f"android: the extra root retired ({s})")
        check(in_use, {extra}, "retired")
    else:
        check(in_use, set(st.get("withdrawn", [])) if mode == "gone" else set(), mode)


def cleanup(os_name, ip):
    run = lambda cmd: subprocess.run(ssh(ip) + [cmd], capture_output=True, text=True, timeout=600)
    tunnel = subprocess.Popen(ssh(ip)[:-1] + ["-N", "-R", f"{DEVICE_PORT}:127.0.0.1:{DEVICE_PORT}", f"lab@{ip}"])
    try:
        time.sleep(3)
        if os_name == "windows":
            d = rf"C:\ProgramData\MDM-{TOPIC}"
            run(rf'& "{d}\mydm-agent.exe" --dir "{d}" unenroll 2>&1 | Out-Null; Remove-Item -Recurse -Force "{d}" -ErrorAction SilentlyContinue')
        else:
            run(f"sudo /usr/bin/mydm-agent --dir /var/lib/mdm-{TOPIC} unenroll >/dev/null 2>&1; sudo rm -rf /var/lib/mdm-{TOPIC}")
    finally:
        tunnel.terminate()


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "before":
        before()
    elif cmd == "after":
        after()
    elif cmd == "withdraw":
        withdraw()
    elif cmd == "android":
        android(sys.argv[2] if len(sys.argv) > 2 else "present")
    elif cmd == "device":
        device(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else "present")
    elif cmd == "cleanup":
        cleanup(sys.argv[2], sys.argv[3])
    print(f"{passed} passed, {failed} failed", flush=True)
    sys.exit(1 if failed else 0)
