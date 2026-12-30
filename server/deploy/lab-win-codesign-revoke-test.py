# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: a revoked code-signing CA leaves the certificate stores of a Windows device
(docs/design/code-signing.md), against the branch test server of `lab.sh up codesign`.

    python server/deploy/lab-win-codesign-revoke-test.py <vm ip> <mdm-agent.exe> <unsigned.exe> <other unsigned.exe>

Uploads the first program, which MyDM signs, and enrolls a second agent copy (own state folder and
pipe) that puts the root, the code-signing CA and its publisher into the Windows stores. Then the CA
is replaced: both CAs are trusted side by side. Then the old one is revoked as compromised: its
certificate and its publisher's are gone from the stores, the new ones stay, and the first program
uploaded again gets a new signature that Windows takes. What Windows says about the copy the old CA
signed is printed, not judged: such a file brings its CA's certificate along and the root stays
trusted. LAB_KEY: the SSH key of the VM, when this worktree isn't beside the main checkout. Prints PASS / FAIL lines and a total, and always unenrolls and removes the agent copy.
"""
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.environ.get("LAB_KEY") or os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-codesign")
API = "http://127.0.0.1:20340"
DEV = "http://127.0.0.1:20341"
DIR = r"C:\ProgramData\MDM-csrevoke"
BIN = r"C:\Program Files\MDM-csrevoke"
PIPE = r"\\.\pipe\MyDM.Agent.CsRevoke"
GROUP = "codesign revoke"

CONTAINER = "mydm-lab-codesign"
KEYTOOL = "/usr/local/bin/mdm-keytool" if os.environ.get("IMAGE") else "/target/debug/mdm-keytool"
WSL = os.environ.get("MYDM_WSL", "podman-machine-default")

ip, agent_exe, first, second = sys.argv[1:5]
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
SSH = ["ssh", *OPTS, "-o", "ServerAliveInterval=15", f"lab@{ip}"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what, flush=True)
    else:
        failed += 1
        print("FAIL:", what, flush=True)
    return bool(cond)


def vm(cmd, timeout=1200):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")
    return r.stdout.strip() or r.stderr.strip()


def scp(src, dst):
    subprocess.run(["scp", "-q", *OPTS, src, dst], check=True)


def call(url, body=None, method=None, ctype="application/json", raw=False, headers=None):
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    h = {"Authorization": f"Bearer {admin}", "Content-Type": ctype, **(headers or {})}
    req = urllib.request.Request(url, method=method or ("POST" if body is not None else "GET"), data=data, headers=h)
    with urllib.request.urlopen(req, timeout=300) as r:
        b = r.read()
        return b if raw else json.loads(b or b"null")


def api(path, body=None, method=None, **kw):
    return call(API + "/api/v1" + path, body, method, **kw)


def agent(args):
    pipe = PIPE.replace("\\", "\\\\")
    return vm(f"$env:MDM_AGENT_SOCKET='{pipe}'; & '{BIN}\\mdm-agent.exe' --dir '{DIR}' {args} 2>&1 | Out-String")


def sig(path):
    """Status, signer subject and time stamper subject of a file on the VM."""
    out = vm(f"$s = Get-AuthenticodeSignature -LiteralPath '{path}'; "
             "[string]$s.Status + '|' + [string]$s.SignerCertificate.Subject + '|' + [string]$s.TimeStamperCertificate.Subject + '|' + $s.StatusMessage")
    return (out.split("|") + ["", "", "", ""])[:4]


def signing():
    """What devices are to trust for the CA in use: the root, the CA and its publisher, by store."""
    root = open(os.path.join(LAB, "ca_sha256.txt")).read().strip().lower()
    ca = [c for c in walk(api("/pki")) if c.get("role") == "code_signing" and c.get("status") == "active"][0]
    pub = [c for c in api("/code-signing")["certificates"] if c["purpose"] == "code_signing" and c["status"] == "active"][0]
    return ca["id"], {f"Root:{root}", f"CA:{ca['cert_sha256'].lower()}", f"TrustedPublisher:{pub['sha256'].lower()}"}


def walk(v):
    if isinstance(v, dict):
        yield v
        for x in v.values():
            yield from walk(x)
    elif isinstance(v, list):
        for x in v:
            yield from walk(x)


def stores():
    """Every certificate the three stores hold, as `<store>:<SHA-256>`."""
    out = vm("foreach ($s in 'Root','CA','TrustedPublisher') { Get-ChildItem Cert:\\LocalMachine\\$s | ForEach-Object { "
             "$s + ':' + [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($_.RawData)).Replace('-','').ToLower() } }")
    return {line.strip() for line in out.splitlines()}


def added(want):
    """Sync until the stores hold exactly `want` beyond what the VM had before (5 minutes at most)."""
    end = time.time() + 300
    while True:
        agent("sync")
        have = stores() - BEFORE
        if have == want or time.time() > end:
            return have
        time.sleep(15)


def upload(path):
    with open(path, "rb") as f:
        r = api("/apps/desktop?scope=machine", f.read(), ctype="application/octet-stream", headers={"X-Filename": os.path.basename(path)})
    return r["signature"]


def to_vm(sha, name):
    found = [os.path.join(d, f) for d, _, fs in os.walk(os.path.join(LAB, "content")) for f in fs if f.startswith(sha)]
    local = os.path.join(LAB, name)
    with open(found[0], "rb") as a, open(local, "wb") as b:
        b.write(a.read())
    scp(local, f"lab@{ip}:C:/Users/lab/cs/{name}")
    return f"C:\\Users\\lab\\cs\\{name}"


def new_ca():
    """The offline ceremony for the next code-signing CA, with the lab's root."""
    ca = api("/pki/intermediates", {"role": "code_signing"})
    with open(os.path.join(LAB, "next.csr"), "w", newline="\n") as f:
        f.write(ca["csr_pem"])
    subprocess.run(["wsl.exe", "-d", WSL, "-u", "root", "--exec", "podman", "exec", CONTAINER, KEYTOOL, "ca-sign-intermediate",
                    "--key", "/lab/root-ca.json", "--csr", "/lab/next.csr", "--out", "/lab/next.pem"], check=True, capture_output=True)
    with open(os.path.join(LAB, "next.pem")) as f:
        api(f"/pki/intermediates/{ca['id']}/certificate", {"certificate_pem": f.read()})


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "20341:127.0.0.1:20341", f"lab@{ip}"])
dev = None
BEFORE = set()
try:
    time.sleep(3)
    BEFORE = stores()
    if not ok(len(BEFORE) > 5, f"the VM's stores are read ({len(BEFORE)} certificates)"):
        raise SystemExit
    old_copy = upload(first)
    ok(old_copy["status"] == "signed", "the first program is signed")
    old_id, OLD = signing()
    group = api("/device-groups", {"name": GROUP})

    vm(f'New-Item -ItemType Directory -Force "{DIR}","{BIN}","C:/Users/lab/cs" | Out-Null')
    scp(agent_exe, f"lab@{ip}:C:/Users/lab/cs/mdm-agent.exe")
    vm(f'Copy-Item C:/Users/lab/cs/mdm-agent.exe "{BIN}/mdm-agent.exe" -Force')
    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group["id"]})["token"]
    pipe = PIPE.replace("\\", "\\\\")
    out = subprocess.run(SSH + [f'$env:MDM_AGENT_SOCKET="{pipe}"; $t = [Console]::In.ReadLine(); Set-Content -LiteralPath "{DIR}/t.txt" -Value $t -NoNewline; '
                                f'& "{BIN}\\mdm-agent.exe" --dir "{DIR}" enroll --server {DEV} --token-file "{DIR}/t.txt" --allow-http 2>&1 | Select-Object -Last 2; '
                                f'Remove-Item "{DIR}/t.txt"'], input=token + "\n", capture_output=True, text=True, timeout=300)
    print("  ", out.stdout.strip()[-300:], flush=True)
    dev = next((d["id"] for d in api(f"/devices?device_group_id={group['id']}")["items"] if d.get("status") == "active"), None)
    if not ok(dev, "the agent copy enrolled"):
        raise SystemExit
    ok(added(OLD) == OLD, "root, CA and publisher are in the Windows stores")
    path = to_vm(old_copy["sha256"], "old.exe")
    ok(sig(path)[0] == "Valid", "Windows takes the signature")

    new_ca()
    ok(upload(second)["status"] == "signed", "the second program is signed")
    new_id, NEW = signing()
    ok(new_id != old_id and len(NEW - OLD) == 2, "by a new CA and publisher")
    ok(added(OLD | NEW) == OLD | NEW, "both CAs and publishers are trusted side by side")

    r = api(f"/pki/intermediates/{old_id}/withdraw", {"compromised": True})
    ok(r["status"] == "revoked", "the old CA is revoked as compromised")
    have = added(NEW)
    ok(not have & (OLD - NEW), "the old CA and its publisher are gone from the Windows stores")
    ok(have == NEW, "the root, the new CA and its publisher stay")
    again = upload(first)
    ok(again["sha256"] != old_copy["sha256"], "the first program uploaded again gets a new signature")
    ok(sig(to_vm(again["sha256"], "new.exe"))[0] == "Valid", "which Windows takes")
    print("   the copy the revoked CA signed, on this PC:", sig(path), flush=True)
finally:
    try:
        if dev:
            # keep_agent: this copy must never run the self-removal (it would remove the VM's own agent).
            api(f"/devices/{dev}/commands", {"type": "unenroll", "params": {"keep_agent": True}})
            print("   unenroll:", agent("sync")[-200:], flush=True)
            ok(stores() == BEFORE, "unenrolling leaves the stores as they were")
        vm(f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{BIN}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}")
        vm(f'Remove-Item -Recurse -Force "{DIR}","{BIN}","C:/Users/lab/cs" -ErrorAction SilentlyContinue')
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
