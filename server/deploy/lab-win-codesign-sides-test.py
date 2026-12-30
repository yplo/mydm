# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: ECDSA and RSA code signatures side by side on a Windows VM, and leaving either one
(docs/design/rsa-code-signing.md), against the branch test server of `lab.sh up rsasign`.

    python server/deploy/lab-win-codesign-sides-test.py <vm ip> <unsigned.msi>
    python server/deploy/lab-win-codesign-sides-test.py <vm ip> --signatures-only

The first form makes a throwaway RSA root and its code-signing CA, signs the installer with both
sides, enrolls a second agent copy (own state folder and pipe) through an SSH reverse tunnel, and
checks with `Get-AuthenticodeSignature` what Windows says before anything, with both sides trusted,
with ECDSA stopped, trusted again, and with RSA stopped. With each it runs the agent's own rule
scripts for App Control and AppLocker (`print_rule_scripts` in app_control/windows.rs) on both files:
a refused signature must give a hash rule and no signer. The installer goes on through policy, is
signed again by the server, and must not be installed a second time. The second form checks only the
two signed files of an earlier run with their roots added by hand, for Windows versions the agent
copy isn't built for. Prints PASS / FAIL lines and a total, and removes what it added.
"""
import base64
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
LAB = os.path.join(ROOT, ".lab-rsasign")
NAME = "mydm-lab-rsasign"
API = "http://127.0.0.1:26040"
DEV = "http://127.0.0.1:26041"
DIR = r"C:\ProgramData\MDM-rsasign"
BIN = r"C:\Program Files\MDM-rsasign"
PIPE = r"\\.\pipe\MyDM.Agent.RsaSign"
FILES = r"C:\Users\lab\rsasign"
GROUP = "rsasign windows"
SIDES = ("ecdsa", "rsa")

ip, msi = sys.argv[1], sys.argv[2]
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


def walk(v):
    if isinstance(v, dict):
        yield v
        for x in v.values():
            yield from walk(x)
    elif isinstance(v, list):
        for x in v:
            yield from walk(x)



def cas(role, family):
    """The CA of a role and key family in use, as `GET /pki` lists it."""
    return next((c for c in api("/pki")["authorities"]
                 if c["role"] == role and c.get("key_family") == family and c["status"] == "active"), None)


def keytool(*args):
    r = subprocess.run(["wsl.exe", "-d", "podman-machine-default", "-u", "root", "--exec", "podman", "exec", NAME,
                        "/target/debug/mdm-keytool", *args], capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"keytool {args[0]}: {r.stderr.strip()}")


def code_signing_ca(family, root_file):
    if cas("code_signing", family):
        return
    ca = api("/pki/intermediates", {"role": "code_signing", "key_type": "rsa-4096" if family == "rsa" else "ecdsa-p384"})
    csr = f"code_signing-{family}.csr"
    open(os.path.join(LAB, csr), "w").write(ca["csr_pem"])
    keytool("ca-sign-intermediate", "--key", f"/lab/{root_file}", "--csr", f"/lab/{csr}", "--out", f"/lab/{csr}.pem")
    api(f"/pki/intermediates/{ca['id']}/certificate", {"certificate_pem": open(os.path.join(LAB, csr + ".pem")).read()})


def content(sha):
    return next(os.path.join(d, f) for d, _, fs in os.walk(os.path.join(LAB, "content")) for f in fs if f.startswith(sha))


def signed_program(family):
    """This branch's agent (a program with version details, which publisher rules need) signed by the
    side the server signs with now; one byte differs per side, so each is an upload of its own."""
    data = open(os.path.join(TARGET, "debug", "mdm-agent.exe"), "rb").read() + family.encode()[:1]
    sha = api("/content", data, ctype="application/octet-stream")["sha256"]
    s = api(f"/content/{sha}/sign", {})
    ok(s["key_family"] == family, f"a program signed with {family}")
    local = os.path.join(LAB, f"{family}.exe")
    open(local, "wb").write(open(content(s["sha256"]), "rb").read())
    scp(local, f"lab@{ip}:C:/Users/lab/rsasign/{family}.exe")


def statuses():
    """What Windows says about the installer and, where it is there, the program of each side."""
    out = {}
    for f in SIDES:
        both = {sig(f"{FILES}\\{f}.{x}")[0] for x in (("msi",) if msi == "--signatures-only" else ("msi", "exe"))}
        out[f] = both.pop() if len(both) == 1 else " and ".join(sorted(both))
    return out


def roots_there():
    out = vm("Get-ChildItem Cert:\\LocalMachine\\Root | ForEach-Object { $_.Thumbprint }").upper().split()
    return {f for f in SIDES if THUMB[f] in out}


def rules(family):
    """What the agent's own scripts make of the file: (App Control, AppLocker), each `signer`,
    `hash` or what they said."""
    work = f"{FILES}\\work"
    path = f"{FILES}\\{family}.exe"
    out = []
    for script, lists, xmls in (("wdac.ps1", ["allow-files.txt"], ["mydm-app-control.xml"]),
                                ("applocker.ps1", ["al-allow.txt"], ["al-allow.xml", "al-allow-hash.xml"])):
        vm(f"Remove-Item -Recurse -Force '{work}' -ErrorAction SilentlyContinue; New-Item -ItemType Directory '{work}' | Out-Null; "
           + "; ".join(f"Set-Content -LiteralPath '{work}\\{n}' -Value '{path}'" for n in lists))
        said = vm(f"$env:MYDM_WORK = '{work}'; & ([scriptblock]::Create((Get-Content -Raw '{FILES}\\{script}')))")
        xml = "".join(vm(f"Get-Content -Raw -LiteralPath '{work}\\{x}' -ErrorAction SilentlyContinue") for x in xmls)
        if script == "wdac.ps1":
            signer, hashed = PUBLISHER in xml, f"{family}.exe Hash" in xml
        else:
            signer, hashed = "<FilePublisherRule" in xml, "<FileHashRule" in xml
        out.append("signer" if signer and not hashed else "hash" if hashed and not signer else f"signer={signer} hash={hashed}: {said[-200:]}")
    return tuple(out)


def expect(what, trusted):
    want = {f: f in trusted for f in SIDES}
    have = statuses()
    ok({f: s == "Valid" for f, s in have.items()} == want, f"{what}: Windows says {have}")
    ok(roots_there() == set(trusted), f"{what}: MyDM's roots in the store: {sorted(roots_there())}")
    for f in SIDES:
        r = rules(f)
        ok(r == (("signer",) * 2 if f in trusted else ("hash",) * 2), f"{what}: rules for the {f} file: {r}")


def signatures_only():
    """Files and roots of an earlier run on a VM without the agent copy."""
    vm(f"New-Item -ItemType Directory -Force '{FILES}' | Out-Null")
    for f in SIDES:
        scp(os.path.join(LAB, f"{f}.msi"), f"lab@{ip}:C:/Users/lab/rsasign/{f}.msi")
        scp(os.path.join(LAB, f"root-{f}.cer"), f"lab@{ip}:C:/Users/lab/rsasign/{f}.cer")
    ok("Valid" not in statuses().values(), f"not trusted without the roots: {statuses()}")
    for f in SIDES:
        vm(f"certutil -f -addstore Root '{FILES}\\{f}.cer'")
        s = sig(f"{FILES}\\{f}.msi")
        ok(s[0] == "Valid" and s[2], f"{f} valid and time-stamped with its root: {s[:3]}")
    vm(f"certutil -delstore Root {THUMB['ecdsa']}")
    ok(statuses()["ecdsa"] != "Valid" and statuses()["rsa"] == "Valid", f"without the ECDSA root: {statuses()}")


def finish():
    print(f"{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if msi == "--signatures-only":
    THUMB = json.load(open(os.path.join(LAB, "thumbs.json")))
    try:
        signatures_only()
    finally:
        for t in THUMB.values():
            vm(f"certutil -delstore Root {t}")
        vm(f"Remove-Item -Recurse -Force '{FILES}'")
    finish()

tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "26041:127.0.0.1:26041", f"lab@{ip}"])
dev = None
try:
    # 1. Both sides on the server, with throwaway roots.
    if not os.path.exists(os.path.join(LAB, "root-ca-rsa.json")):
        keytool("ca-root-new", "--name", "MyDM Lab Root CA (RSA)", "--key-type", "rsa-4096", "--out", "/lab/root-ca-rsa.json")
    if not cas("root", "rsa"):
        api("/pki/roots", {"certificate_pem": json.load(open(os.path.join(LAB, "root-ca-rsa.json")))["certificate_pem"]})
    code_signing_ca("ecdsa", "root-ca.json")
    for f in SIDES:
        if any(s["key_family"] == f and s["stopped_at"] for s in api("/code-signing")["sides"]):
            api("/code-signing/trust-again", {"key_family": f})
    group = next((g for g in api("/device-groups") if g["name"] == GROUP), None) or api("/device-groups", {"name": GROUP})
    pol = next((p for p in api("/policies") if p["name"] == GROUP), None) or api("/policies", {"name": GROUP})

    # 2. The installer signed with ECDSA goes on through a policy.
    data = open(msi, "rb").read()
    api("/settings", {"values": {"codesign.key_family": "ecdsa"}}, "PATCH")
    first = api("/apps/desktop?scope=machine", data, ctype="application/octet-stream", headers={"X-Filename": os.path.basename(msi)})
    ok(first["signature"]["status"] == "signed" and first["signature"]["key_family"] == "ecdsa", f"signed with ECDSA: {first['signature']}")
    PUBLISHER = first["signature"]["signer"].split("CN=")[-1].split(",")[0]
    old = first["blob"]["sha256"]
    nv = api(f"/policies/{pol['id']}/versions", {"settings": [{"type": "desktop.applications@1", "id": "tool", "platforms": ["windows"], "value": first["setting"]}]})
    api(f"/device-groups/{group['id']}/policies", {"assignments": [{"policy_id": pol["id"], "version": nv["version"], "priority": 10}]}, "PUT")
    THUMB = {}
    for f in SIDES:
        der = base64.b64decode("".join(cas("root", f)["cert_pem"].split("-----")[2].split()))
        open(os.path.join(LAB, f"root-{f}.cer"), "wb").write(der)
        THUMB[f] = __import__("hashlib").sha1(der).hexdigest().upper()
    json.dump(THUMB, open(os.path.join(LAB, "thumbs.json"), "w"))

    # 3. A device with the agent copy.
    vm(f"New-Item -ItemType Directory -Force '{DIR}','{BIN}','{FILES}' | Out-Null")
    scp(os.path.join(TARGET, "debug", "mdm-agent.exe"), f"lab@{ip}:C:/Users/lab/rsasign/agent.exe")
    vm(f"Copy-Item '{FILES}\\agent.exe' '{BIN}\\mdm-agent.exe' -Force")
    for n in ("wdac.ps1", "applocker.ps1"):
        scp(os.path.join(LAB, n), f"lab@{ip}:C:/Users/lab/rsasign/{n}")
    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group["id"]})["token"]
    r = subprocess.run(SSH + [f"$env:MDM_AGENT_SOCKET='{PIPE}'; $t = [Console]::In.ReadLine(); Set-Content -LiteralPath '{DIR}\\t.txt' -Value $t -NoNewline; "
                              f"& '{BIN}\\mdm-agent.exe' --dir '{DIR}' enroll --server {DEV} --token-file '{DIR}\\t.txt' --allow-http 2>&1 | Select-Object -Last 2; "
                              f"Remove-Item '{DIR}\\t.txt'"], input=token + "\n", capture_output=True, text=True, timeout=600)
    dev = next((d["id"] for d in api(f"/devices?device_group_id={group['id']}")["items"] if d.get("status") == "active"), None)
    if not ok(dev, f"the agent copy enrolled: {r.stdout.strip()[-200:]}"):
        raise SystemExit
    agent("sync")
    product = "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -like '7-Zip*'"
    installs = "@(Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='MsiInstaller'; Id=1033,1034} -ErrorAction SilentlyContinue).Count"
    ok(vm(f"({product}).DisplayName"), "the ECDSA-signed installer is installed")

    signed_program("ecdsa")

    # 4. The RSA side: the server signs the file again and the policy follows; no second install.
    code_signing_ca("rsa", "root-ca-rsa.json")
    api("/settings", {"values": {"codesign.key_family": "auto"}}, "PATCH")
    ok(api("/code-signing")["signs_with"] == "rsa", "new files are signed with RSA")
    signed_program("rsa")
    before = vm(installs)
    r = api("/code-signing/sign-again", {"key_family": "ecdsa"})
    ok(r["signed"] == 1 and r["policies"] == 1 and not r["left"], f"signed again: {json.dumps(r)}")
    new = [s for s in walk(api(f"/policies/{pol['id']}/versions/{nv['version'] + 1}")) if "sha256" in s and "size" in s][0]["sha256"]
    ok(new != old, "the policy names the new copy")
    out = agent("sync")
    ok(vm(installs) == before and "tool" in out, f"the installed app is left as it is (installer runs before and after: {before}, {vm(installs)})")
    for f, sha in (("ecdsa", old), ("rsa", new)):
        local = os.path.join(LAB, f"{f}.msi")
        open(local, "wb").write(open(content(sha), "rb").read())
        scp(local, f"lab@{ip}:C:/Users/lab/rsasign/{f}.msi")
    time.sleep(3)
    agent("sync")
    expect("both trusted", ["ecdsa", "rsa"])

    # 5. Leaving one side, coming back, leaving the other.
    for gone, stays in (("ecdsa", "rsa"), ("rsa", "ecdsa")):
        v = api("/code-signing/stop-trusting", {"key_family": gone, "confirm_files": 5})
        ok(v["trusted"] is False, f"{gone} stopped on the server")
        out = agent("sync")
        expect(f"{gone} stopped", [stays])
        ok(api(f"/devices/{dev}")["status"] == "active" and "error" not in out.lower().split("applications")[0], f"{gone} stopped: the agent still syncs")
        try:
            api("/code-signing/stop-trusting", {"key_family": stays, "confirm_files": 5})
            ok(False, "never both")
        except urllib.error.HTTPError as e:
            ok(e.code == 409, f"{stays} can't be stopped as well ({e.code})")
        api("/code-signing/trust-again", {"key_family": gone})
        agent("sync")
        expect(f"{gone} trusted again", ["ecdsa", "rsa"])
finally:
    try:
        vm("Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -like '7-Zip*' | "
           "ForEach-Object { Start-Process msiexec.exe -ArgumentList '/x', $_.PSChildName, '/qn', '/norestart' -Wait }")
        if dev:
            # keep_agent: this copy must never run the self-removal (it would remove the VM's own agent).
            api(f"/devices/{dev}/commands", {"type": "unenroll", "params": {"keep_agent": True}})
            agent("sync")
            ok(roots_there() == set(), f"unenrolling removed both roots ({sorted(roots_there())})")
        vm(f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{BIN}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}; "
           f"Start-Sleep 1; Remove-Item -Recurse -Force '{DIR}','{BIN}','{FILES}' -ErrorAction SilentlyContinue")
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
finish()
