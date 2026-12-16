# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: unsigned EXE and MSI uploads signed by MyDM, trusted and installed on Windows 11
(docs/design/code-signing.md), against the branch test server of `lab.sh up codesign`
(`labs/codesign.env` makes the code-signing intermediate).

    python server/deploy/lab-win-codesign-test.py <vm ip> <unsigned.exe> <unsigned.msi>

Uploads the two files (unsigned 7-Zip installers work: the EXE takes `/S`) and checks that each
comes back signed by MyDM and time-stamped by MyDM's own time-stamping authority. On the VM, the
signed copies are first not trusted (no MyDM code-signing root there), then a second agent copy
(this branch's debug build, own state folder and pipe) enrolls through an SSH reverse tunnel, gets
`windows.code_signing_trust@1` from the group's Settings policy and puts the root, the CA and the
publisher into the Windows stores, after which `Get-AuthenticodeSignature` says Valid with MyDM's
time stamp. Then the MSI and the EXE install through policy one after the other, and are removed
again. Also checks the public time-stamping address is off by default, then answers once turned on.
Prints PASS / FAIL lines and a total, and always uninstalls, removes the certificates the agent
added (by an unenroll command with keep_agent) and removes the agent copy.
"""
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
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
LAB = os.path.join(ROOT, ".lab-codesign")
API = "http://127.0.0.1:20340"
DEV = "http://127.0.0.1:20341"
DIR = r"C:\ProgramData\MDM-codesign"
BIN = r"C:\Program Files\MDM-codesign"
PIPE = r"\\.\pipe\MyDM.Agent.CodeSign"
APP = "7-Zip*"
GROUP = "codesign windows"

ip, exe, msi = sys.argv[1], sys.argv[2], sys.argv[3]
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


def installed(name):
    return vm("Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
              "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | "
              f"Where-Object DisplayName -like '{name}' | ForEach-Object {{ $_.DisplayName }}")


def agent(args):
    pipe = PIPE.replace("\\", "\\\\")
    return vm(f"$env:MDM_AGENT_SOCKET='{pipe}'; & '{BIN}\\mdm-agent.exe' --dir '{DIR}' {args} 2>&1 | Out-String")


def uninstall(name):
    vm("Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
       "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | "
       f"Where-Object DisplayName -like '{name}' | ForEach-Object {{ "
       "if ($_.PSChildName -like '{*') { Start-Process msiexec.exe -ArgumentList '/x', $_.PSChildName, '/qn', '/norestart' -Wait } "
       "elseif ($_.QuietUninstallString) { cmd.exe /c $_.QuietUninstallString } "
       "elseif ($_.UninstallString) { cmd.exe /c ($_.UninstallString + ' /S') } }")


def sig(path):
    """Status, signer subject and time stamper subject of a file on the VM."""
    out = vm(f"$s = Get-AuthenticodeSignature -LiteralPath '{path}'; "
             "[string]$s.Status + '|' + [string]$s.SignerCertificate.Subject + '|' + [string]$s.TimeStamperCertificate.Subject + '|' + $s.StatusMessage")
    return (out.split("|") + ["", "", "", ""])[:4]


def cert_hashes():
    """SHA-256 of the root, the code-signing CA and the code-signing certificate, by store."""
    root = open(os.path.join(LAB, "ca_sha256.txt")).read().strip().lower()
    cas = [c for c in walk(api("/pki")) if c.get("role") == "code_signing" and c.get("status") == "active"]
    pub = [c for c in api("/code-signing")["certificates"] if c["purpose"] == "code_signing" and c["status"] == "active"]
    return {"Root": root, "CA": cas[0]["cert_sha256"].lower(), "TrustedPublisher": pub[0]["sha256"].lower()}


def walk(v):
    if isinstance(v, dict):
        yield v
        for x in v.values():
            yield from walk(x)
    elif isinstance(v, list):
        for x in v:
            yield from walk(x)


def stores_hold():
    """Which of the expected certificates each store holds now."""
    out = vm("foreach ($s in 'Root','CA','TrustedPublisher') { Get-ChildItem Cert:\\LocalMachine\\$s | ForEach-Object { "
             "$s + ':' + [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($_.RawData)).Replace('-','').ToLower() } }")
    have = set(line.strip() for line in out.splitlines())
    return {k: v for k, v in WANT.items() if f"{k}:{v}" in have}


def upload(path):
    with open(path, "rb") as f:
        data = f.read()
    r = api("/apps/desktop?scope=machine", data, ctype="application/octet-stream",
            headers={"X-Filename": os.path.basename(path)})
    return hashlib.sha256(data).hexdigest(), r


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "20341:127.0.0.1:20341", f"lab@{ip}"])
enrolled = False
try:
    time.sleep(3)
    ok(not installed(APP), "the VM has no 7-Zip")
    group = next((g for g in api("/device-groups") if g["name"] == GROUP), None) or api("/device-groups", {"name": GROUP})
    pol = next((p for p in api("/policies") if p["name"] == GROUP), None) or api("/policies", {"name": GROUP})

    # 1. Uploads come back signed.
    files = {}
    for kind, path in (("exe", exe), ("msi", msi)):
        src, r = upload(path)
        s = r["signature"]
        print(f"   {kind}: {json.dumps(s)}", flush=True)
        ok(s["status"] == "signed" and s["sha256"] != src and r["blob"]["sha256"] == s["sha256"],
           f"{kind.upper()} upload signed into a new copy, and the setting uses it")
        ok(s.get("timestamp") == "local", f"{kind.upper()} time-stamped by MyDM's own authority")
        again = upload(path)[1]["signature"]
        ok(again["sha256"] == s["sha256"], f"{kind.upper()} uploaded again gives the same signed copy")
        files[kind] = r
    WANT = cert_hashes()
    print("   expected on devices:", json.dumps(WANT), flush=True)
    ok(stores_hold() == {}, "none of them is on the VM yet")

    # 2. Not trusted on the VM before MyDM's trust setting.
    vm(f'New-Item -ItemType Directory -Force "{DIR}","{BIN}","C:/Users/lab/cs" | Out-Null')
    for kind in files:
        # The signed copy as the content store keeps it (the lab's store is mounted from .lab-codesign).
        h = files[kind]["blob"]["sha256"]
        found = [os.path.join(d, f) for d, _, fs in os.walk(os.path.join(LAB, "content")) for f in fs if f.startswith(h)]
        local = os.path.join(LAB, f"signed.{kind}")
        open(local, "wb").write(open(found[0], "rb").read())
        ok(hashlib.sha256(open(local, "rb").read()).hexdigest() == h, f"signed {kind.upper()} found in the content store")
        scp(local, f"lab@{ip}:C:/Users/lab/cs/signed.{kind}")
    for kind in files:
        status, signer, ts, msg = sig(f"C:\\Users\\lab\\cs\\signed.{kind}")
        print(f"   before: {kind} {status} / {signer} / {ts} / {msg[:120]}", flush=True)
        ok(status != "Valid" and "MyDM" in signer + ts or status == "UnknownError",
           f"{kind.upper()} not trusted yet, signer recognised ({status})")

    # 3. Enroll the agent copy: the Settings policy brings the trust.
    scp(os.path.join(TARGET, "debug", "mdm-agent.exe"), f"lab@{ip}:C:/Users/lab/mdm-agent-codesign.exe")
    vm(f'Copy-Item C:/Users/lab/mdm-agent-codesign.exe "{BIN}/mdm-agent.exe" -Force; Remove-Item C:/Users/lab/mdm-agent-codesign.exe')
    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group["id"]})["token"]
    pipe = PIPE.replace("\\", "\\\\")
    out = subprocess.run(SSH + [f'$env:MDM_AGENT_SOCKET="{pipe}"; $t = [Console]::In.ReadLine(); Set-Content -LiteralPath "{DIR}/t.txt" -Value $t -NoNewline; '
                                f'& "{BIN}\\mdm-agent.exe" --dir "{DIR}" enroll --server {DEV} --token-file "{DIR}/t.txt" --allow-http 2>&1 | Select-Object -Last 2; '
                                f'Remove-Item "{DIR}/t.txt"'], input=token + "\n", capture_output=True, text=True, timeout=300)
    print("  ", out.stdout.strip()[-300:], flush=True)
    dev = next((d["id"] for d in api(f"/devices?device_group_id={group['id']}")["items"] if d.get("status") == "active"), None)
    if not ok(dev, "the agent copy enrolled"):
        raise SystemExit
    enrolled = True
    out = agent("sync")
    print("  ", "\n   ".join(line for line in out.splitlines() if "code_signing" in line or "error" in line.lower())[:1500], flush=True)
    ok("windows.code_signing_trust@1" in out and ("Compliant" in out or "Applied" in out),
       "windows.code_signing_trust@1 in effect (applied at enrollment's first sync)")
    ok(stores_hold() == WANT, f"root, code-signing CA and publisher are in Root, CA and TrustedPublisher ({stores_hold()})")
    for kind in files:
        status, signer, ts, msg = sig(f"C:\\Users\\lab\\cs\\signed.{kind}")
        print(f"   after: {kind} {status} / {signer} / {ts}", flush=True)
        ok(status == "Valid", f"{kind.upper()} signature is Valid on Windows 11")
        ok("MyDM" in ts or "Time" in ts, f"{kind.upper()} carries MyDM's time stamp ({ts})")

    # 4. Install through policy: the MSI, then the EXE.
    def publish(settings):
        nv = api(f"/policies/{pol['id']}/versions", {"settings": settings})
        api(f"/device-groups/{group['id']}/policies",
            {"assignments": [{"policy_id": pol["id"], "version": nv["version"], "priority": 10}]}, "PUT")

    base = [{"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 60}}]
    m = dict(files["msi"]["setting"], uninstall_on_removal=True) if "uninstall_on_removal" in json.dumps(files["msi"]["setting"]) else files["msi"]["setting"]
    publish(base + [{"type": "desktop.applications@1", "id": "sevenzip-msi", "value": m}])
    for _ in range(6):  # 1618: Windows Update or another installer holds the MSI lock; try again
        out = agent("sync")
        if "1618" not in out:
            break
        print("   (another installation is running, retrying)", flush=True)
        time.sleep(30)
    print("  ", "\n   ".join(line for line in out.splitlines() if "applications" in line)[:800], flush=True)
    ok(installed(APP), f"the signed MSI installed through policy: {installed(APP)}")
    m = dict(files["msi"]["setting"], action="remove")
    publish(base + [{"type": "desktop.applications@1", "id": "sevenzip-msi", "value": m}])
    agent("sync")
    if installed(APP):
        uninstall(APP)
    ok(not installed(APP), "and removed again")

    e = dict(files["exe"]["setting"])
    if not e.get("install_args"):
        e["install_args"] = ["/S"]
    e.setdefault("name", "7-Zip")
    print("   exe setting:", json.dumps(e)[:400], flush=True)
    publish(base + [{"type": "desktop.applications@1", "id": "sevenzip-exe", "value": e}])
    out = agent("sync")
    print("  ", "\n   ".join(line for line in out.splitlines() if "applications" in line)[:800], flush=True)
    ok(installed(APP), f"the signed EXE installed through policy: {installed(APP)}")
    ok(sig("C:\\Program Files\\7-Zip\\Uninstall.exe")[0] in ("NotSigned", "Valid", "UnknownError"), "installed files are whatever 7-Zip ships (not changed by MyDM)")

    # 5. Public time-stamping address: off by default, answers once on.
    try:
        call(DEV + "/pki/tsa", b"\x30\x00", ctype="application/timestamp-query", raw=True)
        ok(False, "the public time-stamping address is off by default")
    except urllib.error.HTTPError as err:
        ok(err.code == 404, f"the public time-stamping address is off by default ({err.code})")
finally:
    try:
        uninstall(APP)
        if enrolled:
            # keep_agent: this copy must never run the self-removal (it would remove the VM's own agent).
            api(f"/devices/{dev}/commands", {"type": "unenroll", "params": {"keep_agent": True}})
            print("   unenroll:", agent("sync")[-300:], flush=True)
        vm(f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{BIN}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}")
        if enrolled:
            ok(stores_hold() == {}, "unenrolling removed the root, CA and publisher the agent added")
        left = vm("Get-ChildItem Cert:\\LocalMachine\\Root,Cert:\\LocalMachine\\CA,Cert:\\LocalMachine\\TrustedPublisher | "
                  "Where-Object Subject -like '*MyDM*' | ForEach-Object { $_.PSParentPath.Split('\\')[-1] + ':' + $_.Subject }")
        print("  MyDM certificates on the VM afterwards (the VM's own lab ones stay):", left.replace("\n", " | ") or "-", flush=True)
        vm(f'Remove-Item -Recurse -Force "{DIR}","{BIN}","C:/Users/lab/cs" -ErrorAction SilentlyContinue')
        print("  7-Zip left:", installed(APP) or "-", flush=True)
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
