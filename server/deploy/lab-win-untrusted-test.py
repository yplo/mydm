# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: a revoked code-signing CA goes into a Windows device's Untrusted Certificates
(docs/design/untrusted-certificates.md), against the branch test server of `lab.sh up untrust`.

    python server/deploy/lab-win-untrusted-test.py <vm ip|shell[:port]> <mdm-agent.exe> <unsigned.msi> [<vnc port>]

`shell` is for Windows 7 and 8.1, which have no SSH server: commands go through lab-win7-shell.py (port 8098,
`mdm-win81` asks 8096). Every VM reaches the server through lab-port-relay.py, which this starts on the
VMware NAT address (LAB_HOST_IP, default 192.168.243.1).

The server signs a program (the agent itself) and an installer (7-Zip), which a policy installs on a second
agent copy with its own folder and pipe. A third program is signed by a certificate of the organization's
own and only time-stamped by MyDM. Then the CA is replaced, revoked, the installer signed again and the CA
blocked: Windows must refuse the old signature, take the new one, and not install the app a second time.
Allowed again, everything is as before. With OLD_AGENT=<mdm-agent.exe of an earlier release>, that agent
must report the setting `unsupported`. With a VNC port, SHOTS=<folder> gets a picture of the administrator
prompt for the old and the new program. Take a snapshot first and revert to it afterwards. LAB_KEY: the
VM's SSH key, when this worktree isn't beside the main checkout. Prints PASS / FAIL lines and a total.
"""
import base64
import functools
import hashlib
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
KEY = os.environ.get("LAB_KEY") or os.path.abspath(os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519"))
LAB = os.path.join(ROOT, ".lab-untrust")
HOST = os.environ.get("LAB_HOST_IP", "192.168.243.1")
API, STAMP, SERVER = "http://127.0.0.1:26240", "http://127.0.0.1:26241/pki/tsa", f"http://{HOST}:26241"
CONTAINER = "mydm-lab-untrust"
KEYTOOL = "/usr/local/bin/mdm-keytool" if os.environ.get("IMAGE") else "/target/debug/mdm-keytool"
WSL = os.environ.get("MYDM_WSL", "podman-machine-default")
SIGNTOOL = os.environ.get("SIGNTOOL", r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe")
OPENSSL = os.environ.get("OPENSSL", r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe")
FILES = r"C:\untrust"
SETTING = "windows.untrusted_certificates@1"

target, agent_exe, msi = sys.argv[1:4]
VNC = sys.argv[4] if len(sys.argv) > 4 else None
SHOTS = os.environ.get("SHOTS")
sys.path.insert(0, HERE)
shell = __import__("lab-win7-shell")
serving = None
with open(os.path.join(LAB, "admin.txt"), encoding="utf-8") as f:
    admin = f.read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ServerAliveInterval=15"]
work = tempfile.mkdtemp()
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what, flush=True)
    return bool(cond)


def start_shell():
    """The command channel and a web server for files, both only for this run."""
    global serving
    serving = os.path.join(work, "serve")
    os.mkdir(serving)
    quiet = type("Quiet", (http.server.SimpleHTTPRequestHandler,), {"log_message": lambda *a: None})
    web = http.server.ThreadingHTTPServer((HOST, 8099), functools.partial(quiet, directory=serving))
    threading.Thread(target=web.serve_forever, daemon=True).start()
    port = target.partition(":")[2] or str(shell.GUEST_PORT)
    threading.Thread(target=shell.serve, daemon=True, args=(
        f"{HOST}:{port}", os.path.join(os.path.dirname(KEY), "win7-shell.token"), os.path.join(work, "shell.log"))).start()
    time.sleep(1)
    end = time.time() + 900
    while time.time() < end:
        if "PowerShell" in vm("'PowerShell ' + $PSVersionTable.PSVersion", 30):
            return
        time.sleep(5)
    raise RuntimeError("the VM's lab shell doesn't answer")


def vm(cmd, timeout=1200):
    if serving:
        try:
            out = shell.run(cmd, timeout).strip()
        except OSError:
            return ""
        return out[:out.rfind("exit=")].strip()
    r = subprocess.run(["ssh", *OPTS, f"lab@{target}", cmd], capture_output=True, text=True, timeout=timeout,
                       encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL)
    return r.stdout.strip() or r.stderr.strip()


def put(src, name):
    if serving:
        there = os.path.join(serving, name)
        shutil.copyfile(src, there)
        vm(f"(New-Object Net.WebClient).DownloadFile('http://{HOST}:8099/{name}', '{FILES}\\{name}')")
        os.remove(there)
    else:
        subprocess.run(["scp", "-q", *OPTS, src, f"lab@{target}:C:/untrust/{name}"], check=True, timeout=600)
    return f"{FILES}\\{name}"


def api(path, body=None, method=None, ctype="application/json", headers=None):
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    h = {"Authorization": f"Bearer {admin}", "Content-Type": ctype, **(headers or {})}
    req = urllib.request.Request(API + "/api/v1" + path, data=data, headers=h,
                                 method=method or ("POST" if body is not None else "GET"))
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{path}: {e.code} {e.read()[:400]}") from e


def walk(v):
    if isinstance(v, dict):
        yield v
    for x in v.values() if isinstance(v, dict) else v if isinstance(v, list) else ():
        yield from walk(x)


class Agent:
    """An agent beside the VM's own: its own program folder, state and pipe."""

    def __init__(self, exe, name):
        self.dir, self.bin = rf"C:\ProgramData\MDM-{name}", rf"C:\Program Files\MDM-{name}"
        self.pipe, self.id = rf"\\.\pipe\MyDM.Agent.{name}", None
        vm(f"New-Item -ItemType Directory -Force '{self.dir}','{self.bin}' | Out-Null")
        vm(f"Copy-Item '{put(exe, name + '.exe')}' '{self.bin}\\mdm-agent.exe' -Force")

    def run(self, args):
        return vm(f"$env:MDM_AGENT_SOCKET='{self.pipe}'; & '{self.bin}\\mdm-agent.exe' --dir '{self.dir}' {args} 2>&1 | Out-String")

    def enroll(self, group, again=False):
        before = {d["id"] for d in api(f"/devices?device_group_id={group}")["items"]}
        local = os.path.join(work, "token.txt")
        with open(local, "w", encoding="utf-8") as f:
            f.write(api("/enrollment-tokens", {"platform": "windows", "device_group_id": group})["token"])
        there = put(local, "token.txt")
        out = self.run(f"enroll --server {SERVER} --token-file {there} --allow-http" + (" --reenroll" if again else ""))
        vm(f"Remove-Item '{there}'")
        self.id = next((d["id"] for d in api(f"/devices?device_group_id={group}")["items"] if d["id"] not in before), None)
        return ok(self.id, f"the agent copy enrolled: {out[-160:]}")

    def leave(self):
        if self.id:
            # keep_agent: a copy must never run the self-removal (it would remove the VM's own agent).
            api(f"/devices/{self.id}/commands", {"type": "unenroll", "params": {"keep_agent": True}})
            self.run("sync")
        vm(f"Get-WmiObject Win32_Process | Where-Object {{ $_.ExecutablePath -like '{self.bin}\\*' }} | "
           f"ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}; Start-Sleep 1; "
           f"Remove-Item -Recurse -Force '{self.dir}','{self.bin}' -ErrorAction SilentlyContinue")


def stores():
    """Every certificate the four stores hold, as `<store>:<SHA-256>`."""
    out = vm("foreach ($s in 'Root','CA','TrustedPublisher','Disallowed') { Get-ChildItem Cert:\\LocalMachine\\$s | "
             "Where-Object { $_.RawData } | ForEach-Object { $s + ':' + [BitConverter]::ToString("
             "[Security.Cryptography.SHA256]::Create().ComputeHash($_.RawData)).Replace('-','').ToLower() } }")
    return {line.strip() for line in out.splitlines() if ":" in line}


def settled(want):
    """Sync until the stores hold exactly `want` beyond what the VM had before (5 minutes at most)."""
    end = time.time() + 300
    while True:
        said = device.run("sync")
        have = stores() - BEFORE
        if have == want or time.time() > end:
            if have != want:
                print("  the agent said:", said[-1500:], flush=True)
            return have
        time.sleep(15)


def signing():
    """The CA in use and what devices trust for it, by store."""
    with open(os.path.join(LAB, "ca_sha256.txt"), encoding="utf-8") as f:
        root = f.read().strip().lower()
    ca = next(c for c in walk(api("/pki")) if c.get("role") == "code_signing" and c.get("status") == "active")
    pub = next(c for c in api("/code-signing")["certificates"] if c["purpose"] == "code_signing" and c["status"] == "active")
    return ca, {f"Root:{root}", f"CA:{ca['cert_sha256'].lower()}", f"TrustedPublisher:{pub['sha256'].lower()}"}


def upload(path):
    with open(path, "rb") as f:
        r = api("/apps/desktop?scope=machine", f.read(), ctype="application/octet-stream", headers={"X-Filename": os.path.basename(path)})
    if r["signature"]["status"] != "signed":
        raise RuntimeError(f"not signed: {r['signature']}")
    return r


def signed_copy(sha, name):
    found = next(os.path.join(d, f) for d, _, fs in os.walk(os.path.join(LAB, "content")) for f in fs if f.startswith(sha))
    return put(found, name)


def sig(path):
    """What Windows says about a fresh copy of the file: (status, message, time stamper)."""
    fresh = f"{path[:-4]}-{int(time.time())}{path[-4:]}"
    out = vm(f"Copy-Item '{path}' '{fresh}'; $s = Get-AuthenticodeSignature '{fresh}'; "
             "[string]$s.Status + '|' + ($s.StatusMessage -replace '\\s+', ' ') + '|' + [string]$s.TimeStamperCertificate.Subject; "
             f"Remove-Item '{fresh}'")
    return tuple((out.split("|") + ["", ""])[:3])


def prompt(path, name):
    """A picture of the administrator prompt for the program, asked for by the person at the screen."""
    if not (VNC and SHOTS):
        return
    local = os.path.join(work, "ask.ps1")
    with open(local, "w", encoding="utf-8-sig") as f:
        f.write(f"Start-Process '{path}' -Verb RunAs -ArgumentList '--version'\n")
    ask = put(local, "ask.ps1")
    vm("schtasks /create /f /tn untrust-ask /ru lab /it /sc once /st 00:00 /tr "
       f"'powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File {ask}' 2>$null | Out-Null; "
       "schtasks /run /tn untrust-ask | Out-Null; Start-Sleep 10")
    r = subprocess.run([sys.executable, os.path.join(HERE, "lab-vnc-shot.py"), "127.0.0.1", VNC, os.path.join(SHOTS, name + ".png")],
                       capture_output=True, text=True)
    asked = vm("@(Get-Process consent -ErrorAction SilentlyContinue).Count")
    print(f"  picture {name}: consent windows {asked} {r.stderr[-200:]}", flush=True)
    vm("Stop-Process -Name consent -Force -ErrorAction SilentlyContinue; schtasks /delete /f /tn untrust-ask 2>$null | Out-Null; Start-Sleep 3")


def new_ca():
    """The offline ceremony for the next code-signing CA, with the lab's root."""
    ca = api("/pki/intermediates", {"role": "code_signing"})
    with open(os.path.join(LAB, "next.csr"), "w", newline="\n", encoding="utf-8") as f:
        f.write(ca["csr_pem"])
    subprocess.run(["wsl.exe", "-d", WSL, "-u", "root", "--exec", "podman", "exec", CONTAINER, KEYTOOL, "ca-sign-intermediate",
                    "--key", "/lab/root-ca.json", "--csr", "/lab/next.csr", "--out", "/lab/next.pem"], check=True, capture_output=True)
    with open(os.path.join(LAB, "next.pem"), encoding="utf-8") as f:
        api(f"/pki/intermediates/{ca['id']}/certificate", {"certificate_pem": f.read()})


def own_program(name):
    """The program signed by the organization's own certificate and time-stamped by MyDM. The certificate says
    CA:FALSE: OpenSSL makes a self-signed one a CA by default, and Authenticode refuses a CA as the signer."""
    pfx, path = os.path.join(work, "org.pfx"), os.path.join(work, name)
    if not os.path.exists(pfx):
        key, cert, der = (os.path.join(work, "org." + x) for x in ("key", "pem", "cer"))
        for args in (["req", "-x509", "-newkey", "rsa:2048", "-sha256", "-days", "30", "-nodes", "-subj", "/CN=Lab Organization",
                      "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "keyUsage=critical,digitalSignature",
                      "-addext", "extendedKeyUsage=codeSigning", "-keyout", key, "-out", cert],
                     ["pkcs12", "-export", "-inkey", key, "-in", cert, "-passout", "pass:lab", "-out", pfx],
                     ["x509", "-in", cert, "-outform", "DER", "-out", der]):
            subprocess.run([OPENSSL, *args], check=True, capture_output=True)
        there = put(der, "org.cer")
        vm(f"certutil -f -addstore Root '{there}'; certutil -f -addstore TrustedPublisher '{there}'")
    shutil.copyfile(program, path)
    r = subprocess.run([SIGNTOOL, "sign", "/fd", "sha256", "/f", pfx, "/p", "lab", "/tr", STAMP, "/td", "sha256", path],
                       capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(f"signtool: {(r.stdout + r.stderr)[-400:]}")
    return put(path, name)


def installs():
    return vm("@(Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='MsiInstaller'; Id=1033} -ErrorAction SilentlyContinue).Count")


relay = subprocess.Popen([sys.executable, os.path.join(HERE, "lab-port-relay.py"), "--listen", HOST, "--to", "127.0.0.1", "tcp:26241:26241"])
device = None
BEFORE = set()
NAMES = {}
try:
    if target.startswith("shell"):
        start_shell()
    print(vm("(Get-WmiObject Win32_OperatingSystem).Caption + ' ' + [Environment]::OSVersion.Version + ', PowerShell ' + $PSVersionTable.PSVersion"), flush=True)
    vm(f"New-Item -ItemType Directory -Force '{FILES}' | Out-Null")
    # Another program on every run, so that the server signs it with the CA in use.
    program = os.path.join(work, "program.exe")
    with open(agent_exe, "rb") as a, open(program, "wb") as b:
        b.write(a.read() + os.urandom(8))
    api("/settings", {"values": {"codesign.tsa_public": True}}, "PATCH")
    first = upload(program)
    own = own_program("own.exe")
    # Windows' automatic root update retires old roots by itself (Windows 10 dropped VeriSign's Class 3
    # root during a run): off for this run, so the stores change only through MyDM. The snapshot undoes it.
    vm("reg add HKLM\\SOFTWARE\\Policies\\Microsoft\\SystemCertificates\\AuthRoot /v DisableRootAutoUpdate /t REG_DWORD /d 1 /f | Out-Null")
    BEFORE = stores()
    # Subjects of what the VM had, to name a certificate that is gone at the end.
    NAMES = {}
    for line in vm("foreach ($s in 'Root','CA','TrustedPublisher','Disallowed') { Get-ChildItem Cert:\\LocalMachine\\$s | "
                   "Where-Object { $_.RawData } | ForEach-Object { $s + ':' + [BitConverter]::ToString("
                   "[Security.Cryptography.SHA256]::Create().ComputeHash($_.RawData)).Replace('-','').ToLower() + ' ' + $_.Subject } }").splitlines():
        if ":" in line and " " in line.strip():
            k, n = line.strip().split(" ", 1)
            NAMES[k] = n
    if not ok(len(BEFORE) > 5, f"the VM's stores are read ({len(BEFORE)} certificates)"):
        raise SystemExit

    # 1. Signed by the first CA, installed through a policy.
    tool = upload(msi)
    old_ca, OLD = signing()
    name = f"untrust {int(time.time())}"
    group, policy = api("/device-groups", {"name": name})["id"], api("/policies", {"name": name})["id"]
    version = api(f"/policies/{policy}/versions", {"settings": [
        {"type": "desktop.applications@1", "id": "tool", "platforms": ["windows"], "value": tool["setting"]}]})["version"]
    api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": policy, "version": version, "priority": 10}]}, "PUT")
    device = Agent(agent_exe, "untrust")
    if not device.enroll(group):
        raise SystemExit
    ok(settled(OLD) == OLD, "root, CA and publisher are in the Windows stores")
    ran = installs()
    ok(ran not in ("", "0"), f"the policy's app is installed (installer runs: {ran})")
    old = signed_copy(first["blob"]["sha256"], "old.exe")
    ok(sig(old)[0] == "Valid", "Windows takes the old CA's signature")
    s = sig(own)
    ok(s[0] == "Valid" and s[2], f"and the organization's own, with MyDM's time stamp: {s}")
    prompt(old, "before-old")

    # 2. Replaced and revoked: Windows still takes what it signed.
    new_ca()
    r = api(f"/pki/intermediates/{old_ca['id']}/withdraw", {"compromised": True})
    ok(r["status"] == "revoked" and not r.get("blocked_at"), "the CA is replaced and revoked, not blocked")
    new = signed_copy(upload(program)["blob"]["sha256"], "new.exe")
    next_ca, NEW = signing()
    ok(next_ca["id"] != old_ca["id"] and settled(NEW) == NEW, "devices trust the new CA only")
    print("  revoked, not blocked:", sig(old), flush=True)

    # 3. The policy's installer signed again, then the block.
    try:
        api(f"/pki/intermediates/{old_ca['id']}/block", {})
        ok(False, "a block with files in use is refused")
    except RuntimeError as e:
        ok(" 409 " in str(e), f"a block with files in use is refused: {str(e)[-150:]}")
    r = api("/code-signing/sign-again", {"ca_id": old_ca["id"]})
    ok(r["signed"] == 1 and not r["left"], f"the installer is signed again: {json.dumps(r)[:200]}")
    r = api(f"/pki/intermediates/{old_ca['id']}/block", {})
    ok(r.get("blocked_at"), "the CA is blocked, with no file left to confirm")
    BLOCKED = NEW | {f"Disallowed:{old_ca['cert_sha256'].lower()}"}
    ok(settled(BLOCKED) == BLOCKED, "its certificate is in Untrusted Certificates, the rest stays")
    s = sig(old)
    ok(s[0] not in ("Valid", ""), f"Windows refuses the old signature: {s}")
    ok(sig(new)[0] == "Valid", "and takes the new one")
    print("  the organization's own file, time-stamped by the blocked CA:", sig(own), flush=True)
    s = sig(own_program("own2.exe"))
    ok(s[0] == "Valid" and s[2], f"time-stamped again by the new CA it is taken: {s}")
    prompt(old, "blocked-old")
    prompt(new, "blocked-new")
    device.run("sync")
    ok(installs() == ran, f"the app isn't installed a second time (installer runs: {installs()})")
    reach = api("/pki")["blocks"]["devices"]
    ok(reach and reach["blocked"] >= 1, f"the console counts the device: {reach}")

    # 4. Taken out by hand: put back.
    der = base64.b64decode("".join(old_ca["cert_pem"].split("-----")[2].split()))
    vm(f"certutil -delstore Disallowed {hashlib.sha1(der).hexdigest()}")
    ok(stores() - BEFORE == NEW, "taken out by hand")
    ok(settled(BLOCKED) == BLOCKED, "the next round puts it back")

    # 5. An agent that doesn't know the setting.
    if os.environ.get("OLD_AGENT"):
        older = Agent(os.environ["OLD_AGENT"], "untrustold")
        if older.enroll(group):
            older.run("sync")
            said = [x for x in walk(api(f"/devices/{older.id}/reports")) if SETTING in (x.get("type"), x.get("setting_type"))]
            ok(said and all("unsupported" in json.dumps(x) for x in said), f"the older agent reports it unsupported: {json.dumps(said)[:300]}")
        older.leave()
        ok(stores() - BEFORE == BLOCKED, "and leaves the block alone")
        # The same VM enrolling again replaced the first copy's record (mdm-device: same hardware), so it
        # enrolls again to carry on.
        device.enroll(group, again=True)

    # 6. Allowed again.
    api(f"/pki/intermediates/{old_ca['id']}/unblock", {})
    ok(settled(NEW) == NEW, "allowed again: out of Untrusted Certificates")
    s = sig(old)
    ok(s[0] == "Valid", f"Windows takes the old signature again: {s}")
except (RuntimeError, OSError, subprocess.SubprocessError, StopIteration, KeyError) as e:
    ok(False, f"the run stopped: {type(e).__name__} {e}")
finally:
    try:
        if device:
            device.leave()
            after = stores()
            # Named when they differ: Windows can add roots of its own (automatic root updates) meanwhile.
            ok(after == BEFORE, f"unenrolling leaves the stores as they were (added {sorted(after - BEFORE)}, gone {[(k, NAMES.get(k)) for k in sorted(BEFORE - after)]})")
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e, flush=True)
    relay.terminate()
    shutil.rmtree(work, ignore_errors=True)
    print(f"{passed} passed, {failed} failed", flush=True)
sys.exit(1 if failed else 0)
