# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: silent sign-in to web apps (docs/contracts/v1.md section 41) on a Windows 11 lab VM, with
real Edge and Chrome, fast user switching and remote desktop.

    CARGO_TARGET_DIR=... python server/deploy/lab-win-devsso-test.py <vm ip> <step> [<step> ...]

Take a snapshot of the VM first and revert it afterwards: the steps install Chrome, stop the VM's own
agent, make accounts, turn remote desktop on and change the automatic sign-in. Steps, in this order:

  up       branch test server in the container mydm-lab-devsso-win (after `lab.sh build devsso-win`; console http://localhost:19780, device API
           https://localhost:19782, certificate address https://sso-device.localhost:19783, database
           mdm_devsso_win_lab), an app registered, policy and group
  setup    on the VM: agent, tray and credential provider in C:\\ProgramData\\MDM-devsso, enrolled and
           run as SYSTEM; the person `ana` signs in with her MyDM account (the sign-in pipe, as the
           tile does), then Windows signs her in at the next start
  chrome   Google's own enterprise MSI, its signature checked before it is installed
  browser  the tray gets a certificate by itself; Edge and Chrome open the app with nothing clicked;
           sign out of and back in to work apps. With --tpm the key must be in the TPM
  switch   fast user switching: ana's session disconnected, then back at the screen
  rdp      remote desktop from a FreeRDP container: another person, then ana herself
  signout  ana signs out of Windows
  down     test server, database and container removed

--only=edge or --only=chrome runs `browser` and `switch` with one browser.

The VM reaches the server through SSH reverse tunnels that a step opens and closes. Secrets are made
per run, are kept in .lab-devsso-win/ until `down` and reach the VM on standard input only.
"""
import base64
import hashlib
import http.server
import json
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
KEY = os.path.abspath(os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519"))
LAB = os.path.join(ROOT, ".lab-devsso-win")
BIN = os.path.join(os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target")), "debug")
CONSOLE, DEVICE = "http://localhost:19780", "https://localhost:19782"
CERT, APP = "https://sso-device.localhost:19783", "http://localhost:19784"
CT = "mydm-devsso-rdp"
DIR, PUB = r"C:\ProgramData\MDM-devsso", r"C:\mydm-lab"
EXES = {"edge": r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        "chrome": r"C:\Program Files\Google\Chrome\Application\chrome.exe"}
PORTS = {"edge": 19791, "chrome": 19792}
BROWSERS = ["edge", "chrome"]
TPM, SOFTWARE = "Microsoft Platform Crypto Provider", "Microsoft Software Key Storage Provider"
SSH = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no",
       "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
passed = failed = 0
ip = ""
S = {}


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)
    return bool(cond)


def save():
    with open(os.path.join(LAB, "state.json"), "w") as f:
        json.dump(S, f)


def wait(f, seconds=120, every=3):
    end = time.time() + seconds
    while True:
        r = f()
        if r or time.time() > end:
            return r
        time.sleep(every)


# ---- the VM --------------------------------------------------------------------------------------


def vm(ps, stdin=None, timeout=600):
    """PowerShell as the lab administrator; encoded, so that no shell on the way reads it."""
    ps = "$ProgressPreference='SilentlyContinue'; " + ps
    enc = base64.b64encode(ps.encode("utf-16-le")).decode()
    try:
        r = subprocess.run(["ssh", *SSH, "lab@" + ip, "powershell -NoProfile -EncodedCommand " + enc], text=True,
                           capture_output=True, encoding="utf-8", errors="replace", timeout=timeout, input=stdin or "")
    except subprocess.TimeoutExpired:
        return ""
    return r.stdout.strip()


def put(path, text):
    """A file on the VM, its text on standard input."""
    vm(f"[IO.File]::WriteAllText('{path}', [Console]::In.ReadToEnd())", stdin=text)


def task(who, exe, args, wait_for=True, seconds=90):
    """Run a program as SYSTEM, or as a person in their own Windows session."""
    p = ("New-ScheduledTaskPrincipal -UserId SYSTEM -RunLevel Highest" if who == "SYSTEM"
         else f"New-ScheduledTaskPrincipal -UserId '{who}' -LogonType Interactive")
    name = "MyDMLab-" + secrets.token_hex(4)
    ps = (f"$a = New-ScheduledTaskAction -Execute '{exe}' -Argument '{args}'; $p = {p}; "
          "$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -AllowStartIfOnBatteries; "
          f"Register-ScheduledTask {name} -Action $a -Principal $p -Settings $s -Force | Out-Null; "
          f"Start-ScheduledTask {name}; Start-Sleep 1; ")
    if wait_for:
        ps += (f"for ($i = 0; $i -lt {seconds} -and (Get-ScheduledTask {name}).State -eq 'Running'; $i++) "
               f"{{ Start-Sleep 1 }}; ")
    vm(ps + f"Unregister-ScheduledTask {name} -Confirm:$false")


def run_as(who, line, seconds=90):
    """One command line as that person; its output."""
    n = secrets.token_hex(4)
    put(rf"{PUB}\{n}.cmd", f"@echo off\r\n{line} > {PUB}\\{n}.out 2>&1\r\n")
    task(who, "cmd.exe", rf"/c {PUB}\{n}.cmd", seconds=seconds)
    return vm(rf"Get-Content {PUB}\{n}.out -Raw -ErrorAction SilentlyContinue; "
              rf"Remove-Item {PUB}\{n}.* -Force -ErrorAction SilentlyContinue")


PIPE_PS = r"""param([string]$Pipe, [string]$In)
$req = [IO.File]::ReadAllText($In); Remove-Item $In -Force
$c = New-Object IO.Pipes.NamedPipeClientStream('.', $Pipe, [IO.Pipes.PipeDirection]::InOut)
try { $c.Connect(15000) } catch { '{"error":"no pipe"}'; exit }
$b = [Text.Encoding]::UTF8.GetBytes($req.Trim() + "`n"); $c.Write($b, 0, $b.Length); $c.Flush()
(New-Object IO.StreamReader($c)).ReadLine()
"""


def pipe(who, name, req, seconds=90):
    """One request to the agent: as SYSTEM to the sign-in pipe, as a person to the local one."""
    f = (DIR if who == "SYSTEM" else PUB) + rf"\{secrets.token_hex(4)}.json"
    put(f, json.dumps(dict(req, v=1)))
    o = run_as(who, rf"powershell -NoProfile -ExecutionPolicy Bypass -File {PUB}\pipe.ps1 -Pipe {name} -In {f}", seconds)
    try:
        return json.loads(o)
    except ValueError:
        return {"error": o[:300]}


def tray(who="ana"):
    o = run_as(who, rf'"{DIR}\mydm-tray.exe" --sso-once')
    try:
        return json.loads(o)
    except ValueError:
        return {"status": {"state": o[:200]}, "held": []}


def session(who):
    """(session number, state) of a person's Windows session."""
    for line in vm("quser 2>$null").splitlines():
        m = re.match(r"[ >]" + re.escape(who) + r"\s+(?:\S+\s+)?(\d+)\s+(\w+)", line)
        if m:
            return int(m.group(1)), m.group(2)
    return None, ""


def up_again(before, seconds=420):
    """Wait until Windows has started again."""
    return wait(lambda: (lambda b: b and b != before)(boot_time()), seconds, 10)


def boot_time():
    return vm("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.Ticks", timeout=40)


class Tunnel:
    """The VM's loopback ports of the server and the app lead here; the browsers' DevTools there."""

    def __enter__(self):
        a = ["ssh", *SSH, "-o", "ServerAliveInterval=15", "-N"]
        for p in (19780, 19782, 19783, 19784):
            a += ["-R", f"{p}:127.0.0.1:{p}"]
        for p in PORTS.values():
            a += ["-L", f"127.0.0.1:{p}:127.0.0.1:{p}"]
        self.p = subprocess.Popen(a + ["lab@" + ip], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
        wait(lambda: vm("try { (Invoke-WebRequest -UseBasicParsing http://localhost:19780/api/versions)"
                        ".StatusCode } catch { }") == "200", 60)
        return self

    def __exit__(self, *_):
        self.p.terminate()
        self.p.wait()


# ---- the app -------------------------------------------------------------------------------------


class AppHandler(http.server.BaseHTTPRequestHandler):
    """A small OpenID Connect app: `/` sends the browser to MyDM, `/cb` shows the token's claims."""
    verifiers = {}

    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        if u.path == "/":
            s, v = secrets.token_urlsafe(16), secrets.token_urlsafe(40)
            self.verifiers[s] = v
            ch = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).decode().rstrip("=")
            p = {"response_type": "code", "client_id": S["client_id"], "redirect_uri": APP + "/cb",
                 "scope": "openid profile", "state": s, "nonce": s, "code_challenge_method": "S256",
                 "code_challenge": ch}
            self.send_response(302)
            self.send_header("Location", CONSOLE + "/sso/authorize?" + urllib.parse.urlencode(p))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        if u.path != "/cb":
            self.send_error(404)
            return
        out = {"error": q.get("error", "no code")}
        if q.get("code") and q.get("state") in self.verifiers:
            d = urllib.parse.urlencode({"grant_type": "authorization_code", "code": q["code"],
                                        "redirect_uri": APP + "/cb",
                                        "code_verifier": self.verifiers.pop(q["state"])}).encode()
            b = base64.b64encode((S["client_id"] + ":" + S["client_secret"]).encode()).decode()
            r = urllib.request.Request("http://127.0.0.1:19780/sso/token", data=d,
                                       headers={"Authorization": "Basic " + b, "Host": "localhost:19780"})
            try:
                with urllib.request.urlopen(r) as a:
                    t = json.load(a)["id_token"].split(".")[1]
                out = json.loads(base64.urlsafe_b64decode(t + "=" * (-len(t) % 4)))
            except urllib.error.HTTPError as e:
                out = {"error": e.read().decode()}
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(("<title>app</title><pre id=claims>" + json.dumps(out) + "</pre>").encode())


# ---- the browsers, over DevTools -----------------------------------------------------------------


class Ws:
    """Just enough of a WebSocket client for DevTools."""

    def __init__(self, url):
        u = urllib.parse.urlparse(url)
        self.s = socket.create_connection((u.hostname, u.port), 20)
        self.s.settimeout(60)
        self.s.sendall((f"GET {u.path} HTTP/1.1\r\nHost: {u.hostname}:{u.port}\r\nUpgrade: websocket\r\n"
                        f"Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                        f"Sec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\n\r\n").encode())
        self.buf = b""
        while b"\r\n\r\n" not in self.buf:
            self.buf += self.s.recv(4096)
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        if b" 101 " not in head.split(b"\r\n")[0]:
            raise OSError(head.decode(errors="replace")[:200])
        self.n = 0

    def take(self, n):
        while len(self.buf) < n:
            c = self.s.recv(65536)
            if not c:
                raise OSError("DevTools closed")
            self.buf += c
        r, self.buf = self.buf[:n], self.buf[n:]
        return r

    def recv(self):
        data = b""
        while True:
            a, b = self.take(2)
            n = b & 127
            if n == 126:
                n = struct.unpack(">H", self.take(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self.take(8))[0]
            part = self.take(n)
            if a & 15 in (0, 1):
                data += part
                if a & 128:
                    return json.loads(data)

    def call(self, method, **params):
        self.n += 1
        body = json.dumps({"id": self.n, "method": method, "params": params}).encode()
        mask = os.urandom(4)
        size = bytes([128 | len(body)]) if len(body) < 126 else bytes([254]) + struct.pack(">H", len(body))
        self.s.sendall(b"\x81" + size + mask + bytes(c ^ mask[i % 4] for i, c in enumerate(body)))
        while True:
            r = self.recv()
            if r.get("id") == self.n:
                return r.get("result", r)


class Browser:
    """Edge or Chrome in the person's own session, started with a new profile folder."""

    def __init__(self, name, who="ana"):
        self.port = PORTS[name]
        self.name, self.who = name, who
        prof = rf"C:\Users\{who}\AppData\Local\mydm-lab-{name}-{secrets.token_hex(3)}"
        vm(f"Get-Process {os.path.basename(EXES[name])[:-4]} -ErrorAction SilentlyContinue | Stop-Process -Force; "
           f"for ($i = 0; $i -lt 30 -and (Get-NetTCPConnection -LocalPort {self.port} -State Listen "
           "-ErrorAction SilentlyContinue); $i++) { Start-Sleep 1 }; Start-Sleep 3")
        task(who, EXES[name], f"--remote-debugging-port={self.port} --user-data-dir={prof} --no-first-run "
                              "--no-default-browser-check about:blank", wait_for=False)
        self.version = wait(lambda: self.http("/json/version"), 90) or {}
        page = wait(lambda: [t for t in self.http("/json/list") or [] if t["type"] == "page"], 30)
        if not page:
            raise SystemExit(f"{name} did not start in {who}'s session")
        self.ws = Ws(page[0]["webSocketDebuggerUrl"])

    def http(self, path):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=10) as r:
                return json.load(r)
        except (OSError, ValueError):
            return None

    def js(self, expr):
        return self.ws.call("Runtime.evaluate", expression=expr, returnByValue=True).get("result", {}).get("value")

    def open(self, fresh=True, seconds=25):
        """Open the app: its claims, or where the browser stayed. Nothing is clicked or typed."""
        if fresh:
            self.ws.call("Network.clearBrowserCookies")
        self.ws.call("Page.navigate", url="about:blank")
        self.ws.call("Page.navigate", url=APP + "/")
        c = wait(lambda: self.js("document.getElementById('claims')?.innerText"), seconds, 0.5)
        if c:
            return json.loads(c)
        return {"stayed": str(self.js("location.href")).split("?")[0],
                "page": str(self.js("document.body?.innerText"))[:200]}

    def close(self):
        vm(f"Get-Process {os.path.basename(EXES[self.name])[:-4]} -ErrorAction SilentlyContinue | Stop-Process -Force")


def signed_in(r):
    return r.get("preferred_username") == "ana"


def at_page(r):
    return str(r.get("stayed", "")).endswith("/sso/signin")


def names():
    """The browsers this VM has (with --only=<name>, that one)."""
    only = [a[7:] for a in sys.argv if a.startswith("--only=")] or list(EXES)
    return [n for n in EXES if n in only and vm(f"Test-Path '{EXES[n]}'") == "True"]


# ---- the server ----------------------------------------------------------------------------------


def api(path, body=None, method=None):
    r = urllib.request.Request("http://127.0.0.1:19780/api/v1" + path,
                               method=method or ("POST" if body is not None else "GET"),
                               data=json.dumps(body).encode() if body is not None else None,
                               headers={"Authorization": "Bearer " + S["admin"], "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(r) as a:
            return json.loads(a.read() or b"{}")
    except urllib.error.HTTPError as e:
        raise SystemExit(f"{path}: {e.code} {e.read().decode()[:500]}")


def audit(limit):
    """The newest entries first."""
    r = api(f"/audit?limit={limit}")
    return sorted(r if isinstance(r, list) else r["items"], key=lambda a: -a["id"])


def wsl(*a, stdin=None, timeout=900):
    r = subprocess.run(["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--", *a], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout, input=stdin or "")
    return (r.stdout + r.stderr).strip()


def psql(sql):
    return wsl("podman", "exec", "-i", "mdm-db", "psql", "-U", "mdm", "-d", "mdm", "-tA", stdin=sql)


def lab(cmd):
    r = subprocess.run([shutil.which("sh") or "sh", "server/deploy/lab.sh", cmd, "devsso-win"], cwd=ROOT, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"lab.sh {cmd} devsso-win: {(r.stderr + r.stdout).strip()}")


def step_up():
    lab("drop")
    lab("up")
    with open(os.path.join(LAB, "admin.txt")) as f:
        admin = f.read().strip()
    S.clear()
    S.update(admin=admin, person=f"Lab-{secrets.token_hex(9)}", other=f"Lab-{secrets.token_hex(9)}")
    ok(True, "branch test server up, signing keys and certificate authorities made")
    with open(os.path.join(LAB, "root-ca.json")) as f:
        root = json.load(f)["certificate_pem"]
    api("/settings", {"values": {"sso.mode": "mydm", "sso.device_signin": True}}, "PATCH")
    S["group"] = api("/device-groups", {"name": "PCs"})["id"]
    pid = api("/policies", {"name": "Work apps"})["id"]
    x509 = "".join(x for x in root.splitlines() if "-----" not in x)
    api(f"/policies/{pid}/versions", {"settings": [
        {"type": "desktop.ca_certificates@1", "value": {"certificates": [{"name": "Lab root", "x509": x509}]}},
        {"type": "desktop.user_signin@1", "value": {"who": "assigned_only", "offer": "always"}},
        {"type": "desktop.device_sso@1", "value": {"browsers": BROWSERS}}]})
    api(f"/device-groups/{S['group']}/policies", {"assignments": [{"policy_id": pid, "version": 1}]}, "PUT")
    uid = api("/end-users", {"username": "ana", "display_name": "Ana Tan"})["id"]
    api(f"/end-users/{uid}/password", {"password": S["person"], "must_change": False})
    app = api("/sso/apps", {"name": "Lab app", "redirect_uris": [APP + "/cb"], "allow_everyone": True,
                            "client_type": "confidential", "auth_method": "client_secret_basic",
                            "scopes": ["openid", "profile"]})
    S.update(client_id=app["client_id"], client_secret=app["client_secret"])
    save()
    ok(True, "policy, person and app made")


# ---- the steps on the VM -------------------------------------------------------------------------


def step_setup():
    vm("Stop-Service MyDMAgent -Force -ErrorAction SilentlyContinue; "
       "Set-Service MyDMAgent -StartupType Disabled -ErrorAction SilentlyContinue; "
       "Get-Process mydm-tray, mdm-tray -ErrorAction SilentlyContinue | Stop-Process -Force; "
       f"New-Item -ItemType Directory -Force '{DIR}', '{PUB}' | Out-Null; icacls {PUB} /grant '*S-1-5-32-545:(OI)(CI)M' /q | Out-Null")
    for src, dst in (("mdm-agent.exe", "mydm-agent.exe"), ("mdm-tray.exe", "mydm-tray.exe"),
                     ("mdm_credprov.dll", "mydm-credprov.dll")):
        subprocess.run(["scp", "-q", *SSH, os.path.join(BIN, src), f"lab@{ip}:C:/ProgramData/MDM-devsso/{dst}"], check=True)
    vm(rf"icacls '{DIR}\mydm-tray.exe' /grant '*S-1-5-32-545:RX' /q | Out-Null")
    put(PUB + r"\pipe.ps1", PIPE_PS)
    tok = api("/enrollment-tokens", {"platform": "windows", "device_group_id": S["group"]})["token"]
    with open(os.path.join(LAB, "ca_sha256.txt")) as f:
        ca = f.read().strip()
    put(DIR + r"\token.txt", tok)
    o = vm(rf"& '{DIR}\mydm-agent.exe' --dir '{DIR}' enroll --server {DEVICE} --token-file '{DIR}\token.txt' "
           rf"--ca-sha256 {ca} --reenroll 2>&1 | Select-Object -Last 2; Remove-Item '{DIR}\token.txt' -Force")
    devs = [d for d in api("/devices?limit=200")["items"] if d.get("status") != "retired"]
    if not ok(len(devs) == 1, f"the agent enrolled ({o[-200:]})"):
        return
    S["device"] = devs[0]["id"]
    save()
    # The tray starts with the person's session, as the packages set it up.
    vm(f"$a = New-ScheduledTaskAction -Execute cmd.exe -Argument '/c \"\"{DIR}\\mydm-agent.exe\" --dir \"{DIR}\" run > \"{DIR}\\run.log\" 2>&1\"'; "
       "$t = New-ScheduledTaskTrigger -AtStartup; $p = New-ScheduledTaskPrincipal -UserId SYSTEM -RunLevel Highest; "
       "$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -AllowStartIfOnBatteries; "
       "Register-ScheduledTask MyDMDevSso -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null; "
       "Start-ScheduledTask MyDMDevSso; $r = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'; "
       "(Get-Item $r).Property | Where-Object { (Get-ItemProperty $r).$_ -match 'm.?dm-tray' } | "
       "ForEach-Object { Remove-ItemProperty $r $_ }; "
       f"Set-ItemProperty $r MyDMTrayLab '\"{DIR}\\mydm-tray.exe\"'")
    pol = wait(lambda: vm("foreach ($b in 'Microsoft\\Edge','Google\\Chrome') { (Get-ItemProperty "
                          "\"HKLM:\\SOFTWARE\\Policies\\$b\\AutoSelectCertificateForUrls\" -ErrorAction SilentlyContinue).'1' }"), 180, 5)
    ok(pol.count(CERT) == 2, "the agent wrote the policy of Edge and Chrome: " + " ".join(pol.split()))
    ok(vm("[bool](Get-ChildItem Cert:\\LocalMachine\\Root | Where-Object Subject -match 'MyDM Lab Root')") == "True",
       "the lab root is trusted")

    # What the sign-in tile does with the name and password typed there.
    r = pipe("SYSTEM", "MyDM.Signin", {"op": "signin", "username": "ana", "password": S["person"]}, 300)
    S["account"] = r.get("account") or "ana"
    ok(r.get("result") == "ok" and S["account"] == "ana", f"ana signed in with her MyDM account ({r})")
    rows = wait(lambda: states(), 180, 5) or {}
    ok(rows and all(v.startswith(("compliant", "applied")) for v in rows.values()), f"every setting is in place ({rows})")
    # Windows signs ana in at the next start; without the first sign-in's questions.
    vm("$w = 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon'; $pw = [Console]::In.ReadToEnd().Trim(); "
       "Set-ItemProperty $w AutoAdminLogon '1'; Set-ItemProperty $w DefaultUserName 'ana'; "
       "Set-ItemProperty $w DefaultDomainName $env:COMPUTERNAME; Set-ItemProperty $w DefaultPassword $pw; "
       "Remove-ItemProperty $w AutoLogonCount, AutoLogonSID -ErrorAction SilentlyContinue; "
       "$o = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\OOBE'; New-Item $o -Force | Out-Null; "
       "Set-ItemProperty $o DisablePrivacyExperience 1 -Type DWord; "
       "Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' EnableFirstLogonAnimation 0 -Type DWord; "
       "powercfg /change monitor-timeout-ac 0; powercfg /change standby-timeout-ac 0", stdin=S["person"])
    before = boot_time()
    vm("Restart-Computer -Force", timeout=60)
    ok(up_again(before), "Windows restarted")


def states():
    """The settings of the newest report, once it has all three."""
    r = api(f"/devices/{S['device']}/reports?limit=1")
    s = {i["type"]: i["state"] + (f" ({i['detail']})" if i.get("detail") else "") for i in (r[0]["settings"] if r else [])}
    return s if len(s) >= 3 else None


def step_chrome():
    url = "https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi"
    o = vm(f"$f = '{DIR}\\chrome.msi'; Invoke-WebRequest -UseBasicParsing '{url}' -OutFile $f; "
           "$s = Get-AuthenticodeSignature $f; \"$($s.Status) $($s.SignerCertificate.Subject)\"; "
           "if ($s.Status -eq 'Valid' -and $s.SignerCertificate.Subject -match 'O=Google LLC') "
           "{ (Start-Process msiexec -ArgumentList '/i', $f, '/qn', '/norestart' -Wait -PassThru).ExitCode }; "
           "Remove-Item $f -Force", timeout=1200)
    ok("Valid" in o and "chrome" in names(), f"Chrome installed from Google's signed MSI ({' '.join(o.split())[:160]})")


def step_browser():
    num, st = wait(lambda: (lambda s: s if s[0] is not None else None)(session("ana")), 180, 5) or (None, "")
    ok(st == "Active", f"ana is signed in at the screen (session {num}, {st})")
    n = wait(lambda: vm(f"(Get-Process mydm-tray -IncludeUserName -ErrorAction SilentlyContinue).UserName") or None, 240)
    ok(str(n).lower().endswith("\\ana"), f"the tray runs as ana ({n})")
    issued = wait(lambda: [a for a in audit(300) if a["action"] == "sso.device_certificate_issued"], 180, 5)
    how = [a["detail"].get("key_protection") for a in issued or []]
    want = "tpm" if "--tpm" in sys.argv else "software"
    ok(how and how[0] == want, f"the tray got a certificate by itself, its key in: {how}")
    t = tray()
    ok(t["status"]["state"] == "active" and len(t["held"]) == 1, f"signed in to work apps ({t})")
    prov = run_as("ana", "certutil -user -store My")
    ok((TPM if want == "tpm" else SOFTWARE) in prov,
       "Windows says the same: " + "; ".join(x.strip() for x in prov.splitlines() if "Provider" in x or "xport" in x))
    thumb = re.search(r"\(sha1\):\s*([0-9a-f]{40})", prov)
    out = run_as("ana", rf"certutil -user -p lab -exportPFX My {thumb.group(1) if thumb else 'none'} {PUB}\x.pfx")
    ok(vm(rf"Test-Path {PUB}\x.pfx") == "False", "the key can't be exported: " + " ".join(out.split())[-120:])

    keys = f'certutil -user -csp "{TPM if want == "tpm" else SOFTWARE}" -key'
    ok("MyDM-work-apps-" in run_as("ana", keys), "Windows lists the key")
    for name in names():
        b = Browser(name)
        print(f"  {b.version.get('Browser')}")
        r = b.open()
        ok(signed_in(r), f"{name}: opens the app with nothing clicked or typed ({r})")
        ok("device" in r.get("amr", []) and "mfa" not in r.get("amr", []), f"{name}: the token says how: {r.get('amr')}")
        ok(signed_in(b.open()), f"{name}: again without its cookies")
        r = pipe("ana", "MyDM.Agent", {"op": "sso_signout"})
        ok(r.get("sso", {}).get("state") == "signed_out", f"{name}: Sign out of work apps ({r.get('sso', r)})")
        t = tray()
        ok(t["held"] == [], f"{name}: the certificate is gone ({t['held']})")
        ok("MyDM-work-apps-" not in run_as("ana", keys), f"{name}: and its key")
        r = b.open(fresh=False)
        ok(at_page(r), f"{name}: then the sign-in page ({r})")
        r = pipe("ana", "MyDM.Agent", {"op": "sso_signin"})
        ok(r.get("sso", {}).get("state") == "active", f"{name}: Sign in to work apps ({r.get('sso', r)})")
        t = tray()
        r = b.open()
        ok(len(t["held"]) == 1 and signed_in(r), f"{name}: the running browser signs in again ({r})")
        good = 0
        for i in range(4):
            pipe("ana", "MyDM.Agent", {"op": "sso_signout"})
            tray()
            if i % 2:
                b.open(fresh=False, seconds=5)
            pipe("ana", "MyDM.Agent", {"op": "sso_signin"})
            tray()
            good += signed_in(b.open(seconds=15))
        ok(good == 4, f"{name}: and again, {good} of 4 times")
        b.close()


def step_switch():
    num, st = session("ana")
    for name in names():
        b = Browser(name)
        ok(signed_in(b.open()), f"{name}: signed in before switching")
        task("SYSTEM", "tsdiscon.exe", str(num))
        time.sleep(25)
        ok(session("ana")[1] == "Disc", f"ana's session is in the background ({session('ana')})")
        r = b.open(fresh=False)
        ok(at_page(r), f"{name}: the sign-in page, also with the browser's old cookies ({r})")
        t = tray()
        ok(t["status"]["state"] != "active", f"{name}: the tray can't start it from the background ({t['status']})")
        task("SYSTEM", "tscon.exe", f"{num} /dest:console")
        ok(wait(lambda: session("ana")[1] == "Active", 30), "ana is back at the screen")
        ok(wait(lambda: tray()["status"]["state"] == "active", 90, 5), f"{name}: signed in to work apps again by itself")
        r = b.open()
        ok(signed_in(r), f"{name}: the running browser signs in again ({r})")
        b.close()


def rdp(user, password):
    """A remote desktop session from the container; the password on standard input."""
    p = subprocess.Popen(["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--", "podman", "exec", "-i", CT, "xvfb-run", "-a",
                          "xfreerdp", f"/v:{ip}", f"/u:{user}", "/cert:ignore", "/size:1280x800", "/from-stdin"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    p.stdin.write(f"{password}\n".encode())
    p.stdin.flush()
    return p


def rdp_end(p):
    wsl("podman", "exec", CT, "pkill", "xfreerdp")
    p.stdin.close()
    try:
        p.wait(20)
    except subprocess.TimeoutExpired:
        p.kill()


def step_rdp():
    vm("Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' fDenyTSConnections 0; "
       "Enable-NetFirewallRule -Group '@FirewallAPI.dll,-28752'; "
       "$pw = ConvertTo-SecureString ([Console]::In.ReadToEnd().Trim()) -AsPlainText -Force; "
       "if (-not (Get-LocalUser ben -ErrorAction SilentlyContinue)) { New-LocalUser ben -Password $pw | Out-Null; "
       "Add-LocalGroupMember -SID S-1-5-32-545 -Member ben }; "
       "Add-LocalGroupMember -SID S-1-5-32-555 -Member ben, ana -ErrorAction SilentlyContinue", stdin=S["other"])
    wsl("podman", "rm", "-f", CT)
    wsl("podman", "run", "-d", "--name", CT, "docker.io/library/debian:bookworm", "sleep", "infinity")
    wsl("podman", "exec", CT, "sh", "-c", "apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q "
        "--no-install-recommends freerdp2-x11 xvfb xauth procps", timeout=1200)
    num, st = session("ana")
    if session("ben")[0] is not None:
        vm(f"logoff {session('ben')[0]}")
    if st != "Active":  # an earlier run stopped halfway
        task("SYSTEM", "tscon.exe", f"{num} /dest:console")
        wait(lambda: tray()["status"]["state"] == "active", 90, 5)
    b = Browser("edge")
    ok(signed_in(b.open()), "edge: signed in at the screen")

    # Another person uses the PC over remote desktop.
    task("SYSTEM", "tsdiscon.exe", str(num))
    p = rdp("ben", S["other"])
    ok(wait(lambda: session("ben")[1] == "Active", 120, 5), f"ben is signed in over remote desktop ({session('ben')})")
    time.sleep(25)
    r = b.open(fresh=False)
    ok(at_page(r), f"edge: ana's browser in the background gets the sign-in page ({r})")
    t = tray("ben")
    ok(t["status"]["state"] == "not_linked" and t["held"] == [],
       f"ben, an account MyDM doesn't know, is not signed in to work apps ({t})")
    n = session("ben")[0]
    if n is not None:
        vm(f"logoff {n}")
    rdp_end(p)

    # Ana herself, over remote desktop, then back at the screen.
    p = rdp("ana", S["person"])
    ok(wait(lambda: session("ana")[1] == "Active", 120, 5), f"ana is signed in over remote desktop ({session('ana')})")
    ok("rdp" in vm("quser ana").lower(), "her session is the remote one now")
    ok(wait(lambda: tray()["status"]["state"] == "active", 90, 5), "she is signed in to work apps there")
    r = b.open()
    ok(signed_in(r), f"edge: the running browser signs in ({r})")
    rdp_end(p)
    ok(wait(lambda: session("ana")[1] == "Disc", 60), "the remote desktop connection closed")
    time.sleep(25)
    r = b.open(fresh=False)
    ok(at_page(r), f"edge: then the sign-in page ({r})")
    task("SYSTEM", "tscon.exe", f"{num} /dest:console")
    ok(wait(lambda: tray()["status"]["state"] == "active", 90, 5), "back at the screen: signed in again")
    b.close()


def step_signout():
    num, _ = session("ana")
    vm(f"logoff {num}")
    ok(wait(lambda: session("ana")[0] is None, 60), "ana signed out of Windows")
    ended = wait(lambda: [a["detail"] for a in audit(3)
                          if a["action"] == "sso.device_session_ended" and a["detail"]["reason"] == "os_signout"], 60)
    ok(ended, f"the server ended her session ({ended})")
    acts = {a["action"] for a in audit(500)}
    ok({"sso.device_session_started", "sso.device_certificate_issued", "sso.device_session_ended",
        "sso.device_certificate_revoked"} <= acts, "starts, certificates and endings are in the audit log")
    log = vm(f"Get-Content '{DIR}\\run.log' -Raw")
    ok(S["person"] not in log and S["person"] not in vm(f"Get-ChildItem '{DIR}' -File -Filter *.json | Get-Content -Raw"),
       "no password in the agent's log and files")


def step_down():
    lab("drop")
    wsl("podman", "rm", "-f", CT)
    shutil.rmtree(LAB, ignore_errors=True)


STEPS = {"up": step_up, "setup": step_setup, "chrome": step_chrome, "browser": step_browser, "switch": step_switch,
         "rdp": step_rdp, "signout": step_signout, "down": step_down}

if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    words = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(words) < 2 or any(s not in STEPS for s in words[1:]):
        raise SystemExit(__doc__)
    ip = words[0]
    if os.path.exists(os.path.join(LAB, "state.json")):
        with open(os.path.join(LAB, "state.json")) as f:
            S.update(json.load(f))
    http_app = None
    for s in words[1:]:
        print(f"== {s}", flush=True)
        if s in ("up", "down"):
            STEPS[s]()
            continue
        if http_app is None:
            http_app = http.server.ThreadingHTTPServer(("127.0.0.1", 19784), AppHandler)
            threading.Thread(target=http_app.serve_forever, daemon=True).start()
        with Tunnel():
            STEPS[s]()
    print(f"{passed}/{passed + failed} passed")
    sys.exit(1 if failed else 0)
