# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: MSIX packages on a Windows 11 VM (`windows.msix_app@1`, docs/contracts/v1.md section 69,
docs/design/msix-apps.md).

    sh server/deploy/lab.sh build msix && sh server/deploy/lab.sh up msix
    python server/deploy/lab-win-msix-test.py <vm ip> <dir with mdm-agent.exe>

LAB=<topic> uses another branch server that is already up. A second agent runs as SYSTEM beside the
VM's own, enrolled through an SSH reverse tunnel. This PC makes the test packages with the Windows
SDK's makeappx and signtool, and a throwaway certificate from Git's openssl that never enters this
PC's certificate stores; nothing is downloaded. Checks: the server refuses an unsigned and a changed
package; an app signed with an unknown certificate fails in plain words; with the certificate sent by
policy it is installed for everyone; an update goes up and never down; a bundle works; an app that
was there before stays; with the settings gone MyDM's own apps are removed.

Prints PASS / FAIL lines and a total, and always removes what it made.
"""
import base64
import glob
import io
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.request
import zipfile
import zlib

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
KEY = os.path.join(os.environ.get("LAB_MAIN", "F:/Development/mydm"), ".lab", "vm_ed25519")
LAB = os.environ.get("LAB", "msix")
PORT = int(re.search(r"^API_PORT=(\d+)", open(os.path.join(ROOT, "server", "deploy", "labs", LAB + ".env")).read(), re.M)[1])
API = f"http://127.0.0.1:{PORT}/api/v1"
DEVICE_PORT = PORT + 1
ADMIN = open(os.path.join(ROOT, f".lab-{LAB}", "admin.txt")).read().strip()
IP, BINS = sys.argv[1], sys.argv[2]
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
CSC = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
DIR, BIN = r"C:\ProgramData\MDM-msix", r"C:\ProgramData\MDM-msix-bin"
SOCK = r"\\.\pipe\MyDM.MsixLab"
MARKS = r"HKLM:\SOFTWARE\MyDM\MsixApps"
TASK = "MyDMMsixAgent"
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)
    return cond


def vm(cmd, timeout=300, stdin=None):
    extra = {"input": stdin.encode()} if stdin is not None else {"stdin": subprocess.DEVNULL}
    r = subprocess.run(["ssh", *OPTS, f"lab@{IP}", cmd], capture_output=True, timeout=timeout, **extra)
    return (r.stdout.decode(errors="replace").strip() or r.stderr.decode(errors="replace").strip()).replace("\r", "")


def put(path, text):
    code = base64.b64encode(text.encode()).decode()
    vm(f"[IO.File]::WriteAllBytes('{path}', [Convert]::FromBase64String([Console]::In.ReadToEnd()))", stdin=code)


def api(path, body=None, method=None, raw=None, filename=""):
    head = {"Authorization": f"Bearer {ADMIN}", "Content-Type": "application/octet-stream" if raw else "application/json"}
    if filename:
        head["X-Filename"] = filename
    req = urllib.request.Request(API + path, method=method or ("POST" if body is not None or raw else "GET"),
                                 data=raw or (json.dumps(body).encode() if body is not None else None), headers=head)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{path}: {e.code} {e.read().decode(errors='replace')[:300]}") from None


ASK_PS1 = r"""param([string]$Pipe, [string]$Request)
$p = New-Object IO.Pipes.NamedPipeClientStream('.', $Pipe, [IO.Pipes.PipeDirection]::InOut)
$p.Connect(20000)
$w = New-Object IO.StreamWriter($p); $r = New-Object IO.StreamReader($p)
$w.WriteLine([IO.File]::ReadAllText($Request)); $w.Flush(); $r.ReadLine(); $p.Dispose()
"""


def ask(req):
    put(BIN + r"\ask.json", json.dumps(dict(req, v=1)))
    text = vm(f"powershell -NoProfile -ExecutionPolicy Bypass -File {BIN}\\ask.ps1 MyDM.MsixLab {BIN}\\ask.json")
    try:
        return json.loads(text.splitlines()[-1])
    except (ValueError, IndexError):
        return {"client": text[-300:]}


def wait(f, seconds=150):
    """Until `f` answers something, with a round asked for in between."""
    end = time.time() + seconds
    while time.time() < end:
        v = f()
        if v:
            return v
        ask({"op": "sync_now"})
        time.sleep(4)
    return None


def states():
    """What the agent says about each of this test's settings."""
    s = ask({"op": "status"}).get("status") or {}
    return [(x.get("id"), x.get("state"), x.get("detail")) for x in s.get("settings", []) if x.get("type", "").startswith("windows.msix_app")]


# ---- The test packages ------------------------------------------------------------------------------

PUBLISHER = "CN=MyDM Lab Packages"
NAME = "MyDM.LabNotes"


def sdk(tool):
    found = sorted(glob.glob(rf"C:\Program Files (x86)\Windows Kits\10\bin\10.*\x64\{tool}.exe"))
    if not found:
        raise RuntimeError(f"{tool}.exe of the Windows SDK isn't on this PC")
    return found[-1]


def run(*args, cwd=None):
    r = subprocess.run(args, cwd=cwd, capture_output=True, stdin=subprocess.DEVNULL)
    if r.returncode:
        raise RuntimeError(f"{os.path.basename(args[0])}: {(r.stdout + r.stderr).decode(errors='replace')[-400:]}")


def png(size):
    """A blue square, since every package needs its pictures."""
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    rows = (b"\0" + b"\x1f\x6f\xeb" * size) * size
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


def certificate(d):
    """A throwaway root and a code signing certificate from it: its .pfx for signtool, the root's
    base64 DER for the policy."""
    ssl = os.environ.get("OPENSSL", r"C:\Program Files\Git\mingw64\bin\openssl.exe")
    conf = os.path.join(d, "c.cnf")
    with open(conf, "w") as f:
        f.write("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=unused\n"
                "[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
                "[leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n")
    root_key, root, key, csr, crt, pfx = (os.path.join(d, n) for n in ("rk.pem", "r.pem", "k.pem", "c.csr", "c.pem", "c.pfx"))
    run(ssl, "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-days", "30", "-config", conf, "-extensions", "ca",
        "-subj", "/CN=MyDM Lab Root", "-keyout", root_key, "-out", root)
    run(ssl, "req", "-new", "-newkey", "rsa:2048", "-sha256", "-nodes", "-config", conf, "-subj", "/CN=MyDM Lab Packages", "-keyout", key, "-out", csr)
    run(ssl, "x509", "-req", "-in", csr, "-CA", root, "-CAkey", root_key, "-CAcreateserial", "-days", "30", "-sha256",
        "-extfile", conf, "-extensions", "leaf", "-out", crt)
    run(ssl, "pkcs12", "-export", "-inkey", key, "-in", crt, "-certfile", root, "-out", pfx, "-passout", "pass:")
    return pfx, "".join(l for l in open(root).read().splitlines() if not l.startswith("-----"))


def package(d, name, version, sign=None):
    """A desktop program as an MSIX package."""
    src = os.path.join(d, f"{name}-{version}")
    os.makedirs(os.path.join(src, "Assets"))
    with open(os.path.join(d, "p.cs"), "w") as f:
        f.write("class P { static void Main() { System.Console.WriteLine(\"" + f"{name} {version}" + "\"); } }")
    run(CSC, "/nologo", "/platform:x64", "/out:" + os.path.join(src, "app.exe"), os.path.join(d, "p.cs"))
    for n, size in (("logo44", 44), ("logo150", 150), ("store", 50)):
        with open(os.path.join(src, "Assets", n + ".png"), "wb") as f:
            f.write(png(size))
    with open(os.path.join(src, "AppxManifest.xml"), "w", encoding="utf-8") as f:
        f.write(f"""<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
  xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
  xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities" IgnorableNamespaces="uap rescap">
  <Identity Name="{name}" Publisher="{PUBLISHER}" Version="{version}" ProcessorArchitecture="x64"/>
  <Properties><DisplayName>{name}</DisplayName><PublisherDisplayName>MyDM Lab</PublisherDisplayName><Logo>Assets\\store.png</Logo></Properties>
  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.26100.0"/></Dependencies>
  <Resources><Resource Language="en-us"/></Resources>
  <Applications><Application Id="App" Executable="app.exe" EntryPoint="Windows.FullTrustApplication">
    <uap:VisualElements DisplayName="{name}" Description="{name}" BackgroundColor="transparent" Square150x150Logo="Assets\\logo150.png" Square44x44Logo="Assets\\logo44.png"/>
  </Application></Applications>
  <Capabilities><rescap:Capability Name="runFullTrust"/></Capabilities>
</Package>""")
    out = os.path.join(d, f"{name}-{version}.msix")
    run(sdk("makeappx"), "pack", "/o", "/d", src, "/p", out)
    return signed(out, sign)


def signed(path, pfx):
    if pfx:
        run(sdk("signtool"), "sign", "/fd", "SHA256", "/f", pfx, path)
    return open(path, "rb").read()


def bundle(d, name, version, pfx):
    inside = os.path.join(d, f"{name}-bundle")
    os.makedirs(inside)
    with open(os.path.join(inside, "x64.msix"), "wb") as f:
        f.write(package(d, name, version, pfx))
    out = os.path.join(d, f"{name}-{version}.msixbundle")
    run(sdk("makeappx"), "bundle", "/o", "/bv", version, "/d", inside, "/p", out)
    return signed(out, pfx)


def changed(data):
    """The package with another display name in its manifest, its signature kept."""
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as z, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as w:
        for n in z.namelist():
            b = z.read(n)
            w.writestr(n, b.replace(b"MyDM Lab<", b"Somebody<") if n == "AppxManifest.xml" else b)
    return out.getvalue()


def upload(data, filename):
    r = api("/apps/desktop", raw=data, filename=filename)
    if r.get("setting_type") != "windows.msix_app@1":
        raise RuntimeError(f"{filename}: the upload answered {r.get('setting_type')}")
    r["setting"]["uninstall_on_removal"] = True
    return r["setting"]


def refused(data, filename, what):
    try:
        api("/apps/desktop", raw=data, filename=filename)
        ok(False, what)
    except RuntimeError as e:
        ok(": 400 " in str(e), f"{what} ({str(e)[-120:]})")


def provisioned(name):
    """The versions of an app Windows gives everyone."""
    return vm(f"@(Get-AppxProvisionedPackage -Online | Where-Object {{ $_.DisplayName -eq '{name}' }} | ForEach-Object {{ $_.Version }}) -join ' '")


def remove_all(name):
    vm(f"Get-AppxProvisionedPackage -Online | Where-Object {{ $_.DisplayName -eq '{name}' }} | ForEach-Object {{ Remove-AppxProvisionedPackage -Online -AllUsers -PackageName $_.PackageName | Out-Null }}; "
       f"Get-AppxPackage -AllUsers -Name '{name}' | Remove-AppxPackage -AllUsers")


def publish(values, root=None):
    s = [{"type": "windows.msix_app@1", "id": v["name"], "value": v} for v in values]
    if root:
        s.append({"type": "desktop.ca_certificates@1", "value": {"certificates": [{"name": "MyDM Lab Root", "x509": root}]}})
    s.append({"type": "mdm.agent_ui@1", "value": {"show_settings": "full"}})
    v = api(f"/policies/{policy}/versions", {"settings": s})
    api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": policy, "version": v["version"], "priority": 10}]}, "PUT")
    ask({"op": "sync_now"})


BUNDLED, THERE = NAME + "Bundle", NAME + "Before"
group = policy = dev = None
clean = True
work = tempfile.TemporaryDirectory()
tunnel = subprocess.Popen(["ssh", *OPTS, "-o", "ServerAliveInterval=15", "-N", "-R", f"{DEVICE_PORT}:127.0.0.1:{DEVICE_PORT}", f"lab@{IP}"],
                          stdin=subprocess.DEVNULL)
try:
    time.sleep(3)
    if provisioned(NAME) or provisioned(BUNDLED) or provisioned(THERE):
        clean = False
        raise RuntimeError("the test's apps are on this VM already: look at it first")
    pfx, root = certificate(work.name)
    refused(package(work.name, NAME + "Unsigned", "1.0.0.0"), "unsigned.msix", "an unsigned package is refused")
    one, two = (package(work.name, NAME, v, pfx) for v in ("1.0.0.0", "1.10.0.0"))
    refused(changed(one), "changed.msix", "a package changed after it was signed is refused")
    first, second = upload(one, "notes-1.msix"), upload(two, "notes-2.msix")
    ok(first["version"] == "1.0.0.0" and first["package_family_name"].startswith(NAME + "_"), f"the upload reads the package ({first['package_family_name']})")
    bundled = upload(bundle(work.name, BUNDLED, "2.0.0.0", pfx), "bundle.msixbundle")
    ok(bundled["kind"] == "bundle", "and a bundle")
    before = package(work.name, THERE, "1.0.0.0", pfx)
    there = upload(before, "before.msix")

    stamp = time.strftime("%H%M%S")
    group = api("/device-groups", {"name": f"MSIX apps {stamp}"})["id"]
    policy = api("/policies", {"name": f"MSIX apps {stamp}"})["id"]
    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group, "max_uses": 1})["token"]
    vm(f"New-Item -ItemType Directory -Force '{BIN}' | Out-Null")
    subprocess.run(["scp", "-q", *OPTS, os.path.join(BINS, "mdm-agent.exe"), f"lab@{IP}:{BIN.replace(chr(92), '/')}/mdm-agent.exe"],
                   check=True, stdin=subprocess.DEVNULL)
    put(BIN + r"\ask.ps1", ASK_PS1)
    put(BIN + r"\token", token)
    print("  " + vm(f"& '{BIN}\\mdm-agent.exe' --dir '{DIR}' enroll --server http://127.0.0.1:{DEVICE_PORT} --token-file '{BIN}\\token' --allow-http 2>&1 | "
                    f"Select-Object -Last 1; Remove-Item '{BIN}\\token'"))
    put(BIN + r"\agent.cmd", f"@echo off\r\nset MDM_AGENT_SOCKET={SOCK}\r\n\"{BIN}\\mdm-agent.exe\" --dir \"{DIR}\" run > \"{BIN}\\agent.log\" 2>&1\r\n")
    vm(f"schtasks /Create /F /TN {TASK} /SC ONCE /ST 23:59 /RU SYSTEM /RL HIGHEST /TR \"{BIN}\\agent.cmd\" | Out-Null; schtasks /Run /TN {TASK} | Out-Null")
    dev = json.loads(vm(f"Get-Content -Raw '{DIR}\\state.json'")).get("device_id")
    ok(bool(dev), f"the copy enrolled ({dev})")
    time.sleep(5)

    # A certificate the device doesn't trust.
    publish([first])
    ok(wait(lambda: any(st == "failed" and "trust the certificate" in (d or "") for _, st, d in states())), f"an unknown certificate fails in plain words ({states()})")
    ok(not provisioned(NAME) and vm(f"Test-Path '{MARKS}\\{first['package_family_name']}'") == "False", "and nothing is left of it")

    # With the certificate.
    publish([first, bundled], root)
    ok(wait(lambda: provisioned(NAME) == "1.0.0.0"), f"with the certificate the app is there for everyone ({provisioned(NAME)}; {states()})")
    ok(wait(lambda: provisioned(BUNDLED) == "2.0.0.0"), f"the bundle too ({provisioned(BUNDLED)}; {states()})")

    # Somebody installed this one before MyDM.
    code = os.path.join(work.name, "before.msix")
    with open(code, "wb") as f:
        f.write(before)
    subprocess.run(["scp", "-q", *OPTS, code, f"lab@{IP}:{BIN.replace(chr(92), '/')}/before.msix"], check=True, stdin=subprocess.DEVNULL)
    vm(f"Add-AppxProvisionedPackage -Online -SkipLicense -PackagePath '{BIN}\\before.msix' | Out-Null")
    ok(provisioned(THERE) == "1.0.0.0", "an app is put on the PC by hand")

    # Up, never down.
    publish([second, bundled, there], root)
    ok(wait(lambda: provisioned(NAME) == "1.10.0.0"), f"the update is installed ({provisioned(NAME)}; {states()})")
    ok(wait(lambda: any(i == THERE and st in ("applied", "compliant") for i, st, _ in states())), f"the app put there by hand meets the policy ({states()})")
    publish([first, bundled, there], root)
    ok(wait(lambda: any("newer than 1.0.0.0" in (d or "") for _, _, d in states())), f"an older version in the policy changes nothing ({states()})")
    ok(provisioned(NAME) == "1.10.0.0", "the newer one is still there")

    # The settings gone.
    publish([], root)
    ok(wait(lambda: not provisioned(NAME) and not provisioned(BUNDLED)), "with the settings gone MyDM's apps are removed")
    ok(provisioned(THERE) == "1.0.0.0", "the app put there by hand stays")
except BaseException:
    traceback.print_exc()
    failed += 1
finally:
    try:
        print("--- agent log ---\n" + vm(f"Get-Content '{BIN}\\agent.log' -Tail 12"), flush=True)
        if dev:
            u = api(f"/devices/{dev}/commands", {"type": "unenroll", "params": {"keep_agent": True}})
            end = time.time() + 90
            while time.time() < end and any(x.get("id") == u.get("id") and x.get("status") in ("queued", "pending", "sent")
                                            for x in api(f"/devices/{dev}/commands") or []):
                ask({"op": "sync_now"})
                time.sleep(4)
        vm(f"Stop-ScheduledTask {TASK} -ErrorAction SilentlyContinue; "
           f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{BIN}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}; "
           f"Unregister-ScheduledTask {TASK} -Confirm:$false -ErrorAction SilentlyContinue; "
           f"Start-Sleep 2; Remove-Item -Recurse -Force '{DIR}','{BIN}' -ErrorAction SilentlyContinue")
        if clean:
            for name in (NAME, BUNDLED, THERE):
                remove_all(name)
        if group:
            time.sleep(3)
            api(f"/device-groups/{group}", method="DELETE")
    except Exception as e:  # cleanup is best effort; say what was left
        print(f"cleanup: {e}", flush=True)
    tunnel.terminate()
    work.cleanup()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
