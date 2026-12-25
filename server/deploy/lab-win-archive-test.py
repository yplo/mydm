# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: apps from zip files and single programs on a Windows VM (`windows.archive_app@1`,
docs/contracts/v1.md §64, docs/design/archive-apps-and-script-packages.md).

    sh server/deploy/lab.sh build archive && sh server/deploy/lab.sh up archive
    python server/deploy/lab-win-archive-test.py <vm ip> <dir with mdm-agent.exe>

LAB=<topic> uses another branch server that is already up. A second agent runs as SYSTEM beside the
VM's own, enrolled through an SSH reverse tunnel. The test programs are compiled on this PC with the
.NET Framework's own compiler; nothing is downloaded. Checks: the server refuses an unsafe zip; a zip
is unpacked, found through the machine's PATH and the Start menu, and listed under Installed apps;
ordinary people can run but not change it; changed and deleted files come back; an update while the
old version runs leaves that program alone and cleans up once it ends; a single program works the
same way; with the settings gone everything is removed and PATH is as before.

Prints PASS / FAIL lines and a total, and always removes what it made.
"""
import base64
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.request
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
KEY = os.path.join(os.environ.get("LAB_MAIN", "F:/Development/mydm"), ".lab", "vm_ed25519")
LAB = os.environ.get("LAB", "archive")
PORT = int(re.search(r"^API_PORT=(\d+)", open(os.path.join(ROOT, "server", "deploy", "labs", LAB + ".env")).read(), re.M)[1])
API = f"http://127.0.0.1:{PORT}/api/v1"
DEVICE_PORT = PORT + 1
ADMIN = open(os.path.join(ROOT, f".lab-{LAB}", "admin.txt")).read().strip()
IP, BINS = sys.argv[1], sys.argv[2]
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
CSC = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
DIR, BIN = r"C:\ProgramData\MDM-archive", r"C:\ProgramData\MDM-archive-bin"
SOCK = r"\\.\pipe\MyDM.ArchiveLab"
APPS = r"C:\Program Files\MyDM Apps"
MENU = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs"
UNINSTALL = r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
TASK = "MyDMArchiveAgent"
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
    text = vm(f"powershell -NoProfile -ExecutionPolicy Bypass -File {BIN}\\ask.ps1 MyDM.ArchiveLab {BIN}\\ask.json")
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
    return [(x.get("id"), x.get("state"), x.get("detail")) for x in s.get("settings", []) if x.get("type", "").startswith("windows.archive_app")]


# ---- The test programs ------------------------------------------------------------------------------

def program(name, version):
    """A program that says its name and version, and with `wait` stays open for ten minutes."""
    with tempfile.TemporaryDirectory() as d:
        src, exe = os.path.join(d, "p.cs"), os.path.join(d, "p.exe")
        with open(src, "w") as f:
            f.write("class P { static void Main(string[] a) { System.Console.WriteLine(\"" + name + " " + version + "\");"
                    " if (a.Length > 0 && a[0] == \"wait\") System.Threading.Thread.Sleep(600000); } }")
        subprocess.run([CSC, "/nologo", "/platform:anycpu", "/out:" + exe, src], check=True, stdout=subprocess.DEVNULL)
        return open(exe, "rb").read()


def archive(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for n, data in files.items():
            z.writestr(n, data)
    return b.getvalue()


def tool(v):
    return archive({f"labtool-{v}/bin/labtool.exe": program("labtool", v), f"labtool-{v}/readme.txt": f"Lab tool {v}\n",
                    f"labtool-{v}/data/words.txt": "one\ntwo\n"})


def machine_path():
    return vm("(Get-Item 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment')"
              ".GetValue('Path', '', 'DoNotExpandEnvironmentNames')")


def says(command):
    """What a command answers in a new session, found through the machine's PATH alone."""
    return vm("$env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine'); "
              f"try {{ & {command} }} catch {{ 'not found' }}").strip()


def exists(path):
    return vm(f"Test-Path -LiteralPath '{path}'") == "True"


def shown(folder):
    return vm(f"(Get-ItemProperty '{UNINSTALL}\\MyDM-app-{folder}' -ErrorAction SilentlyContinue).DisplayVersion")


def publish(values):
    s = [{"type": "windows.archive_app@1", "id": v["folder"], "value": v} for v in values]
    s.append({"type": "mdm.agent_ui@1", "value": {"show_settings": "full"}})
    v = api(f"/policies/{policy}/versions", {"settings": s})
    api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": policy, "version": v["version"], "priority": 10}]}, "PUT")
    ask({"op": "sync_now"})


group = policy = dev = None
clean = True
tunnel = subprocess.Popen(["ssh", *OPTS, "-o", "ServerAliveInterval=15", "-N", "-R", f"{DEVICE_PORT}:127.0.0.1:{DEVICE_PORT}", f"lab@{IP}"],
                          stdin=subprocess.DEVNULL)
try:
    time.sleep(3)
    if exists(APPS):
        clean = False
        raise RuntimeError(f"{APPS} exists on this VM already: look at it first")
    before = machine_path()
    try:
        api("/apps/archive", raw=archive({"../evil.exe": b"MZ"}), filename="evil-1.0.zip")
        ok(False, "a zip that leaves its folder is refused")
    except RuntimeError as e:
        ok(": 400 " in str(e), f"a zip that leaves its folder is refused ({str(e)[-90:]})")
    values = []
    for v in ("1.0.0", "1.1.0"):
        up = api("/apps/archive", raw=tool(v), filename=f"labtool-{v}-win64.zip")
        x = up["setting"]
        x["shortcuts"] = [{"path": "bin/labtool.exe", "name": "MyDM Lab Tool", "args": "wait"}]
        x["uninstall_on_removal"] = True
        values.append(x)
    ok(values[0]["root"] == "labtool-1.0.0" and values[0]["commands"] == [{"path": "bin/labtool.exe", "name": "labtool"}]
       and values[0]["version"] == "1.0.0", f"the upload finds the program ({values[0]['commands']}, root {values[0]['root']})")
    one = api("/apps/archive", raw=program("labone", "2.0"), filename="labone-2.0.exe")["setting"]
    one["uninstall_on_removal"] = True

    stamp = time.strftime("%H%M%S")
    group = api("/device-groups", {"name": f"Zip apps {stamp}"})["id"]
    policy = api("/policies", {"name": f"Zip apps {stamp}"})["id"]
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

    # A zip and a single program.
    publish([values[0], one])
    ok(wait(lambda: says("labtool") == "labtool 1.0.0"), f"the zip's command runs from any folder ({says('labtool')}; {states()})")
    ok(wait(lambda: says("labone") == "labone 2.0"), f"the single program's too ({says('labone')})")
    ok(shown("labtool") == "1.0.0" and shown("labone") == "2.0", "both are listed under Installed apps")
    link = vm(f"$s = (New-Object -ComObject WScript.Shell).CreateShortcut('{MENU}\\MyDM Lab Tool.lnk'); $s.TargetPath + ' ' + $s.Arguments")
    ok(link == APPS + r"\labtool\current\bin\labtool.exe wait", f"the Start menu entry points at the version in use ({link})")
    acl = vm(f"(Get-Acl -LiteralPath '{APPS}\\labtool\\current\\bin\\labtool.exe').Access | ForEach-Object {{ \"$($_.IdentityReference)=$($_.FileSystemRights)\" }}")
    users = [l for l in acl.split("\n") if l.startswith("BUILTIN\\Users=")]
    ok(users and not re.search("Write|Modify|FullControl", " ".join(users)), f"ordinary people can run but not change it ({users})")
    ok(machine_path().startswith(before.rstrip(";")), "the machine's PATH keeps what it had, in its place")

    # Changed and deleted files.
    vm(f"Set-Content '{APPS}\\labtool\\1.0.0\\data\\words.txt' 'other'; Remove-Item '{APPS}\\labtool\\1.0.0\\readme.txt'; Remove-Item '{MENU}\\MyDM Lab Tool.lnk'")
    ok(wait(lambda: vm(f"Get-Content -Raw '{APPS}\\labtool\\current\\data\\words.txt'").split() == ["one", "two"]
            and exists(f"{APPS}\\labtool\\current\\readme.txt") and exists(f"{MENU}\\MyDM Lab Tool.lnk")),
       "a changed file, a deleted file and the Start menu entry come back")

    # An update while the old version runs.
    vm(f"([wmiclass]'Win32_Process').Create('\"{APPS}\\labtool\\1.0.0\\bin\\labtool.exe\" wait') | Out-Null")
    publish([values[1], one])
    ok(wait(lambda: says("labtool") == "labtool 1.1.0"), f"the update is used at once ({says('labtool')}; {states()})")
    runs = vm("@(Get-CimInstance Win32_Process -Filter \"Name='labtool.exe'\" | ForEach-Object { $_.ExecutablePath }) -join ' | '")
    ok(runs.lower() == (APPS + r"\labtool\1.0.0\bin\labtool.exe").lower() and exists(APPS + r"\labtool\1.0.0\bin\labtool.exe"),
       f"the running program was left alone, and its files too ({runs})")
    ok(any("still running" in (d or "") for _, _, d in states()), f"and the agent says so ({states()})")
    vm("Stop-Process -Name labtool -Force")
    ok(wait(lambda: not exists(APPS + r"\labtool\1.0.0")), "the old version's files go once the program has ended")
    left = vm(f"@(Get-ChildItem '{APPS}\\labtool' -Force -Directory).Name -join ' '")
    ok(shown("labtool") == "1.1.0" and left == "1.1.0 current", f"only the new version is left ({shown('labtool')}: {left})")
    inv = json.dumps(api(f"/devices/{dev}/inventory"))
    ok("labtool" in inv and "1.1.0" in inv, "the server's inventory lists the new version") if "labtool" in inv else \
        print("  (the inventory comes every few hours: not here yet)")

    # The settings gone.
    publish([])
    ok(wait(lambda: not exists(APPS + r"\labtool") and not exists(APPS + r"\labone")), "with the settings gone both apps are removed")
    ok(machine_path() == before, "PATH is exactly as before")
    ok(not exists(f"{MENU}\\MyDM Lab Tool.lnk") and shown("labtool") == "" and shown("labone") == "", "no Start menu or Installed apps entry stays")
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
           f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{BIN}*' -or $_.Name -eq 'labtool.exe' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}; "
           f"Unregister-ScheduledTask {TASK} -Confirm:$false -ErrorAction SilentlyContinue; "
           f"Start-Sleep 2; Remove-Item -Recurse -Force '{DIR}','{BIN}' -ErrorAction SilentlyContinue")
        if clean:
            left = vm(f"@(Get-ChildItem '{APPS}' -ErrorAction SilentlyContinue).Name -join ' '")
            if left:
                print(f"left on the VM in {APPS}: {left}", flush=True)
            else:
                vm(f"Remove-Item '{APPS}' -ErrorAction SilentlyContinue")
        if group:
            time.sleep(3)
            api(f"/device-groups/{group}", method="DELETE")
    except Exception as e:  # cleanup is best effort; say what was left
        print(f"cleanup: {e}", flush=True)
    tunnel.terminate()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
