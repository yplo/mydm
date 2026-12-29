# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: network drives and shortcuts on a Windows VM (`windows.mapped_drives@1`,
`windows.shortcuts@1`, docs/contracts/v1.md §74, docs/design/windows-group-policy-without-a-domain.md).

    sh server/deploy/lab.sh build drives && sh server/deploy/lab.sh up drives
    python server/deploy/lab-win-drives-test.py <vm ip> <dir with mdm-agent.exe, mdm-tray.exe>

LAB=<topic> uses another branch server that is already up. The user `lab` must be signed in at the
VM's desktop. A second agent runs as SYSTEM beside the VM's own, enrolled through an SSH reverse
tunnel, and this branch's tray runs in the lab user's session in place of the VM's. The VM shares a
folder with itself, so no other machine is needed. Checks: unsafe values are refused at publish; the
drives appear in the person's session with their names, also for a folder below the share; a letter
in use and a server that isn't there don't break the rest; a drive taken away comes back; Windows
remembers nothing; shortcuts open what they should, come back after being changed, and one MyDM
didn't make is left alone; with the settings gone only MyDM's own drives and shortcuts are removed.

Prints PASS / FAIL lines and a total, and always removes what it made.
"""
import base64
import json
import os
import re
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
KEY = os.path.join(os.environ.get("LAB_MAIN", "F:/Development/mydm"), ".lab", "vm_ed25519")
LAB = os.environ.get("LAB", "drives")
PORT = int(re.search(r"^API_PORT=(\d+)", open(os.path.join(ROOT, "server", "deploy", "labs", LAB + ".env")).read(), re.M)[1])
API = f"http://127.0.0.1:{PORT}/api/v1"
DEVICE_PORT = PORT + 1
ADMIN = open(os.path.join(ROOT, f".lab-{LAB}", "admin.txt")).read().strip()
IP, BINS = sys.argv[1], sys.argv[2]
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
DIR, BIN = r"C:\ProgramData\MDM-drives", r"C:\ProgramData\MDM-drives-bin"
# The lab user's own programs and files: readable for the tray, which runs as that user.
MINE = r"C:\Users\Public\MDM-drives"
SOCK = r"\\.\pipe\MyDM.DrivesLab"
DESKTOP = r"C:\Users\Public\Desktop"
MENU = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs"
LEDGER = r"C:\ProgramData\MyDM\shortcuts.json"
TASK = "MyDMDrivesAgent"
SHARE = "mydmlab"
ID = "drives-lab"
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


def api(path, body=None, method=None):
    req = urllib.request.Request(API + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {ADMIN}", "Content-Type": "application/json"})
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
    text = vm(f"powershell -NoProfile -ExecutionPolicy Bypass -File {BIN}\\ask.ps1 MyDM.DrivesLab {BIN}\\ask.json")
    try:
        return json.loads(text.splitlines()[-1])
    except (ValueError, IndexError):
        return {"client": text[-300:]}


def desk(script, wait_for_end=True):
    """What a PowerShell script prints in the lab user's desktop session: a session over SSH is
    another sign-in, which has none of these drives."""
    put(MINE + r"\desk.ps1", "Remove-Item '" + MINE + r"\desk.txt' -ErrorAction SilentlyContinue" + "\r\n"
        "$o = & { " + script + " } 2>&1 | Out-String\r\n"
        "[IO.File]::WriteAllText('" + MINE + r"\desk.new', $o); Move-Item -Force '" + MINE + r"\desk.new' '" + MINE + r"\desk.txt'")
    vm(f"Remove-Item '{MINE}\\desk.txt' -ErrorAction SilentlyContinue; "
       f"schtasks /Create /F /TN MyDMDrivesDesk /SC ONCE /ST 23:59 /RU lab /IT /TR \"powershell -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File {MINE}\\desk.ps1\" | Out-Null; "
       "schtasks /Run /TN MyDMDrivesDesk | Out-Null")
    if not wait_for_end:
        return ""
    return vm(f"$n = 0; while (-not (Test-Path '{MINE}\\desk.txt') -and $n -lt 60) {{ Start-Sleep 1; $n++ }}; "
              f"Get-Content -Raw '{MINE}\\desk.txt' -ErrorAction SilentlyContinue")


def drives():
    """Letter to address, as the person has them."""
    text = desk("Get-CimInstance Win32_LogicalDisk | ForEach-Object { $_.DeviceID.Substring(0, 1) + '=' + $_.ProviderName }")
    return dict(line.strip().split("=", 1) for line in text.splitlines() if "=" in line)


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


def state(kind):
    """State and detail of one of this test's settings."""
    s = ask({"op": "status"}).get("status") or {}
    return next(((x.get("state"), x.get("detail") or "") for x in s.get("settings", []) if x.get("type", "").startswith(kind)), (None, ""))


def exists(path):
    return vm(f"Test-Path -LiteralPath '{path}'") == "True"


def link(name):
    return vm(f"$s = (New-Object -ComObject WScript.Shell).CreateShortcut('{DESKTOP}\\{name}.lnk'); "
              "$s.TargetPath + '|' + $s.Arguments + '|' + $s.WorkingDirectory")


def publish(mapped, shortcuts):
    s = [{"type": "mdm.agent_ui@1", "value": {"show_settings": "full"}}]
    if mapped:
        s.append({"type": "windows.mapped_drives@1", "id": ID, "value": {"drives": mapped}})
    if shortcuts:
        s.append({"type": "windows.shortcuts@1", "id": ID, "value": {"shortcuts": shortcuts}})
    v = api(f"/policies/{policy}/versions", {"settings": s})
    api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": policy, "version": v["version"], "priority": 10}]}, "PUT")
    ask({"op": "sync_now"})


def refused(what, mapped=None, shortcuts=None):
    try:
        publish(mapped, shortcuts)
        ok(False, f"refused at publish: {what}")
    except RuntimeError as e:
        ok(": 400 " in str(e), f"refused at publish: {what} ({str(e)[-110:]})")


group = policy = dev = None
tunnel = subprocess.Popen(["ssh", *OPTS, "-o", "ServerAliveInterval=15", "-N", "-R", f"{DEVICE_PORT}:127.0.0.1:{DEVICE_PORT}", f"lab@{IP}"],
                          stdin=subprocess.DEVNULL)
try:
    time.sleep(3)
    if "lab" not in vm("(Get-Process explorer -IncludeUserName -ErrorAction SilentlyContinue).UserName").lower():
        raise RuntimeError("sign in as lab at the VM's desktop first")
    pc = vm("$env:COMPUTERNAME")
    base = f"\\\\{pc}\\{SHARE}"
    vm(f"New-Item -ItemType Directory -Force '{BIN}','{MINE}','{MINE}\\share\\plans' | Out-Null; "
       f"Set-Content '{MINE}\\share\\hello.txt' 'hello'; Set-Content '{MINE}\\share\\plans\\plan.txt' 'plan'; "
       f"New-SmbShare -Name {SHARE} -Path '{MINE}\\share' -FullAccess lab | Out-Null")
    for f, to in (("mdm-agent.exe", BIN), ("mdm-tray.exe", MINE)):
        subprocess.run(["scp", "-q", *OPTS, os.path.join(BINS, f), f"lab@{IP}:{to.replace(chr(92), '/')}/{f}"], check=True, stdin=subprocess.DEVNULL)
    put(BIN + r"\ask.ps1", ASK_PS1)

    stamp = time.strftime("%H%M%S")
    group = api("/device-groups", {"name": f"Drives {stamp}"})["id"]
    policy = api("/policies", {"name": f"Drives {stamp}"})["id"]
    refused("drive C", mapped=[{"letter": "C", "path": base}])
    refused("a WebDAV address", mapped=[{"letter": "S", "path": "\\\\files@SSL\\team"}])
    refused("the same letter twice", mapped=[{"letter": "S", "path": base}, {"letter": "S", "path": base + "\\plans"}])
    refused("a name that leaves its folder", shortcuts=[{"name": "..\\x", "target": "https://a.example/", "places": ["desktop"]}])
    refused("an http address", shortcuts=[{"name": "x", "target": "http://a.example/", "places": ["desktop"]}])

    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group, "max_uses": 1})["token"]
    put(BIN + r"\token", token)
    print("  " + vm(f"& '{BIN}\\mdm-agent.exe' --dir '{DIR}' enroll --server http://127.0.0.1:{DEVICE_PORT} --token-file '{BIN}\\token' --allow-http 2>&1 | "
                    f"Select-Object -Last 1; Remove-Item '{BIN}\\token'"))
    put(BIN + r"\agent.cmd", f"@echo off\r\nset MDM_AGENT_SOCKET={SOCK}\r\n\"{BIN}\\mdm-agent.exe\" --dir \"{DIR}\" run > \"{BIN}\\agent.log\" 2>&1\r\n")
    vm(f"schtasks /Create /F /TN {TASK} /SC ONCE /ST 23:59 /RU SYSTEM /RL HIGHEST /TR \"{BIN}\\agent.cmd\" | Out-Null; schtasks /Run /TN {TASK} | Out-Null")
    dev = json.loads(vm(f"Get-Content -Raw '{DIR}\\state.json'")).get("device_id")
    ok(bool(dev), f"the copy enrolled ({dev})")
    time.sleep(5)
    # One tray per session: this branch's takes the place of the VM's own.
    vm("Stop-Process -Name mdm-tray,mydm-tray -Force -ErrorAction SilentlyContinue")
    put(MINE + r"\tray.cmd", f"@echo off\r\nset MDM_AGENT_SOCKET={SOCK}\r\nstart \"\" \"{MINE}\\mdm-tray.exe\"\r\n")
    vm(f"schtasks /Create /F /TN MyDMDrivesTray /SC ONCE /ST 23:59 /RU lab /IT /TR \"{MINE}\\tray.cmd\" | Out-Null; schtasks /Run /TN MyDMDrivesTray | Out-Null")

    # The person's own: a drive X that Windows remembers, and a shortcut.
    desk(f"net use X: {base} /persistent:yes")
    put(DESKTOP + r"\Theirs.lnk", "theirs")
    before = drives()
    ok(before.get("X", "").lower() == base.lower(), f"the person's own drive X is there ({before})")

    want = [{"letter": "S", "path": base, "label": "Team files"}, {"letter": "T", "path": base + "\\plans"},
            {"letter": "X", "path": base + "\\plans"}, {"letter": "U", "path": "\\\\not-there.invalid\\share"}]
    notepad = r"C:\Windows\System32\notepad.exe"
    icons = [{"name": "Lab Notepad", "target": notepad, "arguments": f"{MINE}\\share\\hello.txt", "places": ["desktop", "start_menu"]},
             {"name": "Lab Wiki", "target": "https://wiki.example/", "places": ["desktop"]},
             {"name": "Lab Plan", "target": base + "\\plans\\plan.txt", "places": ["desktop"]},
             {"name": "Lab Later", "target": r"C:\Program Files\Not There\app.exe", "places": ["desktop"]},
             {"name": "Theirs", "target": notepad, "places": ["desktop"]}]
    publish(want, icons)
    now = wait(lambda: (lambda d: d if "S" in d and "T" in d else None)(drives()))
    ok(now is not None, f"drives S and T appear in the person's session ({now or drives()})")
    now = now or {}
    ok(now.get("S", "").lower() == base.lower() and now.get("T", "").lower() == (base + "\\plans").lower(), "at the right addresses")
    ok("plan" in desk("Get-Content T:\\plan.txt; Get-Content S:\\hello.txt"), "their files can be read")
    ok(now.get("X", "").lower() == base.lower() and "U" not in now, "the person's X is as it was, and there is no U")
    name = desk("(New-Object -ComObject Shell.Application).NameSpace('S:\\').Self.Name")
    ok("Team files" in name, f"Explorer shows the name ({name})")
    ok("S" not in desk("(Get-ChildItem HKCU:\\Network -ErrorAction SilentlyContinue).PSChildName").split(), "Windows remembers nothing about S")
    st = wait(lambda: (lambda s: s if "X:" in s[1] and "U:" in s[1] else None)(state("windows.mapped_drives")))
    ok(st and st[0] == "pending" and "already in use" in st[1], f"the setting says what is in the way ({st or state('windows.mapped_drives')})")
    ok("S" not in vm("(Get-PSDrive -PSProvider FileSystem).Name").split(), "another sign-in on the same PC doesn't have the drive")

    # Taken away by hand: back, since reconnect is the default.
    desk("net use S: /delete /y")
    ok(wait(lambda: "S" in drives(), 90), "a drive that was disconnected comes back")

    # Shortcuts.
    ok(wait(lambda: exists(f"{DESKTOP}\\Lab Notepad.lnk")), "the shortcut to a program is on the desktop")
    ok(link("Lab Notepad").lower() == f"{notepad}|{MINE}\\share\\hello.txt|C:\\Windows\\System32".lower(), f"it opens the program ({link('Lab Notepad')})")
    ok(exists(f"{MENU}\\Lab Notepad.lnk"), "and in the Start menu")
    ok("URL=https://wiki.example/" in vm(f"Get-Content -Raw '{DESKTOP}\\Lab Wiki.url'"), "the web address is an Internet shortcut")
    ok(link("Lab Plan").lower().startswith(r"c:\windows\explorer.exe" + f"|\"{base}\\plans\\plan.txt\"".lower()), f"the file on the share is opened by Explorer ({link('Lab Plan')})")
    ok(not exists(f"{DESKTOP}\\Lab Later.lnk"), "a program that isn't there gets no shortcut yet")
    ok(vm(f"Get-Content -Raw '{DESKTOP}\\Theirs.lnk'") == "theirs", "a shortcut MyDM didn't make is as it was")
    st = state("windows.shortcuts")
    ok(st[0] == "failed" and "left alone" in st[1], f"and the setting says so ({st})")
    vm(f"Set-Content '{DESKTOP}\\Lab Wiki.url' 'other'; Remove-Item '{MENU}\\Lab Notepad.lnk'")
    ok(wait(lambda: "wiki.example" in vm(f"Get-Content -Raw '{DESKTOP}\\Lab Wiki.url'") and exists(f"{MENU}\\Lab Notepad.lnk")),
       "a changed and a deleted shortcut come back")

    # The settings gone, first with a file open on S.
    desk("$f = [IO.File]::Open('S:\\hello.txt', 'Open', 'Read', 'ReadWrite'); Start-Sleep 60; $f.Close()", wait_for_end=False)
    time.sleep(5)
    publish([], [])
    ok(wait(lambda: not exists(f"{DESKTOP}\\Lab Wiki.url") and not exists(f"{MENU}\\Lab Notepad.lnk")), "with the setting gone the shortcuts are deleted")
    ok(vm(f"Get-Content -Raw '{DESKTOP}\\Theirs.lnk'") == "theirs", "all but the one MyDM didn't make")
    time.sleep(60)
    end = wait(lambda: (lambda d: d if d and "S" not in d and "T" not in d else None)(drives()))
    ok(end is not None and "X" in end, f"drives S and T go once the file is closed, the person's X stays ({end or drives()})")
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
            time.sleep(20)
        desk("net use X: /delete /y; net use S: /delete /y; net use T: /delete /y")
        vm(f"Stop-ScheduledTask {TASK} -ErrorAction SilentlyContinue; "
           f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{BIN}*' -or $_.ExecutablePath -like '{MINE}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}; "
           f"foreach ($t in '{TASK}','MyDMDrivesTray','MyDMDrivesDesk') {{ Unregister-ScheduledTask $t -Confirm:$false -ErrorAction SilentlyContinue }}; "
           f"Remove-SmbShare -Name {SHARE} -Force -ErrorAction SilentlyContinue; "
           f"Remove-Item '{DESKTOP}\\Theirs.lnk' -ErrorAction SilentlyContinue; "
           f"Start-Sleep 2; Remove-Item -Recurse -Force '{DIR}','{BIN}','{MINE}' -ErrorAction SilentlyContinue")
        left = vm(f"Get-Content -Raw '{LEDGER}' -ErrorAction SilentlyContinue")
        if ID in left:
            print(f"left on the VM in {LEDGER}: {left}", flush=True)
        print("The VM's own tray was stopped: it starts again at the next sign-in.", flush=True)
        if group:
            time.sleep(3)
            api(f"/device-groups/{group}", method="DELETE")
    except Exception as e:  # cleanup is best effort; say what was left
        print(f"cleanup: {e}", flush=True)
    tunnel.terminate()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
