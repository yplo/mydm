# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: installed apps removed through a policy (docs/design/remove-installed-apps.md), against the
branch test server of `lab.sh up removeapps`. Lab VMs only: it uninstalls programs.

    python server/deploy/lab-remove-apps-test.py windows|linux <vm ip> <mdm-agent file>

A second agent copy with its own state folder enrolls through an SSH reverse tunnel. Windows: staging
gets Notepad++ (EXE) and PuTTY (MSI) from winget, a policy installs them, then each is removed through
`POST /installed-apps/remove`; a made-up program with a quiet uninstall command is removed again after it
came back, and one without stays and is reported. For a made-up McAfee program its maker's removal tool
is downloaded, checked and offered, never started. Also checks that the settings in the signed-in user's
`%APPDATA%\\Notepad++` survive an uninstaller run by the agent. Linux: the package `tree`, installed from
the distribution, removed, put back by hand and removed again. Prints PASS / FAIL lines and a total, and
cleans up whatever happened.
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
KEY = os.path.abspath(os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519"))
API, DEV = "http://127.0.0.1:24440", 24441
osname, ip, agent = sys.argv[1:4]
WIN = osname == "windows"
admin = open(os.path.join(ROOT, ".lab-removeapps", "admin.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
# Git's own ssh: the one of Windows refuses the lab key for its permissions.
GIT = r"C:\Program Files\Git\usr\bin"
SSH = [GIT + r"\ssh.exe", *OPTS, "-o", "ServerAliveInterval=15", f"lab@{ip}"]
UN = r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
UN32 = r"HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what, flush=True)
    return bool(cond)


def vm(cmd, stdin=None, timeout=1800):
    r = subprocess.run(SSH + [cmd], input=stdin.encode() if stdin else None, stdin=None if stdin else subprocess.DEVNULL,
                       capture_output=True, timeout=timeout)
    return (r.stdout + r.stderr).decode("utf-8", "replace").replace("\r", "").strip()


def api(path, body=None, method=None):
    """The answer's status and body; a refusal is an answer too."""
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def get(path, body=None, method=None):
    s, v = api(path, body, method)
    if s >= 300:
        raise RuntimeError(f"{path}: {s} {v}")
    return v


def wait(what, check, minutes):
    end = time.time() + minutes * 60
    while time.time() < end:
        v = check()
        if v:
            return v
        time.sleep(10)
    print("  (timed out waiting for", what + ")", flush=True)
    return None


if WIN:
    DIR, BIN = r"C:\ProgramData\MDM-removeapps", r"C:\Program Files\MDM-removeapps"
    AGENT = f"$env:MDM_AGENT_SOCKET='\\\\.\\pipe\\MyDM.Agent.RemoveApps'; & '{BIN}\\mdm-agent.exe' --dir '{DIR}'"
else:
    DIR, BIN = "/var/lib/mdm-removeapps", "/opt/mdm-removeapps"
    AGENT = f"sudo env MDM_AGENT_SOCKET=/run/mdm-removeapps.sock {BIN}/mdm-agent --dir {DIR}"


def sync():
    out = vm(AGENT + " sync 2>&1" + (" | Out-String -Width 400" if WIN else ""))
    print("   " + "\n   ".join(x for x in out.splitlines() if "remove" in x.lower() or "applications" in x)[:1200], flush=True)
    return out


def enroll(group):
    """Enroll, or enroll again: the server then has a fresh inventory."""
    token = get("/enrollment-tokens", {"platform": osname, "device_group_id": group})["token"]
    args = f"enroll --server http://127.0.0.1:{DEV} --allow-http --reenroll --token-file"
    if WIN:
        out = vm(f"$t = [Console]::In.ReadLine(); Set-Content -LiteralPath '{DIR}\\t.txt' -Value $t -NoNewline; "
                 f"{AGENT} {args} '{DIR}\\t.txt' 2>&1 | Select-Object -Last 2; Remove-Item '{DIR}\\t.txt'", token + "\n")
    else:
        out = vm(f"sudo sh -c 'umask 077; cat > {DIR}/t.txt'; {AGENT} {args} {DIR}/t.txt 2>&1 | tail -2; sudo rm -f {DIR}/t.txt", token)
    print("  ", out[-300:], flush=True)


def installed(name):
    return vm(f"Get-ItemProperty '{UN}\\*','{UN32}\\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -like '{name}' | ForEach-Object {{ $_.DisplayName }}")


def seen(name, kind=""):
    """The app as the server lists it: its key and full name. Other lab VMs may have it as another kind."""
    for a in get(f"/installed-apps?platform={osname}&include_os=true&q=" + urllib.parse.quote(name)):
        if a["name"].lower().startswith(name.lower()) and a["app_key"].startswith(kind):
            return a
    return None


def assign(version):
    get(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": version, "priority": 10}]}, "PUT")


def remove(app, **extra):
    return api("/installed-apps/remove", {"platform": osname, "app_key": app["app_key"], "policy_id": pol, "move_groups": True, **extra})


def fake(key, name, quiet, uninstall=r"C:\Windows\System32\whoami.exe"):
    """A made-up program: its uninstaller is a command that deletes its own entry."""
    k = UN.replace("HKLM:", "HKLM") + "\\" + key
    q = f"New-ItemProperty $k -Name QuietUninstallString -Value 'C:\\Windows\\System32\\reg.exe delete {k} /f' | Out-Null; " if quiet else ""
    vm(f"$k = '{UN}\\{key}'; New-Item $k -Force | Out-Null; New-ItemProperty $k -Name DisplayName -Value '{name}' | Out-Null; "
       f"New-ItemProperty $k -Name DisplayVersion -Value '1.0' | Out-Null; {q}"
       f"New-ItemProperty $k -Name UninstallString -Value '{uninstall}' | Out-Null")


def track(package, name):
    """Track a winget package, wait for its installer and approve it."""
    s = next((s["id"] for s in get("/app-updates/sources") if s["package_id"] == package), None) \
        or get("/app-updates/sources", {"feed_id": feed, "package_id": package, "name": name, "approval": "manual"})["id"]
    v = wait(f"{package} from staging", lambda: next((v for v in get(f"/app-updates/sources/{s}")["versions"] if v.get("setting")), None), 20)
    if v and v["status"] != "approved":
        get(f"/app-updates/sources/{s}/versions/{urllib.parse.quote(v['version'])}/approve", {"reason": "lab run"})
    return ok(v, f"staging has {package} {v and v['version']}") and s


def windows():
    global feed
    ok(not installed("Notepad++*") and not installed("PuTTY*"), "neither program is on the VM before")
    p = next(p for p in get("/app-feeds/presets") if p["id"] == "winget")
    feed = next((f["id"] for f in get("/app-feeds") if f["name"] == p["name"]), None) \
        or get("/app-feeds", {"name": p["name"], "kind": p["kind"], "url": p["url"], "options": p.get("options") or {}})["id"]
    npp, putty = track("Notepad++.Notepad++", "Notepad++"), track("PuTTY.PuTTY", "PuTTY")
    if not (npp and putty):
        return
    for s in (npp, putty):
        v = get(f"/app-updates/sources/{s}/add-to-policy", {"policy_id": pol, "mode": "install"})["version"]
    assign(v)
    fake("LabQuietTool", "Lab Quiet Tool 1.0", True)
    fake("LabLoudTool", "Lab Loud Tool", False)
    vm("New-Item -ItemType Directory -Force $env:APPDATA\\Notepad++ | Out-Null; Set-Content $env:APPDATA\\Notepad++\\mine.txt keep")
    sync()
    ok(installed("Notepad++*") and installed("PuTTY*"), "the policy installed Notepad++ and PuTTY")
    enroll(group)

    a = seen("Notepad++")
    s, r = remove(a)
    ok(s == 409, f"a policy that installs the app refuses to remove it as well ({s})")
    s, r = remove(a, dry_run=True)
    ok(s == 200 and r["replaces"] and r["reaches"][0]["policy_devices"] == 1, f"the preview says so: {r.get('replaces')}")
    for name in ("Notepad++", "PuTTY"):
        s, r = remove(seen(name), replace=True, other_versions=True)
        ok(s == 201 and r["moved"] == 1, f"{name}: version {r.get('version')} removes {r.get('pattern')!r}")
    for name in ("Lab Quiet Tool", "Lab Loud Tool"):
        s, r = remove(seen(name))
        ok(s == 201, f"{name}: added to the policy ({s})")
    out = sync()
    ok(not installed("Notepad++*"), "Notepad++ (EXE, quiet uninstaller) is gone")
    ok(not installed("PuTTY*"), "PuTTY (MSI, found without its version) is gone")
    ok(not installed("Lab Quiet Tool*"), "the program with a quiet command is gone")
    ok(installed("Lab Loud Tool*") and "no silent uninstaller" in out, "the one without stays, and the agent says why")
    asks()
    tool()
    ok(vm("Get-Content $env:APPDATA\\Notepad++\\mine.txt") == "keep", "the user's Notepad++ settings are still there")
    fake("LabQuietTool", "Lab Quiet Tool 1.0", True)
    sync()
    ok(not installed("Lab Quiet Tool*"), "put back, it is removed at the next sync")


# VLC's EXE installer as winget lists it. Installed by hand: winget's own choice for the policy is the MSI.
VLC = ("https://download.videolan.org/pub/videolan/vlc/3.0.24/win64/vlc-3.0.24-win64.exe",
       "D711E1E1FE52052748C39080C7DCE63F6B7E4C315EFEDF1774A3F1957B782FF3")


def asks():
    """Programs whose uninstaller asks questions (design, Part 2): VLC with /S, and two that must stay."""
    got = vm(f"$f = Join-Path $env:TEMP 'vlc-setup.exe'; Invoke-WebRequest -UseBasicParsing '{VLC[0]}' -OutFile $f; "
             f"if ((Get-FileHash $f).Hash -eq '{VLC[1]}') {{ Start-Process $f -ArgumentList '/S' -Wait; 'installed' }} else {{ 'another file' }}; Remove-Item $f")
    if not ok("installed" in got and installed("VLC media player"), f"VLC's own installer put it on the PC ({got[-60:]})"):
        return
    vm(r"New-Item -ItemType Directory -Force C:\LabOpen | Out-Null; Copy-Item C:\Windows\System32\whoami.exe C:\LabOpen\uninstall.exe; "
       r"icacls C:\LabOpen /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null; New-Item -ItemType Directory -Force 'C:\Program Files\LabDeaf' | Out-Null; "
       r"Copy-Item C:\Windows\System32\whoami.exe 'C:\Program Files\LabDeaf\uninstall.exe'")
    fake("LabOpenTool", "Lab Open Tool", False, r"C:\LabOpen\uninstall.exe")
    fake("LabDeafTool", "Lab Deaf Tool", False, r"C:\Program Files\LabDeaf\uninstall.exe")
    enroll(group)
    s, r = remove(seen("VLC media player"), dry_run=True)
    ok(r["uninstallers"]["asks"] == 1 and r["suggested_switches"] == ["/S"], f"the preview asks for switches and knows them: {r['suggested_switches']}")
    s, r = remove(seen("VLC media player"))
    sync()
    ok(s == 201 and installed("VLC media player"), "without switches VLC stays")
    s, r = remove(seen("VLC media player"), switches=["/S"])
    ok(s == 201, "the switches are added to that removal")
    for name in ("Lab Open Tool", "Lab Deaf Tool"):
        remove(seen(name), switches=["/S"])
    t = time.time()
    out = sync()
    ok(not installed("VLC*"), f"VLC is gone ({int(time.time() - t)} s)")
    ok(vm(r"Test-Path 'C:\Program Files\VideoLAN\VLC\vlc.exe'") == "False", "and its files")
    ok("ordinary users can change" in out and installed("Lab Open Tool"), "an uninstaller people can change is refused")
    ok("still installed" in out and installed("Lab Deaf Tool"), "one that ignores the switch is reported")
    ok("tried again after a day" in sync(), "and not run again in the next round")


def tool():
    """McAfee's real removal tool is fetched, checked and offered for a made-up program; nobody opens it."""
    path = r"C:\Program Files\MyDM\RemovalTools\MCPR.exe"
    fake("LabMcAfee", "McAfee Lab Test", False)
    enroll(group)
    a = seen("McAfee Lab Test")
    s, r = remove(a, dry_run=True)
    ok(r.get("removal_tool") == "McAfee", f"the preview offers McAfee's tool: {r.get('removal_tool')}")
    if not any(t["copy"] for t in get("/removal-tools")["items"]):  # the lab server may hold it from an earlier run
        s, r = remove(a, removal_tool=True)
        ok(s == 400 and "downloading" in str(r), f"the first time, the server says it is downloading ({s})")
    c = wait("McAfee's tool", lambda: next((t["copy"] for t in get("/removal-tools")["items"] if t["copy"] and t["copy"]["status"] in ("stored", "failed")), None), 10)
    if not ok(c and c["status"] == "stored", f"staging downloaded it from McAfee: {c}"):
        return
    s, r = remove(a, removal_tool=True)
    ok(s == 201, f"then the policy takes it ({s})")
    out = sync()
    ok("removal tool" in out and "pending" in out.lower(), "the setting is pending: somebody has to finish the tool")
    ok(vm(f"(Get-FileHash '{path}').Hash").lower() == c["sha256"], "the tool is on the PC, the very file the server has")
    acl = vm(f"(Get-Acl '{path}').Access | Where-Object {{ $_.IdentityReference -match 'Users|Everyone|Authenticated' }} | ForEach-Object {{ $_.FileSystemRights }}")
    ok("Write" not in acl and "Modify" not in acl and "FullControl" not in acl, f"ordinary users can't change it: {acl!r}")
    ok(not vm("(Get-Process MCPR -ErrorAction SilentlyContinue).Id"), "and nothing started it")
    vm(f"Remove-Item '{UN}\\LabMcAfee'")
    sync()
    ok(vm(f"Test-Path '{path}'") == "False", "once the program is gone, the tool is deleted")


def linux():
    apt = "apt-get" in vm("command -v apt-get")
    has = "dpkg-query -W -f '${Status}' tree 2>/dev/null | grep -c 'ok installed'" if apt else "rpm -q tree >/dev/null 2>&1 && echo 1 || echo 0"
    put = "sudo apt-get install -y -q tree" if apt else "sudo dnf install -y -q tree"
    if not ok(vm(has) == "0", "tree is not on the VM before"):
        return
    vm(put + " >/dev/null 2>&1")
    try:
        ok(vm(has) == "1", "tree installed from the distribution")
        enroll(group)
        kind = "deb:" if apt else "rpm:"
        a = seen("tree", kind)
        ok(remove(a, dry_run=True)[0] == 409, "a command-line tool counts as a part of the system")
        get("/installed-apps/catalog", {"platform": osname, "app_key": a["app_key"]})
        s, r = remove(a, dry_run=True)
        ok(s == 200 and r["setting_type"] == "desktop.applications@1", f"preview: {a['app_key']} through {r.get('setting_type')}")
        s, r = remove(a)
        ok(s == 201 and r["moved"] == 1, f"published as version {r.get('version')}")
        sync()
        ok(vm(has) == "0", "tree is gone")
        vm(put + " >/dev/null 2>&1")
        ok(vm(has) == "1", "put back by hand")
        sync()
        ok(vm(has) == "0", "and removed at the next sync")
        lib = seen("libc6" if apt else "glibc", kind)
        ok(lib and remove(lib, dry_run=True)[0] == 409, "a system package is refused")
    finally:
        vm(("sudo apt-get remove -y -q" if apt else "sudo dnf remove -y -q") + " tree >/dev/null 2>&1")


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", f"{DEV}:127.0.0.1:{DEV}", SSH[-1]])
try:
    time.sleep(3)
    stamp = time.strftime("%d %H:%M:%S")
    group = get("/device-groups", {"name": f"Remove apps {osname} {stamp}"})["id"]
    pol = get("/policies", {"name": f"Remove apps {osname} {stamp}"})["id"]
    assign(get(f"/policies/{pol}/versions", {"settings": [{"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 600}}]})["version"])
    if WIN:
        vm(f"New-Item -ItemType Directory -Force '{DIR}','{BIN}' | Out-Null")
        subprocess.run([GIT + r"\scp.exe", "-q", *OPTS, agent, f"lab@{ip}:C:/Users/lab/mdm-agent-removeapps.exe"], check=True)
        vm(f"Move-Item -Force C:/Users/lab/mdm-agent-removeapps.exe '{BIN}\\mdm-agent.exe'")
    else:
        subprocess.run([GIT + r"\scp.exe", "-q", *OPTS, agent, f"lab@{ip}:/tmp/mdm-agent-removeapps"], check=True)
        vm(f"sudo mkdir -p {DIR} {BIN}; sudo install -m 755 /tmp/mdm-agent-removeapps {BIN}/mdm-agent; rm /tmp/mdm-agent-removeapps")
    enroll(group)
    if ok(get(f"/devices?device_group_id={group}")["items"], "the second agent enrolled"):
        windows() if WIN else linux()
finally:
    try:
        if WIN:
            vm(f"Get-ItemProperty '{UN}\\*','{UN32}\\*' -ErrorAction SilentlyContinue | Where-Object {{ $_.DisplayName -like 'Notepad++*' -or $_.DisplayName -like 'PuTTY release*' -or $_.DisplayName -like 'VLC media player*' }} | "
               "ForEach-Object { if ($_.QuietUninstallString) { cmd.exe /c $_.QuietUninstallString } elseif ($_.PSChildName -like '{*') { "
               "Start-Process msiexec.exe -ArgumentList '/x', $_.PSChildName, '/qn', '/norestart' -Wait } elseif ($_.DisplayName -like 'VLC*') { Start-Process $_.UninstallString.Trim('\"') -ArgumentList '/S' -Wait } }; "
               f"Remove-Item '{UN}\\LabQuietTool','{UN}\\LabLoudTool','{UN}\\LabOpenTool','{UN}\\LabDeafTool','{UN}\\LabMcAfee' -ErrorAction SilentlyContinue; "
               f"Remove-Item -Recurse -Force '{DIR}','{BIN}','C:\\LabOpen','C:\\Program Files\\LabDeaf',\"$env:APPDATA\\Notepad++\" -ErrorAction SilentlyContinue")
            print("  left:", installed("Notepad++*") or "-", installed("PuTTY*") or "-", installed("Lab * Tool*") or "-", flush=True)
        else:
            vm(f"sudo rm -rf {DIR} {BIN} /run/mdm-removeapps.sock")
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed", flush=True)
sys.exit(1 if failed else 0)
