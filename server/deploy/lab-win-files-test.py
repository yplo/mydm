# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: files of approved apps on a Windows VM under an enforced allow list (docs/design/app-provenance-tracing.md,
"Changed and new files" to "Apps that update themselves"), against the branch test server of
`STAGING=1 sh server/deploy/lab-appctl-run.sh up` (never another one: it changes dates in its database).

    python server/deploy/lab-win-files-test.py <vm ip> <older "Firefox Setup <version>.exe"> [--applocker]

A second agent copy (this branch's debug build) beside the VM's own, through an SSH reverse tunnel.
The list is enforced first; then the training group installs Firefox by itself and its files are learnt; a program put into its folder
is refused at once, reported and scanned by Defender, and runs once the quarantine is over (dates are
moved back, nobody waits); then the rule for apps that update themselves is added and Firefox updates
itself from Mozilla, and the new version runs. Prints PASS / FAIL lines and a total, and always
removes the policy, Firefox and its files. Refuses to start when the VM has Firefox already;
`--cleanup` only removes what a `--keep` run left.
"""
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
KEY = next((k for k in (os.path.join(d, ".lab", "vm_ed25519") for d in (ROOT, MAIN)) if os.path.exists(k)), "")
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
LAB = os.path.join(ROOT, ".lab-appctl")
API = "http://127.0.0.1:18780"
DIR = r"C:\ProgramData\MDM-files"
BIN = r"C:\Program Files\MDM-files"
PIPE = r"\\.\pipe\MyDM.Agent.Files"
LOG = "C:/Users/lab/files-run.log"
APP = r"C:\Program Files\Mozilla Firefox"
FOX = APP + r"\firefox.exe"
POLICY_ID = "{6D79444D-4170-7043-6F6E-74726F6C0001}"

ip, package = sys.argv[1], sys.argv[2]
applocker = "--applocker" in sys.argv
# AppLocker lets elevated administrators run everything, and the lab account's SSH sessions are
# elevated: there a standard user made for the run starts the programs, through a scheduled task.
# Before Firefox updates itself the VM signs them in (`sign_in`): its update service needs that.
USER, PASSWORD = "files-std", "Lab-" + os.urandom(9).hex() + "!"
WINLOGON = "HKLM:/SOFTWARE/Microsoft/Windows NT/CurrentVersion/Winlogon"
BLOCKED = "2147943660"  # 0x800704EC, "blocked by group policy"
HOME = r"C:\Users\Public" if applocker else r"C:\Users\lab"
OUTSIDE = HOME + r"\outside.exe"
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
SSH = ["ssh", *OPTS, "-o", "ServerAliveInterval=15", f"lab@{ip}"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
    print("PASS:" if cond else "FAIL:", what, flush=True)
    return bool(cond)


def vm(cmd, timeout=900):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip() or r.stderr.strip()


def call(path, data=None, method=None, kind="application/json"):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if data is not None else "GET"),
                                 data=data, headers={"Authorization": f"Bearer {admin}", "Content-Type": kind})
    try:
        with urllib.request.urlopen(req) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{path}: {e.code} {e.read().decode(errors='replace')}") from e


def api(path, body=None, method=None):
    return call(path, json.dumps(body).encode() if body is not None else None, method)


def sql(q):
    r = subprocess.run(["wsl.exe", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--", "podman", "exec", "-i", "mdm-db",
                        "psql", "-U", "mdm", "-d", "mdm_appctl_lab", "-v", "ON_ERROR_STOP=1", "-tA"],
                       input=q, capture_output=True, text=True, encoding="utf-8")
    if r.returncode:
        raise RuntimeError(r.stderr)
    return r.stdout.strip()


def server_round():
    env = {**os.environ, "STAGING": "1", "CARGO_TARGET_DIR": TARGET.replace("\\", "/")}
    subprocess.run(["sh", "server/deploy/lab-appctl-run.sh", "restart"], cwd=ROOT, env=env, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(5)


def wait(what, check, minutes=5, every=10):
    end = time.time() + minutes * 60
    while time.time() < end:
        v = check()
        if v:
            return v
        time.sleep(every)
    print("  (timed out waiting for", what + ")", flush=True)
    return None


def launch(path, args):
    """PowerShell that starts a program as the person, without waiting for it."""
    if applocker:
        how = "/IT" if desktop else f"/RP '{PASSWORD}'"
        return (f"schtasks /Create /TN files-run /TR '\\\"{path}\\\" {args}' /SC ONCE /ST 23:59 /RU {USER} {how} /F | Out-Null; "
                "schtasks /Run /TN files-run | Out-Null; ")
    return f"try {{ Start-Process '{path}' -ArgumentList '{args}' -ErrorAction Stop }} catch {{ }}; "


def run(path, args="--version"):
    """rc=<exit code>, or err=<why Windows didn't start it>."""
    if applocker:
        out = vm(launch(path, args) + "$i = 0; do { Start-Sleep 2; $t = Get-ScheduledTask files-run; $i++ } while (($t.State -eq 'Running' "
                 "-or ($t | Get-ScheduledTaskInfo).LastTaskResult -eq 267011) -and $i -lt 15); \"$(($t | Get-ScheduledTaskInfo).LastTaskResult)\"", 120)
        code = (out.splitlines() or [""])[-1].strip()
        return f"rc={code}" if code.isdigit() and int(code) < 0x80000000 else f"err={code}"
    return vm(f"try {{ & '{path}' {args} 2>&1 | Out-Null; \"rc=$LASTEXITCODE\" }} catch {{ \"err=$($_.Exception.Message)\" }}", 120)


def refused(path):
    answer = run(path)
    if answer == f"err={BLOCKED}" if applocker else answer.startswith("err="):
        return True
    print("  not refused:", answer, flush=True)
    return False


def browses():
    """Firefox draws a page: its own libraries were loaded too."""
    # The person's default profile: Firefox's background update needs one.
    vm(f"Remove-Item '{HOME}\\page.png' -ErrorAction SilentlyContinue; Set-Content '{HOME}\\page.html' '<h1>MyDM</h1>'; "
       + launch(FOX, f"--headless --no-remote --screenshot {HOME}\\page.png file:///{HOME}/page.html")
       + f"for ($i = 0; $i -lt 40 -and -not (Test-Path '{HOME}\\page.png'); $i++) {{ Start-Sleep 1 }}; "
       "Get-Process firefox -ErrorAction SilentlyContinue | Stop-Process -Force", 120)
    return vm(f"Test-Path '{HOME}\\page.png'") == "True"


def refusals():
    """What App Control or AppLocker refused in the last ten minutes."""
    if applocker:
        return vm("Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-AppLocker/EXE and DLL'; Id=8004; StartTime=(Get-Date).AddMinutes(-10)} "
                  "-ErrorAction SilentlyContinue | ForEach-Object { $_.Message } | Sort-Object -Unique | Out-String -Width 500")
    return vm("wevtutil qe Microsoft-Windows-CodeIntegrity/Operational '/q:*[System[(EventID=3077) and TimeCreated[timediff(@SystemTime) <= 600000]]]' "
              "/c:20 /rd:true /f:text | Select-String 'attempted' | ForEach-Object { $_.Line } | Sort-Object -Unique | Out-String -Width 500")


def fox_version():
    return vm(f"(Get-Item '{FOX}' -ErrorAction SilentlyContinue).VersionInfo.ProductVersion")


def start():
    # A log of its own: the one before may still be open for a moment, and then nothing would start.
    start.n = getattr(start, "n", 0) + 1
    log = LOG.replace(".log", f"-{start.n}.log")
    pipe = PIPE.replace("\\", "\\\\")
    return subprocess.Popen(SSH + [f"$env:MDM_AGENT_SOCKET='{pipe}'; $env:MDM_LOG='info,mdm_agent::app_control=debug'; "
                                   f'& "{BIN}\\mdm-agent.exe" --dir "{DIR}" run *>> {log}'],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def stop():
    vm(f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{BIN}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}; Start-Sleep 2")


def look_again():
    """The agent looks through the folders, scans and sends its inventory again, as after a day."""
    stop()
    # Cmdlets only: an enforced App Control policy puts PowerShell into Constrained Language Mode.
    vm(f"Get-ChildItem '{DIR}\\*.json' | ForEach-Object {{ $t = Get-Content -Raw -LiteralPath $_.FullName; "
       "$n = $t -replace '\"inventory_at\":\\s*\"[^\"]*\"', '\"inventory_at\": null' "
       "-replace '\"looked_at\":\\s*\"[^\"]*\"', '\"looked_at\": \"2026-01-01T00:00:00Z\"' "
       "-replace '\"scan\":\\{\"at\":\"[^\"]*\"', '\"scan\":{\"at\":\"2026-01-01T00:00:00Z\"'; "
       "if ($n -ne $t) { Set-Content -LiteralPath $_.FullName -Value $n -Encoding ascii -NoNewline } }")
    start()


def drop(name):
    """An unsigned program of its own, put into Firefox's folder as an administrator could."""
    local = os.path.join(LAB, name)
    with open(os.path.join(TARGET, "debug", "mydmctl.exe"), "rb") as f, open(local, "wb") as g:
        g.write(f.read() + os.urandom(64))
    subprocess.run(["scp", "-q", *OPTS, local, f"lab@{ip}:C:/Users/lab/Downloads/{name}"], check=True)
    vm(f"Copy-Item 'C:/Users/lab/Downloads/{name}' '{APP}\\{name}' -Force")
    with open(local, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def cleanup():
    stop()
    if applocker:
        vm(f"Set-ItemProperty '{WINLOGON}' AutoAdminLogon '0'; Remove-ItemProperty '{WINLOGON}' DefaultPassword,DefaultUserName -ErrorAction SilentlyContinue; "
           f"query user 2>$null | Select-String '{USER}\\s+\\S+\\s+(\\d+)' | ForEach-Object {{ logoff $_.Matches[0].Groups[1].Value }}; Start-Sleep 15")
    vm(f"CiTool.exe --remove-policy '{POLICY_ID}' -json 2>&1 | Out-Null; "
       f"Remove-Item -Force -ErrorAction SilentlyContinue \"$env:windir\\System32\\CodeIntegrity\\CiPolicies\\Active\\{POLICY_ID}.cip\"")
    print("  policy listed after cleanup:", POLICY_ID.strip("{}").lower() in vm("CiTool.exe -lp -json 2>&1 | Out-String").lower(), flush=True)
    vm(f"Get-Process firefox -ErrorAction SilentlyContinue | Stop-Process -Force; "
       f"if (Test-Path '{APP}\\uninstall\\helper.exe') {{ Start-Process '{APP}\\uninstall\\helper.exe' -ArgumentList '/S' -Wait; Start-Sleep 15 }}; "
       "$u = 'C:\\Program Files (x86)\\Mozilla Maintenance Service\\uninstall.exe'; if (Test-Path $u) { Start-Process $u -ArgumentList '/S' -Wait }")
    vm(f'Remove-Item -Recurse -Force "{DIR}","{BIN}","{APP}","{OUTSIDE}","C:/Users/lab/Downloads/dropped.exe","C:/Users/lab/Downloads/second.exe","C:/Users/lab/files-run*.log","{HOME}/page.html","{HOME}/page.png","C:/Users/lab/AppData/Roaming/Mozilla","C:/Users/lab/AppData/Local/Mozilla","C:/ProgramData/Mozilla-1de4eec8-1241-4177-a864-e594e8d1fb38" -ErrorAction SilentlyContinue')
    if applocker:
        # A run that broke off leaves them; the lab VM has no AppLocker policy of its own.
        vm("if ((Get-AppLockerPolicy -Local -Xml) -match 'MyDM') { Set-Content C:/Users/lab/al.xml '<AppLockerPolicy Version=\"1\" />'; "
           "Set-AppLockerPolicy -XmlPolicy C:/Users/lab/al.xml; Remove-Item C:/Users/lab/al.xml; 'removed' }")
        print("  AppLocker rules left:", "mydm" in vm("Get-AppLockerPolicy -Local -Xml").lower(), flush=True)
        vm(f"Remove-Item -Recurse -Force HKLM:/SOFTWARE/Mozilla/MaintenanceService -ErrorAction SilentlyContinue; schtasks /Delete /TN files-run /F 2>&1 | Out-Null; net user {USER} /delete 2>&1 | Out-Null; "
           f"Get-CimInstance Win32_UserProfile | Where-Object {{ $_.LocalPath -like '*\\{USER}*' }} | Remove-CimInstance")
    print("  Firefox left:", vm(f"Test-Path '{APP}'"), flush=True)


if "--cleanup" in sys.argv:
    cleanup()
    sys.exit()
if vm(f"Test-Path '{FOX}'") != "False":
    sys.exit("the VM already has Firefox: remove it by hand first")


def connect():
    return subprocess.Popen(SSH[:-1] + ["-N", "-R", "18781:127.0.0.1:18781", f"lab@{ip}"])


def sign_in():
    """Restarts the VM with the person signed in. Not before the install: with somebody signed in, the silent installer hung in a task of its own."""
    global tunnel, desktop
    stop()
    tunnel.terminate()
    vm(f"$k = '{WINLOGON}'; Set-ItemProperty $k AutoAdminLogon '1'; "
       f"Set-ItemProperty $k DefaultUserName '{USER}'; Set-ItemProperty $k DefaultPassword '{PASSWORD}'; Set-ItemProperty $k DefaultDomainName $env:COMPUTERNAME; "
       "$o = 'HKLM:/SOFTWARE/Policies/Microsoft/Windows/OOBE'; New-Item $o -Force | Out-Null; Set-ItemProperty $o DisablePrivacyExperience 1 -Type DWord; "
       "shutdown.exe /r /t 2 /f")
    time.sleep(45)
    desktop = wait("the person's desktop", lambda: USER in vm("query user 2>&1 | Out-String", 60), minutes=6)
    tunnel = connect()
    time.sleep(30)
    start()
    return desktop


tunnel, desktop = connect(), False
run_id = str(int(time.time()))
try:
    time.sleep(3)
    vm(f'New-Item -ItemType Directory -Force "{DIR}","{BIN}","C:/Users/lab/Downloads" | Out-Null')
    subprocess.run(["scp", "-q", *OPTS, os.path.join(TARGET, "debug", "mdm-agent.exe"), f"lab@{ip}:C:/Users/lab/mdm-agent-files.exe"], check=True)
    vm(f'Copy-Item C:/Users/lab/mdm-agent-files.exe "{BIN}/mdm-agent.exe" -Force; Remove-Item C:/Users/lab/mdm-agent-files.exe')
    if applocker:
        # The second group may run scheduled tasks (the right to log on as a batch job).
        vm(f"net user {USER} '{PASSWORD}' /add /y | Out-Null; net localgroup 'Performance Log Users' {USER} /add | Out-Null")
    print("  Defender:", vm("$m = Get-MpComputerStatus; \"$($m.AMServiceEnabled) $($m.AntivirusEnabled) $($m.AntivirusSignatureLastUpdated)\""), flush=True)

    # The tracked app with one approved version: an older one, so it has something to update to.
    feed = next((f for f in api("/app-feeds") if f["kind"] == "winget_github"), None) or api(
        "/app-feeds", {"name": "winget community", "kind": "winget_github", "url": "https://github.com/microsoft/winget-pkgs", "visibility": "public"})
    src = next((s for s in api("/app-updates/sources") if s["package_id"] == "Mozilla.Firefox"), None) or api(
        "/app-updates/sources", {"feed_id": feed["id"], "package_id": "Mozilla.Firefox", "name": "Mozilla Firefox", "approval": "manual"})
    app = src["app_id"]
    up = call("/apps/desktop", open(package, "rb").read(), kind="application/octet-stream")["setting"]
    # As staging converts it. Not Mozilla's .msi: it only runs the .exe and registers no product.
    up.update({"name": "Mozilla Firefox", "display_name": "Mozilla Firefox", "display_name_match": "prefix", "install_args": ["/S"],
               "version": re.search(r"(\d+(\.\d+)+)", os.path.basename(package))[1]})
    up["mdm"]["app_id"] = app
    print("  package:", {k: v for k, v in up.items() if k != "mdm"}, flush=True)
    tenant = sql(f"SELECT tenant_id FROM app_sources WHERE id = '{src['id']}'")
    value = json.dumps(up).replace("'", "''")
    sql("INSERT INTO app_upstream_versions (tenant_id, source_id, version, status, sha256, setting, approved_by, approved_at) "
        f"VALUES ('{tenant}', '{src['id']}', '{up['version']}', 'approved', '{up['mdm']['sha256']}', '{value}', 'lab', now()) "
        "ON CONFLICT (tenant_id, source_id, version) DO UPDATE SET status = 'approved', sha256 = excluded.sha256, "
        "setting = excluded.setting, approved_by = 'lab', approved_at = now()")

    group = api("/device-groups", {"name": f"Files {run_id}"})["id"]
    pol = api("/policies", {"name": f"Files {run_id}"})["id"]
    lst = api("/app-lists", {"name": f"Files {run_id}", "platform": "windows", "kind": "allow"})["id"]
    api(f"/app-lists/{lst}/publish", {})
    control = {"mode": "enforce", "list_kind": "allow", "lists": [{"id": lst}]}
    if applocker:
        control["enforcement"] = {"windows": "applocker"}
    base = [{"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 60}}, {"type": "desktop.app_control@1", "value": control}]

    def assignments():
        return api(f"/device-groups/{group}/policies")["assignments"]

    def assign(settings):
        v = api(f"/policies/{pol}/versions", {"settings": settings})["version"]
        keep = [a for a in assignments() if a["policy_id"] != pol]
        api(f"/device-groups/{group}/policies", {"assignments": [
            *({k: a[k] for k in ("policy_id", "version", "priority")} for a in keep),
            {"policy_id": pol, "version": v, "priority": 10}]}, "PUT")

    def learnt():
        return next((i for i in api(f"/app-lists/{lst}/learnt")["items"] if i.get("app_id") == app), None)

    def build_of(sha):
        items = api(f"/app-lists/{lst}/files")["items"]
        return next((b for e in items if e.get("app_id") == app for f in e["files"] for b in f["builds"] if b["sha256"] == sha), None)

    assign(base)
    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group})["token"]
    subprocess.run(SSH + [f'$t = [Console]::In.ReadLine(); Set-Content -LiteralPath "{DIR}/t.txt" -Value $t -NoNewline; '
                          f'& "{BIN}\\mdm-agent.exe" --dir "{DIR}" enroll --server http://127.0.0.1:18781 --token-file "{DIR}/t.txt" --allow-http 2>&1 | Select-Object -Last 2; '
                          f'Remove-Item "{DIR}/t.txt"'], input=token + "\n", text=True, timeout=300)
    dev = next(d["id"] for d in api(f"/devices?device_group_id={group}")["items"])
    start()
    active = "Get-AppLockerPolicy -Effective -Xml" if applocker else "CiTool.exe -lp -json 2>&1 | Out-String"
    mark = "mydm app control" if applocker else POLICY_ID.strip("{}").lower()
    ok(wait("the policy", lambda: mark in vm(active).lower(), minutes=6), "the device enforces the list before the app is added")
    api(f"/app-lists/{lst}/rules", {"kind": "trace", "min_devices": 50, "scan_days": 1, "train_group": group, "update_policies": True})
    server_round()
    ok(wait("the training policy", lambda: len(assignments()) == 2, minutes=5), "the training group gets a policy of its own that installs the app")
    if not ok(wait("the install", lambda: vm(f"Test-Path '{FOX}'") == "True", minutes=10), "the agent installs the app while the list is enforced"):
        raise RuntimeError("no app")
    first = fox_version()
    print("  installed:", first, flush=True)

    def hashed():
        t = vm(f'Get-Content -Raw "{DIR}/app-traces.json"')
        return next((a for a in json.loads(t).values() if a.get("hashed")), None) if t.startswith("{") else None
    t = wait("the first look", hashed, minutes=6) or {"files": [], "signed": {}}
    if not ok(len(t["files"]) > 5, f"the agent hashed the programs of the app ({len(t['files'])})"):
        raise RuntimeError("not hashed")
    print("  signed:", sorted({(s.get("publisher"), s.get("product")) for s in t.get("signed", {}).values()}, key=str), flush=True)
    if not ok(wait("Firefox", browses, minutes=4), "the app runs with its files allowed by hash"):
        print(refusals(), flush=True)
    look_again()

    def trained():
        server_round()
        v = learnt()
        return v if v and v["state"] in ("learnt", "in_policy") else None
    v = wait("the training install", trained, minutes=8, every=20)
    ok(v, "one training install is enough to learn its files: " + json.dumps(v or learnt())[:600])

    # A program that comes later.
    sha = drop("dropped.exe")
    late = APP + r"\dropped.exe"
    ok(refused(late), "a program put into the app's folder is refused at once")
    ok(browses(), "the app itself still runs")
    look_again()
    b = wait("the report", lambda: build_of(sha), minutes=8)
    print("  reported:", json.dumps(b), flush=True)
    ok(b and b["later"] and not b["by"], "it is reported as added later, and nothing approves it")
    scan = vm(f"Get-Content -Raw '{DIR}/app-traces.json'")
    found = next((n for a in json.loads(scan).values() for n in a.get("now", []) if n["sha256"] == sha), {})
    ok((found.get("scan") or {}).get("at") and not found["scan"].get("found"), "Defender scanned it: " + json.dumps(found.get("scan")))
    server_round()
    ok(refused(late), "a clean scan alone doesn't release it")

    # As if a device had reported it two days ago.
    sql("UPDATE app_list_learnt SET programs = (SELECT jsonb_agg(CASE WHEN p->>'sha256' = '" + sha + "' THEN p || jsonb_build_object("
        "'first_seen', now() - interval '2 days') ELSE p END) FROM jsonb_array_elements(programs) p) "
        f"WHERE list_id = '{lst}' AND jsonb_array_length(programs) > 0")
    look_again()

    def released():
        server_round()
        b = build_of(sha)
        return b and b["by"]
    ok(wait("the quarantine", released, minutes=8, every=20) == "hash", "after the quarantine and a clean scan its hash is approved")
    ok(wait("the policy", lambda: run(late) == "rc=0", minutes=6), "and it runs")

    # The app updates itself.
    drop("second.exe")
    ok(refused(APP + r"\second.exe"), "another one is refused")
    api(f"/app-lists/{lst}/rules", {"kind": "self_update", "apps": [app]})
    print("  update service:", vm("(Get-Service MozillaMaintenance -ErrorAction SilentlyContinue).Name"), flush=True)
    mine = [e["rule"] for e in api(f"/app-lists/{lst}")["entries"] if e["source"] == "auto:self_update"]
    print("  entries:", json.dumps(mine), flush=True)
    ok(any(r.get("publisher") == "Mozilla Corporation" and r.get("product") == "Firefox" for r in mine), "the rule's entries name Mozilla and Firefox, from the install")

    def activations():
        return int(vm(f"(Get-Content {LOG.replace('.log', '-*.log')} | Select-String 'policy active').Count").strip() or 0)
    had = activations()
    api(f"/app-lists/{lst}/publish", {})
    assign(base)
    # An update before the device has the entries would be refused half-way.
    ok(wait("the entries on the device", lambda: activations() > had, minutes=12, every=10), "the device has the entries")
    # Without a signed-in desktop Windows' download service (BITS) doesn't work, so Firefox downloads by itself.
    prefs = {"app.update.BITS.enabled": False, "app.update.interval": 30, "app.update.timerFirstInterval": 15000, "app.update.timerMinimumDelay": 15}
    conf = json.dumps({"policies": {"Preferences": {k: {"Value": v, "Status": "locked"} for k, v in prefs.items()}}})
    vm(f"New-Item -ItemType Directory -Force '{APP}\\distribution' | Out-Null; Set-Content '{APP}\\distribution\\policies.json' '{conf}' -Encoding ascii")

    if applocker:
        ok(sign_in(), "the person is signed in after a restart")
        ok(refused(APP + r"\second.exe"), "the list still holds after it")
        # Firefox's update service updates only a folder registered with its signer; the silent installer leaves that out.
        vm(f"$c = (Get-AuthenticodeSignature '{APP}\\updater.exe').SignerCertificate; "
           "$k = 'HKLM:/SOFTWARE/Mozilla/MaintenanceService/f9b87e891978e3145f0f8f9953eadc00/0'; New-Item $k -Force | Out-Null; "
           "Set-ItemProperty $k name $c.GetNameInfo('SimpleName', $false); Set-ItemProperty $k issuer $c.GetNameInfo('SimpleName', $true)")

    def updated():
        vm(launch(FOX, "--headless") + "for ($i = 0; $i -lt 180; $i++) { Start-Sleep 1; "
           "$s = Get-ChildItem -Recurse 'C:/ProgramData/Mozilla-1de4eec8-1241-4177-a864-e594e8d1fb38/updates' -Include update.status -File -ErrorAction SilentlyContinue | Get-Content; "
           "if (\"$s\" -match 'applied|pending') { break } }; Start-Sleep 5; Get-Process firefox -ErrorAction SilentlyContinue | Stop-Process -Force; "
           + launch(FOX, "--headless") + "Start-Sleep 25; Get-Process firefox -ErrorAction SilentlyContinue | Stop-Process -Force", 400)
        v = fox_version()
        return v if v and v != first else None
    second = wait("the update", updated, minutes=12, every=5)
    if not second:
        print(refusals(), flush=True)
    else:
        # It may have the next update ready already (160 to 161 to 162): let it finish that one, and look for no more.
        vm(f"Set-Content '{APP}\\distribution\\policies.json' '{json.dumps({'policies': {'DisableAppUpdate': True}})}' -Encoding ascii")
        for _ in range(4):
            vm(launch(FOX, "--headless") + "Start-Sleep 45; Get-Process firefox -ErrorAction SilentlyContinue | Stop-Process -Force", 200)
            if fox_version() == second:
                break
            second = fox_version()
    ok(second, f"the app updated itself: {first} to {second}")
    if second:
        if not ok(wait("Firefox", browses, minutes=4), "the new version runs, with no approval"):
            print(refusals(), flush=True)
        # Its updater finishes with small libraries that name no product, the ones its approved installer unpacked.
        entry = vm("Get-ItemProperty 'HKLM:/SOFTWARE/Microsoft/Windows/CurrentVersion/Uninstall/*' -ErrorAction SilentlyContinue | "
                   "Where-Object { $_.PSChildName -like 'Mozilla Firefox*' } | ForEach-Object { \"$($_.DisplayName)|$($_.DisplayVersion)\" }")
        ok(f"|{second}" in entry and entry.startswith("Mozilla Firefox ("), f"Windows' app list names the new version: {entry.strip()}")
        look_again()

        def whole():
            t = api(f"/apps/{app}/files")
            return t if any(b["version"] and b["version"].startswith(second) for f in t["files"] for b in f["builds"]) else None
        tree = wait("the new version's files", whole, minutes=8)
        builds = [(f["path"], b["by"]) for f in (tree or {"files": []})["files"] for b in f["builds"] if (b["version"] or "").startswith(second)]
        ok(any(p.lower() == FOX.lower() and by for p, by in builds), f"the console shows {len(builds)} files of it, firefox.exe as approved")
        print("  not approved:", [p for p, by in builds if not by], flush=True)

        def chain():
            c = next((c for c in api(f"/apps/{app}/provenance")["items"] if c["device_id"] == dev), None)
            return c if c and c["trace"].get("updates") else None
        c = wait("the chain", chain, minutes=8) or {"trace": {}}
        x = c["trace"]
        print("  chain:", json.dumps({k: c.get(k) for k in ("feed", "app", "policy", "package")}), json.dumps({k: x.get(k) for k in ("version", "channel", "first", "updates")}), flush=True)
        ok(c.get("feed") and c.get("app") and c.get("policy") and c.get("package") and (x.get("first") or {}).get("version") == first,
           "its way keeps MyDM's feed, policy and installer after the update")
        ups = x.get("updates") or [{}]
        ok(ups[0].get("from") == first and ups[-1].get("to") == second and all(u.get("same_signer") is True for u in ups)
           and all(a["to"] == b["from"] for a, b in zip(ups, ups[1:])), "and names each update, signed as before")
    vm(f"Copy-Item C:/Users/lab/Downloads/second.exe '{OUTSIDE}' -Force")
    if applocker:  # App Control allows the folder for the app's libraries (the design's "What it gives up").
        ok(refused(APP + r"\second.exe"), "the program put there before the update is still refused")
    ok(refused(OUTSIDE), "a program outside the app's folder is still refused")

    if "--keep" in sys.argv:
        raise RuntimeError("kept as it is; --cleanup removes it")
    for r in api(f"/app-lists/{lst}").get("rules", []):
        api(f"/app-lists/{lst}/rules/{r['id']}", method="DELETE")
    assign(base[:1])
    server_round()
finally:
    try:
        log = vm(f"Get-Content {LOG.replace('.log', '-*.log')} -ErrorAction SilentlyContinue | Select-String -Pattern 'app control|App Control|origin|trace|WARN|ERROR|panick' | Select-Object -Last 50 | Out-String -Width 400")
        print(re.sub(r"\n\s*\n+", "\n", log), flush=True)
        with open(os.path.join(LAB, "files-run.log"), "w", encoding="utf-8") as f:
            f.write(vm(f"Get-Content {LOG.replace(".log", "-*.log")} | Out-String -Width 400"))
        if "--keep" not in sys.argv:
            time.sleep(90)
            cleanup()
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed")
