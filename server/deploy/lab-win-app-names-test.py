# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: catalog apps whose installer registers another name than the catalog has
(docs/design/app-lifecycle-and-internal-app-store.md, "What an installer registers"), against the
branch test server of `lab.sh up appsure`. Lab VMs only: it installs and removes Firefox and ImageMagick.

    python server/deploy/lab-win-app-names-test.py <vm ip> <mdm-agent.exe> <picture folder>

A second agent copy with its own state folder enrolls through an SSH reverse tunnel. Both apps come
from winget. Firefox is found by its name with another architecture in it. ImageMagick registers a
name with its version in the middle: first without the registry key (the agent learns the name from
its own install), then with an agent that never installed it, which
must find it by winget's key alone. No installer may run a second time. Both are then removed through
Installed apps, with the switches its preview suggests, and an install that can't work is tried. Also
reads the app's outcomes (`GET /apps/{id}/outcomes`) and takes pictures of the app pages. Prints
PASS / FAIL lines.
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
KEY = os.environ.get("LAB_KEY", r"F:\Development\mydm\.lab\vm_ed25519")
API, DEV = "http://127.0.0.1:25440", 25441
ip, agent, pics = sys.argv[1:4]
admin = open(os.path.join(ROOT, ".lab-appsure", "admin.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
GIT = r"C:\Program Files\Git\usr\bin"
SSH = [GIT + r"\ssh.exe", *OPTS, "-o", "ServerAliveInterval=15", f"lab@{ip}"]
UN = r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
UN32 = r"HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
DIR, BIN = r"C:\ProgramData\MDM-appsure", r"C:\Program Files\MDM-appsure"
AGENT = f"$env:MDM_AGENT_SOCKET='\\\\.\\pipe\\MyDM.Agent.AppSure'; & '{BIN}\\mdm-agent.exe' --dir '{DIR}'"
FF, IM = "Mozilla.Firefox", "ImageMagick.ImageMagick"
APPS = {FF: "Mozilla Firefox*", IM: "ImageMagick*"}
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
        time.sleep(5)
    print("  (timed out waiting for", what + ")", flush=True)
    return None


def assign(version):
    get(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": version, "priority": 10}]}, "PUT")


def publish(settings):
    v = get(f"/policies/{pol}/versions", {"settings": settings})["version"]
    assign(v)
    return v


def sync(what):
    began = time.time()
    out = vm(AGENT + " sync 2>&1 | Out-String -Width 400")
    print(f"  sync ({what}, {time.time() - began:.0f} s)\n   " + "\n   ".join(out.splitlines()[-14:])[:2500], flush=True)
    return out


def enroll():
    token = get("/enrollment-tokens", {"platform": "windows", "device_group_id": group})["token"]
    out = vm(f"$t = [Console]::In.ReadLine(); Set-Content -LiteralPath '{DIR}\\t.txt' -Value $t -NoNewline; "
             f"{AGENT} enroll --server http://127.0.0.1:{DEV} --allow-http --reenroll --token-file '{DIR}\\t.txt' 2>&1 | "
             f"Select-Object -Last 2; Remove-Item '{DIR}\\t.txt'", token + "\n")
    print("  ", out[-300:], flush=True)


def listed(app):
    """The app's entries as Windows has them: registry key, name, version."""
    out = vm(f"Get-ItemProperty '{UN}\\*','{UN32}\\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -like '{APPS[app]}' | "
             "ForEach-Object { $_.PSChildName + '|' + $_.DisplayName + '|' + $_.DisplayVersion }")
    return [x.split("|") for x in out.splitlines() if x.count("|") == 2]


def stamps():
    """When each app's uninstaller was written: a second run of its installer changes it."""
    return vm("Get-ChildItem 'C:\\Program Files\\Mozilla Firefox\\uninstall\\*','C:\\Program Files\\ImageMagick*\\unins*' "
              "-ErrorAction SilentlyContinue | Sort-Object FullName | ForEach-Object { $_.Name + ' ' + $_.LastWriteTimeUtc.Ticks }")


def registered():
    """What the agent wrote down about its installs (`registered` of every record in its state)."""
    found = []

    def walk(v):
        if isinstance(v, dict):
            if isinstance(v.get("registered"), dict):
                found.append(v["registered"])
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)
    walk(json.loads(vm(f"Get-Content -Raw '{DIR}\\state.json'")))
    return found


def outcomes(app):
    return get(f"/apps/{ids[app]}/outcomes")


def worked(app, when):
    o = outcomes(app)
    ok(o["installed"] == 1 and o["failed"] == 0, f"{when}: the console counts {app} as installed ({ {k: v for k, v in o.items() if k != 'failures'} })")


def shot(name, app, width="1280", height="1100"):
    env = {**os.environ, "BROWSER": r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "ADMIN": admin,
           "CONSOLE_URL": API, "OUT": pics, "WIDTH": width, "HEIGHT": height, "SCALE": "2"}
    r = subprocess.run(["node", os.path.join(ROOT, "console", "scripts", "screenshots.mjs"), f"{name}=app/{ids[app]}"],
                       env=env, capture_output=True, text=True, timeout=180)
    ok(r.returncode == 0 and os.path.exists(os.path.join(pics, name + ".png")), f"picture {name} {r.stderr[-200:]}")


def track(package, name):
    s = next((s["id"] for s in get("/app-updates/sources") if s["package_id"] == package), None) \
        or get("/app-updates/sources", {"feed_id": feed, "package_id": package, "name": name, "approval": "manual"})["id"]
    v = wait(f"{package} from staging", lambda: next((v for v in get(f"/app-updates/sources/{s}")["versions"] if v.get("setting")), None), 20)
    if v and v["status"] != "approved":
        get(f"/app-updates/sources/{s}/versions/{urllib.parse.quote(v['version'])}/approve", {"reason": "lab run"})
    return ok(v, f"staging has {package} {v and v['version']}") and s


def remove(name):
    a = next((a for a in get("/installed-apps?platform=windows&include_os=true&q=" + urllib.parse.quote(name))
              if a["name"].lower().startswith(name.lower())), None)
    if not ok(a, f"the inventory has {name}: {a and a['name']}"):
        return
    ask = {"platform": "windows", "app_key": a["app_key"], "policy_id": pol, "move_groups": True, "replace": True, "other_versions": True}
    # As an admin does: what the preview suggests for an uninstaller without a silent command.
    s, r = api("/installed-apps/remove", {**ask, "dry_run": True})
    print("   preview:", r.get("uninstallers"), r.get("suggested_switches"), flush=True)
    if r.get("suggested_switches"):
        ask["switches"] = r["suggested_switches"]
    s, r = api("/installed-apps/remove", ask)
    ok(s == 201, f"{name}: the policy now removes {r.get('pattern')!r} ({s})")


def run():
    global feed, ids
    p = next(p for p in get("/app-feeds/presets") if p["id"] == "winget")
    feed = next((f["id"] for f in get("/app-feeds") if f["name"] == p["name"]), None) \
        or get("/app-feeds", {"name": p["name"], "kind": p["kind"], "url": p["url"], "options": p.get("options") or {}})["id"]
    ff, im = track(FF, "Mozilla Firefox (en-US)"), track(IM, "ImageMagick Q16-HDRI")
    if not (ff and im):
        return
    for s in (ff, im):
        v = get(f"/app-updates/sources/{s}/add-to-policy", {"policy_id": pol, "mode": "install"})["version"]
    settings = get(f"/policies/{pol}/versions/{v}")["policy"]["settings"]
    by = {a: next(s for s in settings if a.split(".")[0].lower() in json.dumps(s["value"]).lower()) for a in (FF, IM)}
    ids = {a: by[a]["value"]["mdm"]["app_id"] for a in by}
    for a in by:
        x = by[a]["value"]
        print("  ", a, x.get("display_name"), x.get("display_name_match"), x["mdm"].get("uninstall_key"), x.get("version"), flush=True)
    key = by[IM]["value"]["mdm"].get("uninstall_key")
    ok(key, f"ImageMagick's setting carries winget's registry key: {key}")

    # 1. Without the key: the agent has to learn the name from its own install.
    del by[IM]["value"]["mdm"]["uninstall_key"]
    publish(settings)
    sync("install both, ImageMagick without its key")
    f, m = listed(FF), listed(IM)
    print("  ", f, m, flush=True)
    ok(len(f) == 1 and f[0][1] != by[FF]["value"].get("display_name"), f"Firefox registered another name than the catalog has: {f}")
    ok(len(m) == 1 and not m[0][1].startswith(by[IM]["value"].get("display_name") or "?"), f"ImageMagick registered another name: {m}")
    worked(FF, "after the install")
    worked(IM, "after the install")
    names = [r["name"] for r in registered()]
    ok(m and m[0][1] in names, f"the agent wrote down what ImageMagick registered: {names}")
    shot("firefox-worked", FF)
    shot("imagemagick-worked", IM)
    shot("imagemagick-worked-phone", IM, "390", "1300")
    s = stamps()
    sync("again")
    ok(s and stamps() == s, "no installer ran a second time")

    # 2. With the key, and an agent that never installed either app.
    by[IM]["value"]["mdm"]["uninstall_key"] = key
    publish(settings)
    sync("ImageMagick with its key")
    s = stamps()
    vm(f"Remove-Item -Recurse -Force '{DIR}'; New-Item -ItemType Directory -Force '{DIR}' | Out-Null")
    enroll()
    sync("an agent that installed neither")
    ok(s and stamps() == s, "both apps were found as they are, nothing was installed again")
    ok(not [r for r in registered() if "imagemagick" in r["name"].lower()], "nothing was learnt: ImageMagick was found by its registry key")
    worked(FF, "found by its name")
    worked(IM, "found by its key")

    # 3. Both removed through Installed apps.
    enroll()
    remove("Mozilla Firefox")
    remove("ImageMagick")
    sync("remove both")
    ok(not listed(FF), f"Firefox is gone: {listed(FF)}")
    ok(not listed(IM), f"ImageMagick is gone: {listed(IM)}")

    # 4. An install that can't work: a folder on a drive the PC doesn't have.
    by[IM]["value"]["install_args"] = ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/DIR=Q:\\missing"]
    publish([by[IM]])
    sync("an install that can't work")
    o = outcomes(IM)
    ok(not listed(IM) and o["failed"] == 1 and o["installed"] == 0 and o["failures"], f"the console counts the failure and says why: {o['failures']}")
    shot("imagemagick-failed", IM)


os.makedirs(pics, exist_ok=True)
tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", f"{DEV}:127.0.0.1:{DEV}", SSH[-1]])
try:
    time.sleep(3)
    stamp = time.strftime("%d %H:%M:%S")
    group = get("/device-groups", {"name": f"Test PCs {stamp}"})["id"]
    pol = get("/policies", {"name": f"Test apps {stamp}"})["id"]
    publish([{"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 600}}])
    before = listed(FF) + listed(IM)
    if before:
        # Left on the VM by its earlier use: taken off with their own uninstallers.
        print("   on the VM before:", before, flush=True)
        vm(f"Get-ItemProperty '{UN}\\*','{UN32}\\*' -ErrorAction SilentlyContinue | Where-Object {{ $_.DisplayName -like '{APPS[FF]}' -or $_.DisplayName -like '{APPS[IM]}' }} | "
           "ForEach-Object { if ($_.PSChildName -like '{*') { Start-Process msiexec.exe -ArgumentList '/x', $_.PSChildName, '/qn', '/norestart' -Wait } "
           "else { $a = if ($_.PSChildName -like '*_is1') { '/VERYSILENT /NORESTART' } else { '/S' }; Start-Process ($_.UninstallString.Trim('\"')) -ArgumentList $a -Wait } }")
        wait("the old programs to go", lambda: not listed(FF) and not listed(IM), 3)
    if ok(not listed(FF) and not listed(IM), f"neither program is on the VM before {listed(FF) + listed(IM)}"):
        vm(f"New-Item -ItemType Directory -Force '{DIR}','{BIN}' | Out-Null")
        subprocess.run([GIT + r"\scp.exe", "-q", *OPTS, agent, f"lab@{ip}:C:/Users/lab/mdm-agent-appsure.exe"], check=True)
        vm(f"Move-Item -Force C:/Users/lab/mdm-agent-appsure.exe '{BIN}\\mdm-agent.exe'")
        enroll()
        if ok(get(f"/devices?device_group_id={group}")["items"], "the second agent enrolled"):
            run()
except Exception as e:  # noqa: BLE001
    ok(False, f"the run stopped: {type(e).__name__} {e}")
finally:
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed", flush=True)
sys.exit(1 if failed else 0)
