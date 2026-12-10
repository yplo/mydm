#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: web app icons (docs/WEB-APPS.md) on a Windows 11 or Linux lab VM or the Android emulator.

Uses the branch test server of lab-webapps-run.sh, whose staging reads a real site, so this PC needs
internet access. On a VM a second agent runs beside the VM's own over an SSH reverse tunnel; for
Android an emulator of its own is made in the lab folder (configured like --avd, which stays
untouched) and deleted at the end.

  1. adds a web app and waits until the icon found on the site is in the catalogue;
  2. publishes it as required, enrolls, and checks that the shortcut has that icon (on Android: the
     notification, Android's own question, the shortcut on the home screen, and opening it);
  3. uploads another icon and publishes nothing: the server signs the new policy version by itself
     and the shortcut changes at the next sync;
  4. publishes an empty version: the shortcut is gone (Android: turned off).

  python server/deploy/lab-webapps-test.py windows --agent <mdm-agent.exe> [--vm 192.168.243.132]
  python server/deploy/lab-webapps-test.py linux --agent <static mydm-agent> [--vm 192.168.243.133]
  python server/deploy/lab-webapps-test.py android [--apk <offline debug APK>] [--shots docs/images]
"""
import argparse
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request

from PIL import Image, ImageDraw

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
p = argparse.ArgumentParser()
p.add_argument("platform", choices=["windows", "linux", "android"])
p.add_argument("--agent")
p.add_argument("--vm")
p.add_argument("--api", default="http://127.0.0.1:19480/api/v1")
p.add_argument("--port", type=int, default=19481)
p.add_argument("--lab", default=os.path.join(ROOT, ".lab-webapps"))
p.add_argument("--site", default="https://www.openstreetmap.org/")
p.add_argument("--name", default="OpenStreetMap")
p.add_argument("--apk", default=os.path.join(ROOT, "android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk"))
p.add_argument("--avd", default="mdm35")
p.add_argument("--shots", help="folder for pictures (Android)")
a = p.parse_args()
VM = a.vm or {"windows": "192.168.243.132", "linux": "192.168.243.133"}.get(a.platform)
ADMIN = open(os.path.join(a.lab, "admin.txt")).read().strip()
KEY = os.path.join(ROOT, ".lab", "vm_ed25519")
if not os.path.exists(KEY):
    KEY = os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519")
SSH = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=accept-new",
       # Its own file: rebuilt VMs reuse addresses, and ssh forwards no ports for a changed host key.
       "-o", "UserKnownHostsFile=" + os.path.join(a.lab, "known_hosts").replace(chr(92), "/")]
results = []


def check(ok, what):
    results.append(bool(ok))
    print(("PASS: " if ok else "FAIL: ") + what, flush=True)
    return ok


def api(method, path, body=None, raw=None):
    req = urllib.request.Request(a.api + path, method=method,
                                 data=raw if raw is not None else (None if body is None else json.dumps(body).encode()),
                                 headers={"Authorization": "Bearer " + ADMIN,
                                          "Content-Type": "application/octet-stream" if raw is not None else "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        t = r.read()
        return json.loads(t) if t else None


def wait(f, seconds, every=3):
    end = time.time() + seconds
    while time.time() < end:
        v = f()
        if v:
            return v
        time.sleep(every)
    return None


# ---- the server side, the same for every platform ----
def add_web_app():
    w = api("POST", "/web-apps", {"name": a.name, "start_url": a.site, "category": "Maps"})
    check(w["icon_origin"] == "drawn" and w["icon_lookup"]["status"] == "queued", "added with a drawn icon, lookup queued")

    def found():
        n = api("GET", "/web-apps/" + w["id"])
        return n if n["icon_lookup"]["status"] in ("applied", "failed") else None

    n = wait(found, 90, 1) or {}
    check(n.get("icon_origin") == "detected", "icon found on the site: %s" % (n.get("icon_lookup") or {}).get("found_url"))
    return n


def publish(w):
    stamp = time.strftime("%H%M%S")
    group = api("POST", "/device-groups", {"name": "Web apps %s %s" % (a.platform, stamp)})["id"]
    pol = api("POST", "/policies", {"name": "Web apps %s %s" % (a.platform, stamp)})["id"]
    if a.platform == "android":
        s = {"type": "android.web_app@1", "id": w["id"], "value": {"installType": "FORCE_INSTALLED", "mdm": {"app_id": w["id"]}}}
    else:
        s = {"type": "desktop.web_app@1", "id": w["id"], "value": {"install_type": "required", "mdm": {"app_id": w["id"]}}}
    api("POST", "/policies/%s/versions" % pol, {"settings": [s]})
    assign(group, pol, 1)
    token = api("POST", "/enrollment-tokens", {"device_group_id": group, "platform": a.platform})["token"]
    return group, pol, token


def assign(group, pol, version):
    api("PUT", "/device-groups/%s/policies" % group, {"assignments": [{"policy_id": pol, "version": version, "priority": 10}]})


def upload_own(w, group):
    """A magenta icon; nothing is published by hand."""
    im = Image.new("RGB", (512, 512), (214, 0, 147))
    ImageDraw.Draw(im).ellipse([156, 156, 356, 356], fill="white")
    b = io.BytesIO()
    im.save(b, "PNG")
    n = api("POST", "/web-apps/%s/icon" % w["id"], raw=b.getvalue())
    check(n["icon_origin"] == "uploaded", "own icon uploaded")
    v = wait(lambda: api("GET", "/device-groups/%s/policies" % group)["assignments"][0]["version"] == 2, 60, 2)
    check(v, "the server published the icon by itself (policy version 2 assigned)")
    return n


def drop(group, pol):
    v = api("POST", "/policies/%s/versions" % pol, {"settings": []})["version"]
    assign(group, pol, v)


def icon(w, fmt, px=None):
    return next(i["sha256"] for i in w["icons"] if i["format"] == fmt and i["purpose"] == "any" and (px is None or i["px"] == px))


# ---- VMs ----
def ssh(cmd, timeout=600, stdin=None):
    r = subprocess.run(["ssh", *SSH, "lab@" + VM, cmd], input=stdin, capture_output=True, text=True, errors="replace", timeout=timeout)
    return (r.stdout + ("" if a.platform == "windows" else r.stderr)).strip()


def root(cmd, stdin=None):
    return ssh("sudo sh -c " + json.dumps(cmd), stdin=stdin)


def with_tunnel(f):
    t = subprocess.Popen(["ssh", *SSH, "-o", "ExitOnForwardFailure=yes", "-N", "-R", "%d:127.0.0.1:%d" % (a.port, a.port), "lab@" + VM],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(5)
    try:
        f()
    finally:
        t.terminate()


def windows():
    folder, state = r"C:\Users\lab\mdm-agent-webapps", r"C:\ProgramData\MDM-webapps"
    exe = folder + r"\mdm-agent.exe"

    def sync():
        log = r"C:\ProgramData\MDM-webapps.log"
        return ssh("$a = New-ScheduledTaskAction -Execute cmd.exe -Argument '/c \"\"%s\" --dir \"%s\" sync > \"%s\" 2>&1\"'; "
                   "Register-ScheduledTask -TaskName MyDMWebApps -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null; "
                   "Start-ScheduledTask MyDMWebApps; Start-Sleep 2; while ((Get-ScheduledTask MyDMWebApps).State -eq 'Running') { Start-Sleep 1 }; "
                   "Unregister-ScheduledTask MyDMWebApps -Confirm:$false; Get-Content '%s' -Raw; Remove-Item '%s'" % (exe, state, log, log, log))

    def link():
        out = ssh("$l = Get-ChildItem 'C:\\ProgramData\\Microsoft\\Windows\\Start Menu' -Recurse -Filter '%s.lnk' | Select-Object -First 1; "
                  "if ($l) { $s = (New-Object -ComObject WScript.Shell).CreateShortcut($l.FullName); $i = $s.IconLocation -replace ',-?\\d+$',''; "
                  "$i; (Get-FileHash $i).Hash.ToLower(); (Get-ChildItem (Split-Path $i) -Filter '%s*').Count; $s.Arguments }" % (a.name, w["id"]))
        return out.splitlines() or [""] * 4

    w = add_web_app()
    group, pol, token = publish(w)
    ssh("New-Item -ItemType Directory -Force '%s' | Out-Null" % folder)
    subprocess.run(["scp", "-q", *SSH, a.agent, "lab@%s:C:/Users/lab/mdm-agent-webapps/mdm-agent.exe" % VM], check=True)

    def run():
        nonlocal w
        print(ssh("& '%s' --dir '%s' enroll --server http://127.0.0.1:%d --token %s --allow-http --reenroll 2>&1 | Select-Object -Last 1" % (exe, state, a.port, token)))
        print("\n".join(sync().splitlines()[-4:]))
        l = link()
        print("  ", l)
        check(l[1:2] == [icon(w, "ico")], "Start menu shortcut with the icon found on the site")
        check(a.site in l[-1], "it opens the web app")
        first = l[0]
        check("ompliant" in sync(), "second sync compliant")
        w = upload_own(w, group)
        print("\n".join(sync().splitlines()[-4:]))
        l = link()
        check(l[1:2] == [icon(w, "ico")], "shortcut has the uploaded icon")
        check(l[0] != first and l[2:3] == ["1"], "under a new file name, so Explorer shows it; the old file is gone")
        drop(group, pol)
        sync()
        check(l[0] and not any(link()), "shortcut removed when the setting is dropped")

    try:
        with_tunnel(run)
    finally:
        ssh("Remove-Item -Recurse -Force '%s','%s' -ErrorAction SilentlyContinue" % (folder, state))


def linux():
    binary, state = "/usr/local/lib/mdm-webapps/mdm-agent", "/var/lib/mdm-webapps"
    w = add_web_app()
    group, pol, token = publish(w)
    stub = "/usr/bin/chromium"
    had = root("test -e %s && echo yes" % stub) == "yes"
    if not had:
        # A server image has no browser: the agent only needs one to name in the entry.
        root("printf '#!/bin/sh\\n' > %s && chmod 755 %s" % (stub, stub))
    subprocess.run(["scp", "-q", *SSH, a.agent, "lab@%s:/tmp/mdm-agent-webapps" % VM], check=True)
    root("install -D -m 0755 /tmp/mdm-agent-webapps %s; rm /tmp/mdm-agent-webapps" % binary)

    def files():
        return root("find /usr/share /usr/local/share -name 'mydm-webapp-%s*' -exec sha256sum {} +" % w["id"])

    def sync():
        return root("%s --dir %s sync 2>&1 | tail -4" % (binary, state))

    def run():
        nonlocal w
        # The token goes in on standard input, never as an argument.
        print(root("%s --dir %s enroll --server http://127.0.0.1:%d --token-file /dev/stdin --allow-http --reenroll 2>&1 | tail -1" % (binary, state, a.port), stdin=token))
        print(sync())
        f = files()
        check(".desktop" in f, "app grid entry")
        check(icon(w, "png", 256) in f and icon(w, "png", 48) in f, "with the icon found on the site in every size")
        check("ompliant" in sync(), "second sync compliant")
        w = upload_own(w, group)
        print(sync())
        check(icon(w, "png", 256) in files(), "entry has the uploaded icon")
        drop(group, pol)
        before = files()
        sync()
        check(before and files() == "", "entry and icons removed when the setting is dropped")

    try:
        with_tunnel(run)
    finally:
        root("rm -rf %s %s" % (os.path.dirname(binary), state))
        if not had:
            root("rm -f " + stub)


# ---- Android ----
SDK = os.environ.get("ANDROID_SDK", os.path.expanduser("~/AppData/Local/Android/Sdk"))
SERIAL = "emulator-5554"
PKG = "net.yplo.mydm.agent"


def adb(*c, timeout=120, raw=False):
    r = subprocess.run([os.path.join(SDK, "platform-tools", "adb.exe"), "-s", SERIAL, *c], capture_output=True, timeout=timeout)
    return r.stdout if raw else (r.stdout + r.stderr).decode("utf-8", "replace").replace("\r", "").strip()


def nodes():
    adb("shell", "uiautomator", "dump", "/data/local/tmp/ui.xml")
    xml = adb("shell", "cat", "/data/local/tmp/ui.xml")
    out = []
    for n in re.findall(r"<node[^>]*>", xml):
        g = lambda k: (re.search(r'\b%s="([^"]*)"' % k, n) or [None, ""])[1]
        b = re.findall(r"\d+", g("bounds"))
        if len(b) == 4:
            out.append((g("text"), g("content-desc"), [int(x) for x in b]))
    return out


def find(*texts):
    for t, d, b in nodes():
        if any(x.lower() in (t.lower(), d.lower()) for x in texts):
            return b
    return None


def tap(*texts):
    b = wait(lambda: find(*texts), 20, 1)
    if b:
        adb("shell", "input", "tap", str((b[0] + b[2]) // 2), str((b[1] + b[3]) // 2))
    return b


def screen():
    return Image.open(io.BytesIO(adb("exec-out", "screencap", "-p", raw=True))).convert("RGB")


def shot(name):
    if a.shots:
        screen().save(os.path.join(a.shots, name), optimize=True)
        print("picture", name)


def android():
    home = os.path.abspath(os.path.join(a.lab, "webapps-avd"))
    avd = os.path.join(home, "webapps.avd")
    if os.path.exists(home):
        sys.exit("%s is left from an earlier run: stop its emulator and remove it" % home)
    os.makedirs(avd)
    conf = open(os.path.expanduser("~/.android/avd/%s.avd/config.ini" % a.avd), encoding="utf-8").read()
    with open(os.path.join(avd, "config.ini"), "w", encoding="utf-8") as f:
        f.write(conf.replace("AvdId=" + a.avd, "AvdId=webapps").replace("displayname=" + a.avd, "displayname=webapps"))
    with open(os.path.join(home, "webapps.ini"), "w", encoding="utf-8") as f:
        f.write("avd.ini.encoding=UTF-8\npath=%s\ntarget=android-35\n" % avd)
    emu = subprocess.Popen([os.path.join(SDK, "emulator", "emulator.exe"), "-avd", "webapps", "-no-window", "-no-audio", "-no-snapshot",
                            "-no-boot-anim", "-gpu", "swiftshader_indirect"], env={**os.environ, "ANDROID_AVD_HOME": home},
                           stdout=open(os.path.join(a.lab, "emulator.log"), "w"), stderr=subprocess.STDOUT)
    try:
        android_run()
    finally:
        adb("emu", "kill")
        try:
            emu.wait(60)
            time.sleep(3)
            shutil.rmtree(home, ignore_errors=True)
        except subprocess.TimeoutExpired:
            print("the emulator is still running")


def android_run():
    adb("wait-for-device", timeout=180)
    if not check(wait(lambda: adb("shell", "getprop", "sys.boot_completed") == "1", 400), "the emulator booted"):
        return
    time.sleep(10)
    owner = wait(lambda: "Success" in adb("install", "-r", a.apk, timeout=300)
                 and "Success" in adb("shell", "dpm", "set-device-owner", PKG + "/.AdminReceiver"), 60)
    if not check(owner, "agent installed as device owner"):
        return
    # The agent is a home app too (kiosk): keep the Pixel Launcher as home.
    adb("shell", "cmd", "package", "set-home-activity", "com.google.android.apps.nexuslauncher/.NexusLauncherActivity")
    w = add_web_app()
    group, pol, token = publish(w)
    adb("shell", "am", "start", "-n", PKG + "/.provisioning.AdbEnrollActivity", "--es", "server_url", "http://10.0.2.2:%d" % a.port, "--es", "enroll_token", token)

    def device():
        items = api("GET", "/devices?device_group_id=" + group)["items"]
        return items[0]["id"] if items else None

    dev = wait(device, 180)
    if not check(dev, "enrolled"):
        return

    def state(*want):
        def f():
            adb("shell", "am", "broadcast", "-n", PKG + "/.sync.SyncNowReceiver")
            time.sleep(3)
            r = api("GET", "/devices/%s/reports" % dev)
            r = r if isinstance(r, list) else r["items"]
            for s in (r[0]["settings"] if r else []):
                if s["type"] == "android.web_app@1" and s["state"] in want:
                    return s
            return None
        return wait(f, 120)

    def pinned():
        out = adb("shell", "dumpsys", "shortcut")
        i = out.find("id=webapp-" + w["id"])
        return out[max(0, i - 200):i + 1200] if i >= 0 else ""

    s = state("pending")
    check(s and "shortcut_not_accepted" in json.dumps(s), "required web app without a shortcut is pending: %s" % s)
    adb("shell", "input", "keyevent", "KEYCODE_HOME")
    adb("shell", "cmd", "statusbar", "expand-notifications")
    time.sleep(2)
    shot("android-web-app-notification.png")
    check(tap("Web app required"), "notification asks the person to add it")
    time.sleep(3)
    shot("android-web-app-add.png")
    check(tap("Add to home screen", "Add automatically", "Add to Home screen"), "Android's own question")
    check(wait(pinned, 20, 2), "shortcut added")
    check(state("applied", "compliant"), "setting applied")
    adb("shell", "input", "keyevent", "KEYCODE_HOME")
    time.sleep(3)
    b = find(a.name)
    check(b, "on the home screen under its name")
    shot("android-web-app-home.png")
    before = screen().crop(b) if b else None

    w = upload_own(w, group)
    magenta = None

    def changed():
        adb("shell", "am", "broadcast", "-n", PKG + "/.sync.SyncNowReceiver")
        time.sleep(4)
        im = screen().crop(b)
        n = sum(1 for r, g, l in im.get_flattened_data() if r > 180 and g < 60 and 110 < l < 190)
        return im if n > im.width * im.height // 20 else None

    if b:
        magenta = wait(changed, 90)
        check(magenta, "the icon on the home screen changed without asking again")
        if a.shots is None and not magenta:
            before.save(os.path.join(a.lab, "before.png"))
            screen().save(os.path.join(a.lab, "after.png"))
        tap(a.name)
        time.sleep(8)
        top = adb("shell", "dumpsys", "activity", "activities")
        top = next((l.strip() for l in top.splitlines() if "ResumedActivity" in l), "")
        check("chrome" in top.lower() or "WebAppActivity" in top, "tapping it opens the site: " + top[-90:])
        screen().save(os.path.join(a.lab, "opened.png"))
    adb("shell", "input", "keyevent", "KEYCODE_HOME")

    drop(group, pol)

    def off():
        adb("shell", "am", "broadcast", "-n", PKG + "/.sync.SyncNowReceiver")
        time.sleep(4)
        x = pinned()
        return x if "Dis" in x or "disabled" in x.lower() else None

    x = wait(off, 90)
    check(x, "shortcut turned off when the setting is dropped")


{"windows": windows, "linux": linux, "android": android}[a.platform]()
print("== web apps on %s: %d of %d passed" % (a.platform, sum(results), len(results)))
sys.exit(0 if results and all(results) else 1)
