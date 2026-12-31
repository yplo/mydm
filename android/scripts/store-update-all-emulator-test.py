# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: Install all updates in the App Store on Android (docs/design/store-update-all.md, contract §85) on the
emulator, against a lab server built from main:

1. the policy installs Team Notes 1 by itself; Field Survey is only offered;
2. a new policy version brings Team Notes 2 with "People update it" (`when_older: offer`): Team Notes waits,
   and the store shows Install all updates (1), never counting the offered app;
3. pressing it installs Team Notes 2, and the button goes away.

    ./gradlew :app:assembleOfflineDebug
    ./gradlew :testapp:assembleDebug -PtestappId=net.yplo.mydm.lab.<notes|survey> -PtestappLabel=<name>
      -PtestappVersionCode=<1|2>  -> <APKS>/notes.apk, notes-v2.apk, survey.apk
    API=http://127.0.0.1:<port> DEVICE_URL=https://10.0.2.2:<tls port> ADMIN_FILE=<lab>/admin.txt APKS=<folder> \\
      SHOTS=<folder> python -X utf8 android/scripts/store-update-all-emulator-test.py

Wipes the AVD. Always targets emulator-5554 and refuses to start while one runs: a real phone may be attached too.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
import xml.etree.ElementTree as ET

sys.path.insert(0, os.environ.get("EMU_DIR", os.path.dirname(__file__)))
import emu  # noqa: E402

ROOT = os.environ.get("ROOT", os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
API = os.environ["API"] + "/api/v1"
DEVICE_URL = os.environ["DEVICE_URL"]
CA = os.environ.get("CA_FILE")
TOKEN = open(os.environ["ADMIN_FILE"]).read().strip()
APKS = os.environ["APKS"]
SHOTS = os.environ.get("SHOTS") or tempfile.mkdtemp()
APK = os.environ.get("APK", os.path.join(ROOT, "android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk"))
AVD = os.environ.get("AVD", "mdm35")
SDK = os.environ.get("ANDROID_SDK", os.path.expanduser("~/AppData/Local/Android/Sdk"))
ADB = os.path.join(SDK, "platform-tools", "adb.exe")
SERIAL = emu.SERIAL
PKG = "net.yplo.mydm.agent"
NOTES = "net.yplo.mydm.lab.notes"
results = []


def check(ok, what):
    results.append(bool(ok))
    print(("PASS: " if ok else "FAIL: ") + what, flush=True)
    return ok


def adb(*a, timeout=120):
    try:
        r = subprocess.run([ADB, "-s", SERIAL, *a], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        return ""
    return (r.stdout + r.stderr).replace("\r", "").strip()


def api(method, path, body=None, raw=None, headers=None):
    data = raw if raw is not None else json.dumps(body).encode() if body is not None else None
    kind = "application/octet-stream" if raw is not None else "application/json"
    req = urllib.request.Request(API + path, method=method, data=data,
                                 headers={"Content-Type": kind, "Authorization": f"Bearer {TOKEN}", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{method} {path}: {e.code} {e.read().decode(errors='replace')}") from None


def items(v):
    return v["items"] if isinstance(v, dict) else v or []


def wait(f, seconds, every=3, nudge=False):
    end = time.time() + seconds
    while time.time() < end:
        v = f()
        if v:
            return v
        if nudge:
            adb("shell", "am", "broadcast", "-n", f"{PKG}/.sync.SyncNowReceiver")
        time.sleep(every)
    return None


def shot(name):
    os.makedirs(SHOTS, exist_ok=True)
    with open(os.path.join(SHOTS, f"{name}.png"), "wb") as f:
        f.write(subprocess.run([ADB, "-s", SERIAL, "exec-out", "screencap", "-p"], stdin=subprocess.DEVNULL,
                               capture_output=True, timeout=60).stdout)


def screen():
    adb("shell", "uiautomator", "dump", "/sdcard/ui.xml")
    try:
        tree = ET.fromstring(adb("exec-out", "cat", "/sdcard/ui.xml"))
    except ET.ParseError:
        return []
    return [(n.get(k), tuple(map(int, re.findall(r"-?\d+", n.get("bounds", "[0,0][0,0]")))))
            for n in tree.iter("node") for k in ("text", "content-desc") if n.get(k)]


def words():
    return [t for t, _ in screen()]


def says(part):
    return next((t for t in words() if part in t), None)


def tap(text):
    hits = [b for t, b in screen() if t == text]
    if not hits:
        print(f"  not on the screen: {text}; there is {words()[:40]}", flush=True)
        return False
    x0, y0, x1, y1 = hits[0]
    adb("shell", "input", "tap", str((x0 + x1) // 2), str((y0 + y1) // 2))
    time.sleep(2)
    return True


def version_code():
    m = re.search(r"versionCode=(\d+)", adb("shell", "dumpsys", "package", NOTES))
    return int(m.group(1)) if m else -1


def store():
    adb("shell", "am", "start", "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER",
        "-f", "0x10200000", "-n", f"{PKG}/net.yplo.mydm.agent.ui.StoreLauncher")
    # Field Survey: the newer upload of Team Notes may bring the APK's own label ("Notes") back.
    return wait(lambda: says("Field Survey"), 60)


def icon(app):
    req = urllib.request.Request(f"{API}/apps/{app}/icon", headers={"Authorization": f"Bearer {TOKEN}"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return len(r.read()) > 100
    except urllib.error.HTTPError:
        return False


def upload(f, name, about):
    up = api("POST", "/apps/android", raw=open(os.path.join(APKS, f + ".apk"), "rb").read(), headers={"x-filename": f + ".apk"})
    api("PATCH", f"/apps/{up['app']['id']}", {"name": name, "publisher": "Example Works", "description": about})
    if not wait(lambda: icon(up["app"]["id"]), 90):
        sys.exit(f"the server has no icon for {name}")
    v = up["setting"].get("value", up["setting"])
    v.setdefault("mdm", {})["app_id"] = up["app"]["id"]
    return v


def app(v, how, **mdm):
    """The setting for an uploaded app; `mdm` goes into its `mdm` object, where Android's `when_older` lives (not
    at the top as in desktop.applications@1)."""
    v = {**v, "installType": how, "mdm": {**v.get("mdm", {}), **mdm}}
    return {"type": "android.applications@1", "id": v["packageName"], "platforms": ["android"], "value": v}


def publish(policy, group, settings):
    version = api("POST", f"/policies/{policy}/versions", {"settings": settings})["version"]
    api("PUT", f"/device-groups/{group}/policies", {"assignments": [{"policy_id": policy, "version": version, "priority": 10}]})


def run():
    adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
    adb("shell", "wm", "dismiss-keyguard")
    adb("shell", "settings", "put", "system", "screen_off_timeout", "1800000")
    adb("shell", "svc", "power", "stayon", "true")
    if not check(wait(lambda: "Success" in adb("install", "-r", APK, timeout=300), 180, 10), "agent installed"):
        return
    if not check("Success" in emu.device_owner(lambda *a: adb("shell", *a), f"{PKG}/.AdminReceiver"), "device owner"):
        return
    ui = {"type": "mdm.agent_ui@1", "id": "default", "value": {"show_app_store": True, "support_contact": "IT Service Desk"}}
    notes1 = upload("notes", "Team Notes", "Shared notes and checklists for your team.")
    survey = upload("survey", "Field Survey", "Records measurements and photos on site.")
    stamp = int(time.time())
    policy = api("POST", "/policies", {"name": f"Install all updates {stamp}"})["id"]
    group = api("POST", "/device-groups", {"name": f"Install all updates {stamp}"})["id"]
    publish(policy, group, [ui, app(notes1, "FORCE_INSTALLED"), app(survey, "AVAILABLE")])
    tok = api("POST", "/enrollment-tokens", {"platform": "android", "device_group_id": group, "max_uses": 1})
    extra = ["--es", "ca_sha256", open(CA).read().strip()] if CA else []
    adb("shell", "am", "start", "-n", f"{PKG}/.provisioning.AdbEnrollActivity", "--es", "server_url", DEVICE_URL,
        "--es", "enroll_token", tok.get("token") or tok.get("secret"), *extra)
    if not check(wait(lambda: items(api("GET", f"/devices?device_group_id={group}")), 240, nudge=True), "enrolled"):
        return
    check(wait(lambda: version_code() == 1, 300, nudge=True), "the policy installs Team Notes 1 by itself")

    # Team Notes 2, left to the person.
    notes2 = upload("notes-v2", "Team Notes", "Shared notes and checklists for your team.")
    device = items(api("GET", f"/devices?device_group_id={group}"))[0]["id"]
    before = api("GET", f"/devices/{device}").get("last_seen") or ""
    publish(policy, group, [ui, app(notes2, "FORCE_INSTALLED", when_older="offer"), app(survey, "AVAILABLE")])
    # Android rate-limits "sync now": wait until the phone has really been to the server since the publish.
    check(wait(lambda: (api("GET", f"/devices/{device}").get("last_seen") or "") > before, 600, 30, nudge=True),
          "the phone fetches the new policy version")
    time.sleep(20)
    store()
    tap("Refresh")
    button = wait(lambda: says("Install all updates"), 180, 5)
    check(button == "Install all updates (1)", f"the store offers Install all updates (1) ({button})")
    check(version_code() == 1, "Team Notes 1 stays until the person asks")
    shot("android-store-install-all-updates")
    check(tap("Install all updates (1)"), "pressing it")
    check(wait(lambda: version_code() == 2, 300, 5), "installs Team Notes 2")
    gone = wait(lambda: not says("Install all updates"), 90, 3)
    check(gone, "and the button goes away")
    shot("android-store-install-all-updates-done")


def main():
    if SERIAL in subprocess.run([ADB, "devices"], capture_output=True, text=True).stdout:
        sys.exit("an emulator is running already")
    log = open(os.path.join(tempfile.gettempdir(), "mdm-store-update-all-emulator.log"), "w")
    phone = emu.start(ADB, [os.path.join(SDK, "emulator", "emulator.exe"), "-avd", AVD, "-no-window", "-no-audio",
                            "-no-snapshot", "-no-boot-anim", "-wipe-data", "-gpu", "swiftshader_indirect"], log, 1500)
    try:
        run()
    finally:
        emu.end(phone, ADB, SERIAL)
    print(f"== Install all updates on the emulator: {sum(results)} of {len(results)} passed")
    sys.exit(0 if results and all(results) else 1)


if __name__ == "__main__":
    main()
