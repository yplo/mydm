# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the App Store on Android tells the whole story of an app (docs/design/app-lifecycle-and-internal-app-store.md
and progress-and-notifications-on-devices.md) on the emulator, against a lab server built from this branch:

1. a card shows the start of an app's description; tapping it shows all of it, with publisher, category and version;
2. an app the organization installs by itself has its description too;
3. "No category" lists the apps without one;
4. on a slow line the button and the notification say what an install does: downloading, then installing;
5. Refresh says that it checks, and how the check ended, also without a connection.

    ./gradlew :app:assembleOfflineDebug
    ./gradlew :testapp:assembleDebug -PtestappId=net.yplo.mydm.lab.<notes|survey|shifts> -PtestappLabel=<name>  -> <APKS>/<notes|survey|shifts>.apk
      (notes with -PtestappPadMb=3, so that its download can be watched)
    API=http://127.0.0.1:<port> DEVICE_URL=http://10.0.2.2:<port + 1> ADMIN_FILE=<lab>/admin.txt APKS=<folder> SHOTS=<folder> \\
      python -X utf8 android/scripts/store-details-emulator-test.py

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

import emu

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
API = os.environ["API"] + "/api/v1"
DEVICE_URL = os.environ["DEVICE_URL"]
TOKEN = open(os.environ["ADMIN_FILE"]).read().strip()
APKS = os.environ["APKS"]
SHOTS = os.environ.get("SHOTS") or tempfile.mkdtemp()
APK = os.environ.get("APK", os.path.join(ROOT, "android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk"))
AVD = os.environ.get("AVD", "mdm35")
SDK = os.environ.get("ANDROID_SDK", os.path.expanduser("~/AppData/Local/Android/Sdk"))
ADB = os.path.join(SDK, "platform-tools", "adb.exe")
SERIAL = emu.SERIAL
PKG = "net.yplo.mydm.agent"
results = []

NOTES = """Shared notes and checklists for your team, on every phone and tablet you use at work.

What it is good for
- Handing over a shift: what was done, what is open, and who looks after it.
- Checklists that several people tick off at the same time.
- Photos beside a note, for example of a damaged part or a delivery slip.

At work
Notes stay on the phone and are sent when there is a connection again. Only people of your team can read them, and a note that nobody opened for a year is removed.

Getting help
For questions about this app, contact the IT Service Desk."""
# file, name, category, publisher, description, installType
OFFERS = [
    ("notes", "Team Notes", "Productivity", "Example Works", NOTES, "AVAILABLE"),
    ("survey", "Field Survey", "Field work", "Example Works",
     "Records measurements and photos on site. Your organization installs it on every phone of the field team, and keeps it up to date.", "FORCE_INSTALLED"),
    ("shifts", "Shift Planner", None, "Example Works", "Shows your shifts for the next four weeks and lets you swap one with a colleague.", "AVAILABLE"),
]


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
    """What is on the screen: (text or description, bounds) of every node that has one."""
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


def tap(text, near=None):
    """Taps the node with this text; `near`: the one closest below or beside the node with that text."""
    all_ = screen()
    hits = [b for t, b in all_ if t == text or (text.endswith("*") and t.startswith(text[:-1]))]
    if near and hits:
        at = next((b for t, b in all_ if t == near), None)
        hits = sorted((b for b in hits if at and b[3] >= at[1]), key=lambda b: abs(b[1] - at[1]))
    if not hits:
        print(f"  not on the screen: {text}; there is {[t for t, _ in all_][:40]}", flush=True)
        return False
    x0, y0, x1, y1 = hits[0]
    adb("shell", "input", "tap", str((x0 + x1) // 2), str((y0 + y1) // 2))
    time.sleep(2)
    return True


def store():
    # Android doesn't stop a device owner's app: an open store stays as it was.
    adb("shell", "am", "start", "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER",
        "-f", "0x10200000", "-n", f"{PKG}/net.yplo.mydm.agent.ui.StoreLauncher")
    return wait(lambda: says("Team Notes"), 60)


def main():
    if SERIAL in subprocess.run([ADB, "devices"], capture_output=True, text=True).stdout:
        sys.exit("an emulator is running already")
    log = open(os.path.join(tempfile.gettempdir(), "mdm-store-details-emulator.log"), "w")
    phone = emu.start(ADB, [os.path.join(SDK, "emulator", "emulator.exe"), "-avd", AVD, "-no-window", "-no-audio",
                            "-no-snapshot", "-no-boot-anim", "-wipe-data", "-gpu", "swiftshader_indirect"], log, 1500)
    try:
        run()
    finally:
        emu.end(phone, ADB, SERIAL)
    print(f"== the App Store's details on the emulator: {sum(results)} of {len(results)} passed")
    sys.exit(0 if results and all(results) else 1)


def icon(app):
    req = urllib.request.Request(f"{API}/apps/{app}/icon", headers={"Authorization": f"Bearer {TOKEN}"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return len(r.read()) > 100
    except urllib.error.HTTPError:
        return False


def seed():
    settings = [{"type": "mdm.agent_ui@1", "id": "default", "value": {"show_app_store": True, "support_contact": "IT Service Desk"}}]
    for f, name, category, publisher, description, how in OFFERS:
        up = api("POST", "/apps/android", raw=open(os.path.join(APKS, f + ".apk"), "rb").read(), headers={"x-filename": f + ".apk"})
        about = {"name": name, "publisher": publisher, "description": description}
        api("PATCH", f"/apps/{up['app']['id']}", {**about, "category": category} if category else about)
        # Pictures show apps with their own icons, and a policy takes the icon when it is signed.
        if not wait(lambda: icon(up["app"]["id"]), 90):
            sys.exit(f"the server has no icon for {name}")
        v = up["setting"].get("value", up["setting"])
        v["installType"] = how
        v.setdefault("mdm", {})["app_id"] = up["app"]["id"]
        settings.append({"type": "android.applications@1", "id": v["packageName"], "platforms": ["android"], "value": v})
    policy = api("POST", "/policies", {"name": f"Store details {int(time.time())}"})["id"]
    version = api("POST", f"/policies/{policy}/versions", {"settings": settings})["version"]
    group = api("POST", "/device-groups", {"name": f"Store details {int(time.time())}"})["id"]
    api("PUT", f"/device-groups/{group}/policies", {"assignments": [{"policy_id": policy, "version": version, "priority": 10}]})
    return group


def run():
    adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
    adb("shell", "wm", "dismiss-keyguard")
    adb("shell", "settings", "put", "system", "screen_off_timeout", "1800000")
    adb("shell", "svc", "power", "stayon", "true")
    if not check(wait(lambda: "Success" in adb("install", "-r", APK, timeout=300), 180, 10), "agent installed"):
        return
    if not check("Success" in emu.device_owner(lambda *a: adb("shell", *a), f"{PKG}/.AdminReceiver"), "device owner"):
        return
    group = seed()
    tok = api("POST", "/enrollment-tokens", {"platform": "android", "device_group_id": group, "max_uses": 1})
    adb("shell", "am", "start", "-n", f"{PKG}/.provisioning.AdbEnrollActivity", "--es", "server_url", DEVICE_URL,
        "--es", "enroll_token", tok.get("token") or tok.get("secret"))
    if not check(wait(lambda: items(api("GET", f"/devices?device_group_id={group}")), 240, nudge=True), "enrolled"):
        return
    check(wait(lambda: "net.yplo.mydm.lab.survey" in adb("shell", "pm", "list", "packages"), 240, nudge=True), "the required app is installed")

    check(store(), "the App Store lists the apps")
    check(wait(lambda: says("Shared notes and checklists"), 40), "a card has the start of the description")
    check(says("Records measurements"), "the required app's card has one too")
    shot("store-list")
    tap("Team Notes")
    seen = " ".join(words())
    check("a note that nobody opened for a year is removed" in seen and "contact the IT Service Desk" in seen, "tapping it shows the whole description")
    check("Example Works" in seen and "Productivity" in seen, "with its publisher and category")
    shot("store-details")
    adb("shell", "input", "keyevent", "KEYCODE_BACK")
    time.sleep(2)
    tap("Field Survey")
    check("keeps it up to date" in " ".join(words()) and says("Field work"), "the required app's details are whole")
    shot("store-details-required")
    adb("shell", "input", "keyevent", "KEYCODE_BACK")
    time.sleep(2)

    tap("All categories*")
    shot("store-categories")
    if check(tap("No category*"), "there is an entry for apps without a category"):
        seen = words()
        check("Shift Planner" in seen and "Team Notes" not in seen, "it lists only those")
        shot("store-no-category")
        tap("No category")
        tap("All categories")

    # 60 KB/s: 3 MB take about 50 seconds. `emu network speed` slows only mobile data, which can't reach
    # the lab server, so Wi-Fi itself is slowed with Android's tc (adb root works on lab images).
    print("root:", adb("root"))
    adb("wait-for-device")
    time.sleep(2)
    # What comes in is policed (the download), not what goes out. Android keeps a clsact qdisc of its own on
    # wlan0 (netd's eBPF): the policer is one more filter at a priority of its own, removed alone afterwards.
    qd = adb("shell", "tc", "qdisc", "show", "dev", "wlan0")
    parent = "ffff:fff2" if "clsact" in qd else "ffff:"
    if "clsact" not in qd and "ingress" not in qd:
        adb("shell", "tc", "qdisc", "add", "dev", "wlan0", "handle", "ffff:", "ingress")
    police = ["shell", "tc", "filter", "add", "dev", "wlan0", "parent", parent, "protocol", "ip", "prio", "49", "u32",
              "match", "u32", "0", "0", "police", "rate", "480kbit", "burst", "32k", "drop"]
    print("qdisc:", qd, "| tc:", adb(*police) or "ok", "|", adb("shell", "tc", "filter", "show", "dev", "wlan0", "parent", parent))
    tap("Install", near="Team Notes")
    down = wait(lambda: says("Downloading"), 40, 1)
    check(down, f"during the download the store says so ({down})")
    shot("store-downloading")
    adb("shell", "cmd", "statusbar", "expand-notifications")
    time.sleep(3)
    note = says("Team Notes")
    check(note and "Downloading" in " ".join(words()), f"and so does the notification ({note})")
    shot("notification-downloading")
    adb("shell", "cmd", "statusbar", "collapse")
    print("tc off:", adb("shell", "tc", "filter", "del", "dev", "wlan0", "parent", parent, "prio", "49") or "ok")
    check(wait(lambda: "net.yplo.mydm.lab.notes" in adb("shell", "pm", "list", "packages"), 240), "the app is installed")
    check(wait(lambda: "Open" in words(), 40), "the open store shows it by itself")
    shot("store-installed")

    # Android's "Installed by your admin" pops up over the top bar for a few seconds: Refresh is under it.
    wait(lambda: not any("Installed by your admin" in t for t in words()), 30, 1)
    # A slow answer, so that the check can be seen.
    adb("emu", "network", "delay", "3000:3000")
    tap("Refresh")
    said = wait(lambda: says("Contacting the server") or says("Checked "), 20, 0.5)
    check(said, f"Refresh says that it checks ({said})")
    shot("refresh-contacting")
    adb("emu", "network", "delay", "none")
    said = wait(lambda: says("Checked "), 90, 1)
    check(said, f"and how it ended ({said})")
    shot("refresh-done")
    adb("shell", "cmd", "connectivity", "airplane-mode", "enable")
    time.sleep(4)
    tap("Refresh")
    said = wait(lambda: says("Can't reach the server"), 90, 1)
    check(said, "without a connection it says that the server can't be reached")
    shot("refresh-unreachable")
    adb("shell", "cmd", "connectivity", "airplane-mode", "disable")


if __name__ == "__main__":
    main()
