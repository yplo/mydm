# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: messages from IT as notifications on Android (contract section 60,
docs/design/progress-and-notifications-on-devices.md "Build spec: messages to device users in
native notifications") on the emulator, against the shared lab server on 8080 with a group of its own.

Wipes and boots the AVD headless, enrolls the agent as device owner, then sends message commands:
1. the message is a notification on the channel mdm_messages, which is high importance (heads-up),
   with the title and the whole body;
2. a second message stands beside the first (one notification per message, never one replacing
   another);
3. the acknowledgement says it was shown.

    ./gradlew :app:assembleOfflineDebug
    python -X utf8 android/scripts/messages-emulator-test.py      (SHOTS=<folder> keeps a screenshot)

Always targets emulator-5554 and refuses to start while one runs: a real phone may be attached too.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
API = os.environ.get("API", "http://127.0.0.1:8080") + "/api/v1"
DEVICE_URL = os.environ.get("DEVICE_URL", "http://10.0.2.2:8081")
ADMIN_FILE = os.environ.get("ADMIN_FILE", os.path.join(ROOT, "..", "mydm", ".lab-demo", "admin.txt"))
APK = os.environ.get("APK", os.path.join(ROOT, "android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk"))
AVD = os.environ.get("AVD", "mdm35")
SDK = os.environ.get("ANDROID_SDK", os.path.expanduser("~/AppData/Local/Android/Sdk"))
ADB = os.path.join(SDK, "platform-tools", "adb.exe")
SHOTS = os.environ.get("SHOTS")
SERIAL = "emulator-5554"
PKG = "net.yplo.mydm.agent"
TOKEN = open(ADMIN_FILE).read().strip()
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


def api(method, path, body=None):
    req = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"})
    with urllib.request.urlopen(req, timeout=60) as r:
        t = r.read()
        return json.loads(t) if t else None


def items(v):
    return v["items"] if isinstance(v, dict) else v or []


def wait(f, seconds, every=4, nudge=True):
    end = time.time() + seconds
    while time.time() < end:
        v = f()
        if v:
            return v
        if nudge:
            adb("shell", "am", "broadcast", "-n", f"{PKG}/.sync.SyncNowReceiver")
        time.sleep(every)
    return None


def notifications():
    """Our notifications as dumpsys lists them: one block per NotificationRecord."""
    out = adb("shell", "dumpsys", "notification", "--noredact")
    return [b for b in out.split("NotificationRecord(")[1:] if f"pkg={PKG}" in b[:300]]


def message(dev, title, body):
    c = api("POST", f"/devices/{dev}/commands", {"type": "message", "params": {"title": title, "body": body}})
    cid = c.get("id") or c.get("command_id")

    def acked():
        for x in items(api("GET", f"/devices/{dev}/commands")):
            if (x.get("id") or x.get("command_id")) == cid and x.get("status") not in (None, "pending", "sent", "queued"):
                return x
        return None
    return wait(acked, 180) or {}


def main():
    if SERIAL in subprocess.run([ADB, "devices"], capture_output=True, text=True).stdout:
        sys.exit("an emulator is running already")
    log = open(os.path.join(tempfile.gettempdir(), "mdm-messages-emulator.log"), "w")
    emu = subprocess.Popen([os.path.join(SDK, "emulator", "emulator.exe"), "-avd", AVD, "-no-window", "-no-audio",
                            "-no-snapshot", "-no-boot-anim", "-wipe-data", "-gpu", "swiftshader_indirect"],
                           stdout=log, stderr=subprocess.STDOUT)
    group = None
    try:
        group = run()
    finally:
        adb("emu", "kill")
        try:
            emu.wait(60)
        except subprocess.TimeoutExpired:
            subprocess.run(["taskkill", "/PID", str(emu.pid), "/T", "/F"], capture_output=True)
        if group:
            try:
                time.sleep(5)
                api("DELETE", f"/device-groups/{group}")
            except Exception as e:  # best effort: say what was left
                print(f"  group left: {e}", flush=True)
    print(f"== messages on the emulator: {sum(results)} of {len(results)} passed")
    sys.exit(0 if results and all(results) else 1)


def run():
    adb("wait-for-device", timeout=600)
    if not check(wait(lambda: adb("shell", "getprop", "sys.boot_completed") == "1", 1500, 5, nudge=False), "the emulator booted"):
        return None
    adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
    adb("shell", "wm", "dismiss-keyguard")
    owner = wait(lambda: "Success" in adb("install", "-r", APK, timeout=300)
                 and "Success" in adb("shell", "dpm", "set-device-owner", f"{PKG}/.AdminReceiver"), 180, 10, nudge=False)
    if not check(owner, "agent installed as device owner"):
        return None
    group = api("POST", "/device-groups", {"name": f"Messages lab android {int(time.time())}"})["id"]
    tok = api("POST", "/enrollment-tokens", {"platform": "android", "device_group_id": group, "max_uses": 1})
    adb("shell", "am", "start", "-n", f"{PKG}/.provisioning.AdbEnrollActivity", "--es", "server_url", DEVICE_URL,
        "--es", "enroll_token", tok.get("token") or tok.get("secret"))
    dev = wait(lambda: next((d["id"] for d in items(api("GET", f"/devices?device_group_id={group}"))), None), 240)
    if not check(dev, f"enrolled in the lab group ({dev})"):
        return group
    try:
        a = message(dev, "Maintenance tonight", "Save your work before 8 pm & sign out. " + "More details follow. " * 12)
        check(a.get("status") == "done", f"acknowledged ({a.get('status')}: {a.get('result_detail') or a.get('detail') or ''})")
        n = wait(lambda: [b for b in notifications() if "Maintenance tonight" in b], 60, nudge=False) or []
        block = n[0] if n else ""
        check(n, "shown as a notification")
        check("channel=mdm_messages" in block or "mdm_messages" in block, "on the messages channel")
        ch = adb("shell", "dumpsys", "notification", "--noredact")
        imp = next((l for l in ch.splitlines() if "mdm_messages" in l and "mImportance=" in l), "")
        check("mImportance=4" in imp, f"the channel is high importance, so it pops up ({imp.strip()[:160]})")
        check("More details follow." * 1 in block and "category=msg" in block, "the whole body and the message category")
        if SHOTS:
            adb("shell", "cmd", "statusbar", "expand-notifications")
            time.sleep(3)
            os.makedirs(SHOTS, exist_ok=True)
            with open(os.path.join(SHOTS, "android-message-notification.png"), "wb") as f:
                f.write(subprocess.run([ADB, "-s", SERIAL, "exec-out", "screencap", "-p"], capture_output=True).stdout)
            adb("shell", "cmd", "statusbar", "collapse")
        message(dev, "Printer moved", "The 3rd floor printer is now in room 304.")
        both = wait(lambda: (lambda t: "Maintenance tonight" in t and "Printer moved" in t)("".join(notifications())), 60, nudge=False)
        check(both, "a second message stands beside the first")
    finally:
        u = api("POST", f"/devices/{dev}/commands", {"type": "unenroll", "params": {}})
        wait(lambda: any((x.get("id") or x.get("command_id")) == u.get("id") and x.get("status") not in ("queued", "pending", "sent")
                         for x in items(api("GET", f"/devices/{dev}/commands"))), 120)
    return group


if __name__ == "__main__":
    main()
