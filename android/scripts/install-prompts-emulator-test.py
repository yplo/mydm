# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: asking before updates and restarts (mdm.install_prompts@1, contract section 56) on the
Android emulator.

Wipes and boots the AVD headless, enrolls the agent as device owner over HTTPS and answers the
prompts through the real notification and screen: an update of an app waits while the phone is in
use, Later, Install now, a critical update, the countdown at the deadline, business hours, a quiet
install once the phone was put away for 10 minutes, and a restart sent "when allowed".

    sh server/deploy/lab.sh up prompts
    TESTAPPS=<folder with testapp-1.apk to testapp-7.apk> \\
      python -X utf8 android/scripts/install-prompts-emulator-test.py

Build the test apps with ./gradlew :testapp:assembleDebug -PtestappVersionCode=N. The deadline is
brought closer by moving the first question back in the agent's own file (a debug build lets run-as
do that). SHOTS=<folder> keeps pictures of the notification and the screen. Always targets
emulator-5554 and refuses to start while one runs: a real phone may be attached too.
"""
import html
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LAB = os.path.join(ROOT, ".lab-prompts")
API = "http://127.0.0.1:21940/api/v1"
DEVICE_URL = "https://10.0.2.2:21943"
APK = os.path.join(ROOT, "android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk")
TESTAPPS = os.environ["TESTAPPS"]
SHOTS = os.environ.get("SHOTS")
AVD = os.environ.get("AVD", "mdm35")
SDK = os.environ.get("ANDROID_SDK", os.path.expanduser("~/AppData/Local/Android/Sdk"))
ADB = os.path.join(SDK, "platform-tools", "adb.exe")
SERIAL = "emulator-5554"
PKG = "net.yplo.mydm.agent"
APP = "net.yplo.mydm.testapp"
PREFS = "shared_prefs/install_prompts.xml"
DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
results = []


def check(ok, what):
    results.append(bool(ok))
    print(("PASS: " if ok else "FAIL: ") + what, flush=True)
    if not ok:
        evidence(len(results))
    return ok


def evidence(n):
    """What the phone showed when a check failed: a picture, the screen's text, notifications, prefs."""
    d = os.path.join(LAB, "failed")
    os.makedirs(d, exist_ok=True)
    try:
        with open(os.path.join(d, f"{n:02}.png"), "wb") as f:
            f.write(subprocess.run([ADB, "-s", SERIAL, "exec-out", "screencap", "-p"], capture_output=True, timeout=60).stdout)
        with open(os.path.join(d, f"{n:02}.txt"), "w", encoding="utf-8") as f:
            f.write("== screen\n" + "\n".join(ui()) + "\n== prompt notification\n" + notified()
                    + "\n== prefs\n" + prefs() + "\n== ui\n" + adb("shell", "cat", "/sdcard/w.xml") + "\n== dumpsys notification\n" + adb("shell", "dumpsys", "notification", "--noredact"))
    except Exception as e:  # evidence is a help, never a reason to stop
        print(f"   (no evidence: {e})", flush=True)


def adb(*a, timeout=120, stdin=None):
    r = subprocess.run([ADB, "-s", SERIAL, *a], input=stdin, stdin=subprocess.DEVNULL if stdin is None else None,
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    return (r.stdout + r.stderr).replace("\r", "").strip()


def api(method, path, body=None, raw=None):
    with open(os.path.join(LAB, "admin.txt")) as f:
        h = {"Content-Type": "application/vnd.android.package-archive" if raw else "application/json", "Authorization": f"Bearer {f.read().strip()}"}
    req = urllib.request.Request(API + path, method=method, headers=h, data=raw or (json.dumps(body).encode() if body is not None else None))
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {path}: {e.code} {e.read().decode(errors='replace')[:400]}")


def sync():
    adb("shell", "am", "broadcast", "-n", f"{PKG}/.sync.SyncNowReceiver")


def wait(f, seconds, nudge=True):
    end = time.time() + seconds
    while time.time() < end:
        v = f()
        if v:
            return v
        if nudge:
            sync()
        time.sleep(4)
    return None


def version():
    m = re.search(r"versionCode=(\d+)", adb("shell", "dumpsys", "package", APP))
    return int(m[1]) if m else 0


def awake():
    adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
    adb("shell", "wm", "dismiss-keyguard")
    adb("shell", "svc", "power", "stayon", "true")


def asleep():
    adb("shell", "svc", "power", "stayon", "false")
    adb("shell", "input", "keyevent", "KEYCODE_SLEEP")


def boot_id():
    return adb("shell", "cat", "/proc/sys/kernel/random/boot_id")


def prefs():
    return html.unescape(adb("shell", "run-as", PKG, "cat", PREFS))


def ui():
    """Every text on the screen with the middle of its place."""
    adb("shell", "uiautomator", "dump", "/sdcard/w.xml")
    out = {}
    for m in re.finditer(r'text="([^"]+)"[^>]*?bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', adb("shell", "cat", "/sdcard/w.xml")):
        x0, y0, x1, y1 = map(int, m.groups()[1:])
        out[html.unescape(m[1])] = ((x0 + x1) // 2, (y0 + y1) // 2)
    return out


def see(text, seconds=25):
    """The place of a text (compared without case: notification buttons may be in capitals)."""
    def look():
        return next((at for t, at in ui().items() if text.lower() in t.lower()), None)
    return wait(look, seconds, nudge=False)


def tap(text, seconds=25):
    at = see(text, seconds)
    if at:
        adb("shell", "input", "tap", str(at[0]), str(at[1]))
        time.sleep(1.5)
    return at


def shade(opened):
    adb("shell", "cmd", "statusbar", "expand-notifications" if opened else "collapse")
    time.sleep(2)
    if opened:
        # Beside other notifications Android may show the prompt collapsed, without its buttons, and its group too:
        # open the group (the last expand button above the title) and then the prompt (the one beside its title).
        for _ in range(3):
            if see("Install now", 2) or see("Restart now", 1):
                return
            xml = adb("shell", "cat", "/sdcard/w.xml")
            title = re.search(r'text="(?:Updates are ready|Your phone needs to restart)"[^>]*?bounds="\[\d+,(\d+)\]\[\d+,(\d+)\]"', xml)
            if not title:
                return
            y = (int(title[1]) + int(title[2])) // 2
            beside = above = None
            for m in re.finditer(r'resource-id="android:id/expand_button" [^>]*?content-desc="Expand"[^>]*?bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', xml):
                x0, y0, x1, y1 = map(int, m.groups())
                at = ((x0 + x1) // 2, (y0 + y1) // 2)
                if y0 <= y <= y1:
                    beside = at
                elif y1 < y and (above is None or at[1] > above[1]):
                    above = at
            at = beside or above
            if not at:
                return
            adb("shell", "input", "tap", str(at[0]), str(at[1]))
            time.sleep(1.5)

def shot(name):
    if SHOTS:
        with open(os.path.join(SHOTS, name + ".png"), "wb") as f:
            f.write(subprocess.run([ADB, "-s", SERIAL, "exec-out", "screencap", "-p"], capture_output=True, timeout=60).stdout)


def notified():
    """The prompt's notification, if it is there."""
    d = adb("shell", "dumpsys", "notification", "--noredact")
    # Only the notifications shown now: the dump also lists queued and older ones.
    start = d.find("Notification List:")
    d = d[start:] if start >= 0 else ""
    end = re.search(r"\n  \S", d)
    d = d[:end.start()] if end else d
    # With several notifications Android adds a group summary on the same channel; it has no text of its own.
    for m in re.finditer(r"NotificationRecord\([^\n]*" + re.escape(PKG) + r"[^\n]*channel=mdm_prompts.*?(?=\n\s+NotificationRecord\(|\Z)", d, re.S):
        if "GROUP_SUMMARY" not in m[0].split("\n", 1)[0]:
            return m[0]
    return ""


def put_back(hours, minutes=0):
    """As if the first question had been asked that much earlier."""
    xml = adb("shell", "run-as", PKG, "cat", PREFS)
    new, n = re.subn(r"(&quot;first&quot;:)(\d+)", lambda m: m[1] + str(int(m[2]) - (hours * 60 + minutes) * 60_000), xml)
    pid = adb("shell", "pidof", PKG)
    adb("shell", f"run-as {PKG} sh -c 'kill -9 {pid}; cat > {PREFS}'", stdin=new)
    return n == 1


def main():
    if SERIAL in subprocess.run([ADB, "devices"], capture_output=True, text=True).stdout:
        sys.exit("an emulator is running already")
    emu = subprocess.Popen([os.path.join(SDK, "emulator", "emulator.exe"), "-avd", AVD, "-no-window", "-no-audio", "-no-snapshot",
                            "-no-boot-anim", "-wipe-data", "-gpu", "swiftshader_indirect"],
                           stdout=open(os.path.join(LAB, "emulator.log"), "w"), stderr=subprocess.STDOUT)
    try:
        run()
    finally:
        with open(os.path.join(LAB, "logcat.txt"), "w", encoding="utf-8") as f:
            f.write(adb("logcat", "-d"))
        adb("emu", "kill")
        try:
            emu.wait(60)
        except subprocess.TimeoutExpired:
            print("the emulator is still running")
    print(f"== install prompts on the emulator: {sum(results)} of {len(results)} passed")
    sys.exit(0 if results and all(results) else 1)


def run():
    adb("wait-for-device", timeout=240)
    if not check(wait(lambda: adb("shell", "getprop", "sys.boot_completed") == "1", 400, nudge=False), "the emulator booted"):
        return
    owner = wait(lambda: "Success" in adb("install", "-r", APK, timeout=300)
                 and "Success" in adb("shell", "dpm", "set-device-owner", f"{PKG}/.AdminReceiver"), 90, nudge=False)
    if not check(owner, "agent installed as device owner"):
        return
    awake()

    stamp = str(int(time.time()))
    gid = api("POST", "/device-groups", {"name": f"prompts-{stamp}"})["id"]
    pid = api("POST", "/policies", {"name": f"Prompts {stamp}"})["id"]

    def publish(n, prompts=None, schedule=None, critical=False):
        with open(os.path.join(TESTAPPS, f"testapp-{n}.apk"), "rb") as f:
            app = api("POST", "/apps/android", raw=f.read())["setting"]
        if critical:
            app["mdm"]["critical"] = True
        s = [{"type": "android.applications@1", "id": APP, "value": app}]
        if prompts is not None:
            s.append({"type": "mdm.install_prompts@1", "value": prompts})
        if schedule:
            s.append({"type": "mdm.update_schedule@1", "value": schedule})
        v = api("POST", f"/policies/{pid}/versions", {"settings": s})["version"]
        api("PUT", f"/device-groups/{gid}/policies", {"assignments": [{"policy_id": pid, "version": v, "priority": 10}]})

    publish(1, {})
    tok = api("POST", "/enrollment-tokens", {"platform": "android", "device_group_id": gid})["token"]
    pin = open(os.path.join(LAB, "ca_sha256.txt")).read().strip()
    adb("shell", "am", "start", "-n", f"{PKG}/.provisioning.AdbEnrollActivity", "--es", "server_url", DEVICE_URL,
        "--es", "enroll_token", tok, "--es", "ca_sha256", pin)
    dev = wait(lambda: next((d["id"] for d in api("GET", f"/devices?device_group_id={gid}")["items"]), None), 180, nudge=False)
    if not check(dev, f"enrolled ({dev})"):
        return

    def report(kind="android.applications"):
        r = api("GET", f"/devices/{dev}/reports")
        r = r if isinstance(r, list) else r["items"]
        return " | ".join(f"{s['state']}: {s.get('detail') or ''}" for s in (r[0]["settings"] if r else []) if s["type"].startswith(kind))

    def events(name):
        t = api("GET", f"/devices/{dev}/timeline?limit=200")
        return [e for e in (t if isinstance(t, list) else t["items"]) if e["title_key"] == "event." + name]

    check(wait(lambda: version() == 1, 180), "a first install doesn't ask")
    check(not notified(), "no notification")
    adb("shell", "am", "start", "-n", "com.android.settings/.Settings")

    print("== Later", flush=True)
    publish(2, {})
    check(wait(lambda: "waiting for the person" in report(), 120), f"an update waits for an answer: {report()}")
    check(version() == 1 and "Updates are ready" in notified(), "version 1 still runs, the phone asks")
    check("waiting for the person: 1" in report("mdm.install_prompts"), f"the setting says so: {report('mdm.install_prompts')}")
    shade(True)
    shot("android-install-prompt-notification")
    if check(tap("Later"), "Later in the notification") and check(tap("In 1 hour"), "offers 1 hour"):
        check(wait(lambda: "put off by the person" in report(), 60), f"put off: {report()}")
        check(not notified(), "the notification is gone")
    shade(False)
    asleep()
    for _ in range(3):
        sync()
        time.sleep(5)
    check(version() == 1, "put off also with the screen off")
    awake()
    row = wait(lambda: events("install_prompt_answered"), 60)
    check(row and row[0]["params"].get("answer") == "later" and row[0]["params"].get("until") and row[0]["params"].get("names"),
          f"on the timeline: {row and row[0]['params']}")
    check(len(events("install_prompt_shown")) == 1, "asked once, recorded once")

    print("== critical, and Install now", flush=True)
    publish(3, {}, critical=True)
    check(wait(lambda: version() == 3, 120), "a critical update installs at once")
    publish(4, {})
    check(wait(notified, 120) and version() == 3, "the next one asks again")
    shade(True)
    if check(tap("Updates are ready"), "tapping it opens the screen"):
        check(see("You can put it off 3 more times"), "the screen says how often it can be put off")
        shot("android-install-prompt")
        check(tap("Install now"), "Install now")
    shade(False)
    check(wait(lambda: version() == 4, 120), f"version 4 installed: {report()}")
    check(wait(lambda: any(e["params"].get("answer") == "now" for e in events("install_prompt_answered")), 60), "on the timeline")

    print("== deadline", flush=True)
    publish(5, {"max_snoozes": 0, "deadline_hours": 1, "countdown_minutes": 1})
    record = wait(notified, 120)
    check(record and "Install now" in record and "Later" not in record, "without snoozes there is no Later")
    adb("shell", "input", "keyevent", "KEYCODE_HOME")
    check(put_back(1), "an hour passes")
    check(wait(lambda: "countdown" in prefs(), 60) and version() == 4, "the countdown runs before the update")
    check(see("Save your work", 20), "its screen opens by itself")
    shot("android-install-prompt-countdown")
    check(wait(lambda: version() == 5, 120, nudge=False), "then the update installs without an answer")
    check(wait(lambda: events("install_prompt_deadline"), 60), "on the timeline")

    print("== business hours", flush=True)
    publish(6, {}, schedule={"business_hours": [{"days": DAYS, "start": "00:00", "end": "00:00"}]})
    check(wait(lambda: "business hours" in report(), 120), f"held: {report()}")
    check(not notified() and version() == 5, "nobody is asked during business hours")
    publish(6, {})
    check(wait(notified, 120) and version() == 5, "asked once they are over")

    print("== put away", flush=True)
    adb("shell", "input", "keyevent", "KEYCODE_HOME")
    asleep()
    off = time.time()
    time.sleep(60)
    sync()
    time.sleep(10)
    check(version() == 5, "not installed right after the screen went off")
    got = wait(lambda: version() == 6, 1500, nudge=False)
    check(got, f"installed by itself {int((time.time() - off) / 60)} minutes after the screen went off")
    awake()
    check(wait(lambda: not notified(), 30), "and no longer asked about")

    print("== restart", flush=True)
    b0 = boot_id()
    adb("shell", "dumpsys", "battery", "unplug")
    adb("shell", "dumpsys", "battery", "set", "level", "10")
    api("POST", f"/devices/{dev}/commands", {"type": "reboot", "params": {"when": "allowed"}})
    check(wait(lambda: "needs to restart" in notified(), 120), "a restart asks")
    asleep()
    time.sleep(20)
    sync()
    time.sleep(10)
    check(boot_id() == b0, "and doesn't happen while the phone lies locked")
    awake()
    shade(True)
    if check(tap("Restart now"), "Restart now"):
        check(wait(lambda: "Charge your phone" in notified(), 60), "on a low battery it waits for the charger")
        check(boot_id() == b0, "no restart yet")
    shade(False)
    adb("shell", "dumpsys", "battery", "reset")
    for _ in range(40):
        if boot_id() not in (b0, "") and "error" not in boot_id() and "not found" not in boot_id():
            break
        sync()
        time.sleep(4)
    adb("wait-for-device", timeout=240)
    check(wait(lambda: adb("shell", "getprop", "sys.boot_completed") == "1", 240, nudge=False) and boot_id() != b0, "then the phone restarts")
    awake()
    time.sleep(20)
    check(not notified(), "and doesn't ask again")

    print("== without the setting", flush=True)
    publish(7)
    check(wait(lambda: version() == 7, 180), "updates install at once, as before")
    check("rules" not in prefs() and not notified(), "nothing left of the prompts")
    api("POST", f"/devices/{dev}/commands", {"type": "unenroll", "params": {}})
    check(wait(lambda: api("GET", f"/devices/{dev}").get("status") == "retired", 120), "unenrolled")


main()
