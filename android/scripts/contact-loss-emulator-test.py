# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the notice and the lock after a long time without contact, on the Android emulator (§57).

The phone reaches the server through a relay in this script, so "no contact" is the relay closed,
with the phone's own network left on. Weeks pass by raising the count the agent saved.
  1. notice after 5 days: notification and status screen, no lock;
  2. lock after 20 days and a week of notice: survives a restart, says nothing about location;
  3. the relay opens: Try again unlocks the phone;
  4. locked again, opened by an offline code, and not locked again before the next contact.

    sh server/deploy/lab.sh up contactloss
    python -X utf8 android/scripts/contact-loss-emulator-test.py
(./gradlew :app:assembleOfflineDebug makes the agent.) SHOTS=<folder> keeps pictures of the screens.
Always targets emulator-5554 and refuses to start while one runs: a real phone may be attached too.
"""
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

import emu

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SERVER = os.environ.get("API", "http://127.0.0.1:22040") + "/api/v1"
DEVICE = ("127.0.0.1", int(os.environ.get("DEVICE_PORT", "22041")))
ADMIN_FILE = os.environ.get("ADMIN_FILE", os.path.join(ROOT, ".lab-contactloss", "admin.txt"))
APK = os.environ.get("APK", os.path.join(ROOT, "android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk"))
AVD = os.environ.get("AVD", "mdm35")
SDK = os.environ.get("ANDROID_SDK", os.path.expanduser("~/AppData/Local/Android/Sdk"))
ADB = os.path.join(SDK, "platform-tools", "adb.exe")
SHOTS = os.environ.get("SHOTS")
SERIAL = "emulator-5554"
PKG = "net.yplo.mydm.agent"
JOB = "1201"  # ContactLossJob.ID
DAY = 86400
BOOT_SECS = 1500  # a wiped phone starts in 2 minutes, or in 30 while the PC's disk is busy
RUN = str(int(time.time()))
TOKEN = open(ADMIN_FILE).read().strip()
WORK = tempfile.mkdtemp(prefix="mydm-contact-")
results = []


def check(ok, what):
    results.append(bool(ok))
    print(("PASS: " if ok else "FAIL: ") + what, flush=True)
    return bool(ok)


def api(method, path, body=None):
    h = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}
    data = json.dumps(body).encode() if body is not None else None
    try:
        with urllib.request.urlopen(urllib.request.Request(SERVER + path, method=method, headers=h, data=data), timeout=60) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{method} {path}: {e.code} {e.read().decode(errors='replace')[:400]}") from None


def wait(f, seconds, nudge=None, every=3):
    end = time.time() + seconds
    while True:
        v = f()
        if v or time.time() > end:
            return v
        if nudge:
            nudge()
        time.sleep(every)


class Relay:
    """A TCP relay to the device API that can be closed: the port then refuses, as a dead server does."""

    def __init__(self):
        self.listener, self.port, self.open_ = None, 0, set()

    def open(self):
        if self.listener and self.listener.fileno() >= 0:
            return  # already listening
        self.listener = socket.create_server(("127.0.0.1", self.port))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, args=(self.listener,), daemon=True).start()

    def close(self):
        self.listener.close()
        for s in list(self.open_):
            s.close()
        self.open_.clear()

    def _accept(self, listener):
        while True:
            try:
                a, _ = listener.accept()
                b = socket.create_connection(DEVICE, 10)
            except OSError:
                if listener.fileno() < 0:
                    return
                continue
            self.open_ |= {a, b}
            for x, y in ((a, b), (b, a)):
                threading.Thread(target=self._pump, args=(x, y), daemon=True).start()

    def _pump(self, x, y):
        try:
            while d := x.recv(65536):
                y.sendall(d)
        except OSError:
            pass
        for s in (x, y):
            s.close()
            self.open_.discard(s)


def adb(*a, timeout=180):
    r = subprocess.run([ADB, "-s", SERIAL, *a], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout)
    return (r.stdout + r.stderr).replace("\r", "").strip()


def booted():
    return adb("shell", "getprop", "sys.boot_completed") == "1"


def wake():
    adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
    adb("shell", "wm", "dismiss-keyguard")


def sync():
    adb("shell", "am", "broadcast", "-n", f"{PKG}/.sync.SyncNowReceiver")


def count():
    try:
        return json.loads(adb("shell", "run-as", PKG, "cat", "no_backup/contact_loss.json"))
    except ValueError:
        return {}


def pass_days(days, noticed=None):
    """As if `days` had passed since the last contact, and the notice had stood since day `noticed`."""
    c = count()
    c["counted_secs"] = int(days * DAY)
    if noticed is not None:
        c["notice_secs"] = int(noticed * DAY)
    local = os.path.join(WORK, "c.json")
    with open(local, "w") as f:
        json.dump(c, f)
    adb("push", local, "/data/local/tmp/c.json")
    adb("shell", f"cat /data/local/tmp/c.json | run-as {PKG} sh -c 'cat > no_backup/contact_loss.json'")
    look()


def look():
    """The job's look, run now; it is done when the saved count has moved on."""
    before = count().get("at")
    adb("shell", "cmd", "jobscheduler", "run", "-f", PKG, JOB)
    wait(lambda: count().get("at") != before, 30, every=1)


def notified():
    return "No contact for a long time" in adb("shell", "dumpsys", "notification", "--noredact")


def locked():
    return "mLockTaskModeState=LOCKED" in adb("shell", "dumpsys", "activity", "activities")


def screen():
    """The screen's elements: (text, resource id, centre)."""
    adb("shell", "uiautomator", "dump", "/sdcard/ui.xml")
    out = []
    for n in re.findall(r"<node [^>]*>", adb("shell", "cat", "/sdcard/ui.xml")):
        at = dict(re.findall(r'([\w-]+)="([^"]*)"', n))
        x = [int(v) for v in re.findall(r"\d+", at.get("bounds", ""))]
        if len(x) == 4:
            out.append((at.get("text", ""), at.get("resource-id", "").split("/")[-1], ((x[0] + x[2]) // 2, (x[1] + x[3]) // 2)))
    return out


def find(text=None, rid=None):
    return next((e for e in screen() if (text and text in e[0]) or (rid and rid == e[1])), None)


def tap(e, times=1):
    cmd = f"input tap {e[2][0]} {e[2][1]}"
    adb("shell", "; ".join([cmd] * times))


def shot(name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        with open(os.path.join(SHOTS, name + ".png"), "wb") as f:
            f.write(subprocess.run([ADB, "-s", SERIAL, "exec-out", "screencap", "-p"], capture_output=True).stdout)


def location_mode():
    return adb("shell", "settings", "get", "secure", "location_mode")


def main():
    if SERIAL in subprocess.run([ADB, "devices"], capture_output=True, text=True).stdout:
        sys.exit("an emulator is running already")
    group = api("POST", "/device-groups", {"name": f"contact-{RUN}"})["id"]
    policy = api("POST", "/policies", {"name": f"Contact {RUN}"})["id"]
    v = api("POST", f"/policies/{policy}/versions", {"settings": [
        {"type": "mdm.contact_loss@1", "id": "contact", "value": {"notice_after_days": 5, "lock_after_days": 20}},
        {"type": "mdm.helpdesk@1", "id": "helpdesk", "value": {"name": "IT support", "phone": "+65 6123 4567"}},
    ]})["version"]
    api("PUT", f"/device-groups/{group}/policies", {"assignments": [{"policy_id": policy, "version": v, "priority": 10}]})
    token = api("POST", "/enrollment-tokens", {"platform": "android", "device_group_id": group,
                                               "management_mode": "fully_managed"})["token"]
    relay = Relay()
    relay.open()
    data = os.path.join(WORK, "phone")
    os.makedirs(data)
    log = open(os.path.join(WORK, "emulator.log"), "a")
    phone = None

    def in_contact():
        """Open the relay and wait for a round to start the count again."""
        relay.open()
        wait(lambda: count().get("counted_secs", 1) == 0 and not count().get("released"), 120, sync)

    try:
        phone = emu.start(ADB, [
            os.path.join(SDK, "emulator", "emulator.exe"), "-avd", AVD, "-no-window", "-no-audio", "-no-snapshot",
            "-no-boot-anim", "-gpu", "swiftshader_indirect", "-datadir", data,
            "-data", os.path.join(data, "userdata-qemu.img"), "-wipe-data"], log, BOOT_SECS)
        wake()
        adb("install", "-r", APK)
        emu.device_owner(lambda *a: adb("shell", *a), f"{PKG}/.AdminReceiver")
        adb("shell", "am", "start", "-n", f"{PKG}/.provisioning.AdbEnrollActivity", "--es", "server_url",
            f"http://10.0.2.2:{relay.port}", "--es", "enroll_token", token, "--es", "management_mode", "fully_managed")

        def device():
            v = api("GET", f"/devices?device_group_id={group}")
            return next(iter(v["items"] if isinstance(v, dict) else v), None)

        d = wait(device, 180, sync)
        if not check(d, "the phone enrolled"):
            return

        def reported():
            r = api("GET", f"/devices/{d['id']}/reports?limit=1")
            return '"mdm.contact_loss@1"' in json.dumps(r) and r

        r = wait(reported, 120, sync)
        check(r and "notice only" not in json.dumps(r), "the setting is in force, with the lock")
        check(count().get("counted_secs") == 0, "the count starts at a contact")
        where = location_mode()

        print("== notice", flush=True)
        relay.close()
        pass_days(4)
        check(not notified(), "nothing after 4 days")
        pass_days(5)
        check(notified() and not locked(), "after 5 days a notification, no lock")
        adb("shell", "am", "start", "-n", f"{PKG}/.ui.StatusActivity")
        check(wait(lambda: find("has not reached your organization since"), 20), "the status screen says since when")
        shot("android-contact-loss-notice")
        pass_days(30)
        check(not locked(), "long past the lock, but without a week of notice: no lock")

        print("== lock", flush=True)
        pass_days(40, noticed=5)
        check(wait(locked, 30), "the phone locks")
        check(wait(lambda: find("This phone is locked because"), 30), "the screen says why")
        check(find("+65 6123 4567") and find("Try again"), "with the helpdesk's number and Try again")
        check(not find("shares its location"), "and nothing about location")
        check(location_mode() == where, "location is as it was")
        shot("android-contact-loss-lock")
        adb("reboot")
        wait(lambda: not booted(), 60, every=1)
        wait(booted, 600)
        wake()
        check(wait(locked, 120), "it is still locked after a restart")

        print("== contact", flush=True)
        relay.open()
        again = wait(lambda: find("Try again"), 60)
        if again:
            tap(again)
        check(wait(lambda: not locked(), 120), "Try again reaches the server, which opens the phone")
        check(count().get("counted_secs") == 0 and not notified(), "the count starts again and the notice is gone")

        print("== offline code", flush=True)
        in_contact()
        relay.close()
        pass_days(40, noticed=5)
        check(wait(locked, 30), "locked again")
        title = wait(lambda: find("No contact for a long time"), 30)
        tap(title, 7)
        challenge = wait(lambda: find(rid="challenge"), 30)
        if check(challenge, "seven taps on the title open the unlock screen"):
            code = api("POST", f"/devices/{d['id']}/unlock-codes",
                       {"action": "exit_lost_mode", "challenge": challenge[0].replace(" ", "")})["code"]
            tap(find(rid="code"))
            adb("shell", "input", "text", code)
            adb("shell", "input", "keyevent", "KEYCODE_ENTER")
            check(wait(lambda: not locked(), 30), "the code opens it without the server")
        pass_days(60, noticed=5)
        time.sleep(5)
        check(not locked() and count().get("released"), "it isn't locked again before the next contact")
        in_contact()
        check(count().get("released") is False, "the next contact starts anew")
        seen = wait(lambda: (s := json.dumps(api("GET", f"/devices/{d['id']}/reports?limit=50"))).count("contact_loss.unlocked") >= 2 and s,
                    120, sync)
        check(seen and "contact_loss.locked" in seen and "offline_code" in seen, "the server hears of each lock and how it ended")
    finally:
        if phone:
            with open(os.path.join(WORK, "logcat.txt"), "w", encoding="utf-8") as f:
                f.write(adb("logcat", "-d"))
            adb("emu", "kill")
            try:
                phone.wait(90)
            except subprocess.TimeoutExpired:
                emu.end(phone)
        api("PUT", f"/device-groups/{group}/policies", {"assignments": []})
        shutil.rmtree(data, ignore_errors=True)  # several GB
        print(f"== no contact on Android: {sum(results)} of {len(results)} passed; logs in {WORK}")


if __name__ == "__main__":
    main()
    sys.exit(0 if results and all(results) else 1)
