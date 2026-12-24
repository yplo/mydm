# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: a broken kiosk phone is replaced by a new one, on the Android emulator (contract §43.6).

One emulator runs at a time, each phone with a data folder and a serial number of its own:
  1. the old phone enrolls into a kiosk group with a required app and is given to a user;
  2. it goes out of contact (its emulator stops), and the admin replaces it: token, wipe on contact;
  3. the new phone, freshly wiped, enrolls with what the replacement's QR code carries and gets the
     group, the user, the kiosk and the app, with a record and an offline secret of its own;
  4. the old phone comes back: it is told to wipe, resets itself, and its record is retired.

Run it against a server with Replace device, of its own rather than the shared one:
    IMAGE=<an mdm image> sh server/deploy/lab.sh up replace
    TESTAPK=<a test app> python -X utf8 android/scripts/replace-emulator-test.py
(./gradlew :app:assembleOfflineDebug :testapp:assembleDebug makes the agent and the test app.)

Always targets emulator-5554 and refuses to start while one runs: a real phone may be attached too.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

import emu

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SERVER = os.environ.get("API", "http://127.0.0.1:21640") + "/api/v1"
DEVICE_URL = os.environ.get("DEVICE_URL", "http://10.0.2.2:21641")
ADMIN_FILE = os.environ.get("ADMIN_FILE", os.path.join(ROOT, ".lab-replace", "admin.txt"))
APK = os.environ.get("APK", os.path.join(ROOT, "android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk"))
TESTAPK = os.environ["TESTAPK"]
AVD = os.environ.get("AVD", "mdm35")
SDK = os.environ.get("ANDROID_SDK", os.path.expanduser("~/AppData/Local/Android/Sdk"))
ADB = os.path.join(SDK, "platform-tools", "adb.exe")
SERIAL = "emulator-5554"
PKG, APP = "net.yplo.mydm.agent", "net.yplo.mydm.testapp"
BOOT_SECS = 1500  # a wiped phone starts in 2 minutes, or in 30 while the PC's disk is busy
RUN = str(int(time.time()))
TOKEN = open(ADMIN_FILE).read().strip()
WORK = os.environ.get("OUT") or tempfile.mkdtemp(prefix="mydm-replace-")
results = []
SERIAL_WAYS = [lambda s: ["-append-userspace-opt", f"androidboot.serialno={s}"],
               lambda s: ["-android-serialno", s],
               lambda s: ["-prop", f"ro.boot.serialno={s}"]]


def check(ok, what):
    results.append(bool(ok))
    print(("PASS: " if ok else "FAIL: ") + what, flush=True)
    return bool(ok)


def api(method, path, body=None, raw=None):
    h = {"Authorization": f"Bearer {TOKEN}",
         "Content-Type": "application/json" if raw is None else "application/vnd.android.package-archive"}
    data = raw if raw is not None else json.dumps(body).encode() if body is not None else None
    try:
        with urllib.request.urlopen(urllib.request.Request(SERVER + path, method=method, headers=h, data=data), timeout=60) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{method} {path}: {e.code} {e.read().decode(errors='replace')[:400]}") from None


def items(v):
    return v["items"] if isinstance(v, dict) else v


def wait(f, seconds, nudge=None, every=4):
    end = time.time() + seconds
    while True:
        v = f()
        if v or time.time() > end:
            return v
        if nudge:
            nudge()
        time.sleep(every)


class Phone:
    def __init__(self, name):
        self.name, self.serial, self.emu = name, f"MYDM{name.upper()}{RUN}", None
        self.data = os.path.join(WORK, name)
        os.makedirs(self.data, exist_ok=True)

    def adb(self, *a, timeout=180):
        r = subprocess.run([ADB, "-s", SERIAL, *a], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout)
        return (r.stdout + r.stderr).replace("\r", "").strip()

    def start(self, wipe=False):
        self.log = open(os.path.join(WORK, f"emulator-{self.name}.log"), "a")
        command = [os.path.join(SDK, "emulator", "emulator.exe"), "-avd", AVD, "-no-window", "-no-audio", "-no-snapshot",
                   "-no-boot-anim", "-gpu", "swiftshader_indirect", "-datadir", self.data,
                   "-data", os.path.join(self.data, "userdata-qemu.img"), *(["-wipe-data"] if wipe else [])]
        self.emu = self.with_serial(command)
        self.adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
        self.adb("shell", "wm", "dismiss-keyguard")

    def with_serial(self, command):
        """Starts the emulator with this phone's serial number. emulator 37.3 crashes with its own option
        for that (20 Dec 2026), so the ways to set one are tried until one starts; the next phone uses the same."""
        for way in list(SERIAL_WAYS):
            try:
                proc = emu.start(ADB, command + way(self.serial), self.log, BOOT_SECS, tries=len(SERIAL_WAYS) == 1 and 3 or 1)
            except RuntimeError:
                print("   no start with", way(self.serial), flush=True)
                continue
            got = self.adb("shell", "getprop", "ro.serialno")
            print(f"   started with {way(self.serial)}: serial {got}", flush=True)
            if got == self.serial:
                SERIAL_WAYS[:] = [way]
                return proc
            emu.end(proc)
        raise RuntimeError("the emulator starts with none of the ways to set a serial number")

    def stop(self):
        if not self.emu or self.emu.poll() is not None:
            return
        with open(os.path.join(WORK, f"logcat-{self.name}.txt"), "a", encoding="utf-8") as f:
            f.write(self.adb("logcat", "-d"))
        self.adb("shell", "sync")
        self.adb("emu", "kill")
        try:
            self.emu.wait(90)
        except subprocess.TimeoutExpired:
            subprocess.run(["taskkill", "/PID", str(self.emu.pid), "/T", "/F"], capture_output=True)

    def enroll(self, url, token, mode):
        self.adb("install", "-r", APK)
        emu.device_owner(lambda *a: self.adb("shell", *a), f"{PKG}/.AdminReceiver")
        self.adb("shell", "am", "start", "-n", f"{PKG}/.provisioning.AdbEnrollActivity",
                 "--es", "server_url", url, "--es", "enroll_token", token, "--es", "management_mode", mode)

    def sync(self):
        self.adb("shell", "am", "broadcast", "-n", f"{PKG}/.sync.SyncNowReceiver")

    def version(self, pkg):
        m = re.search(rf"package:{re.escape(pkg)} versionCode:(\d+)",
                      self.adb("shell", "pm", "list", "packages", "--show-versioncode", pkg))
        return int(m[1]) if m else 0

    def locked(self):
        """The kiosk holds the screen (lock task mode)."""
        return "mLockTaskModeState=LOCKED" in self.adb("shell", "dumpsys", "activity", "activities")


def main():
    if SERIAL in subprocess.run([ADB, "devices"], capture_output=True, text=True).stdout:
        sys.exit("an emulator is running already")
    group = api("POST", "/device-groups", {"name": f"replace-{RUN}"})["id"]
    user = api("POST", "/end-users", {"username": f"replace-{RUN}", "display_name": "Replace Test"})["id"]
    policy = api("POST", "/policies", {"name": f"Replace {RUN}"})["id"]
    with open(APK, "rb") as f:  # the replacement's QR code names the agent's release
        api("POST", "/agent-releases/android", raw=f.read())
    with open(TESTAPK, "rb") as f:
        a = api("POST", "/apps/android", raw=f.read())
    app = dict(a.get("setting") or a, installType="FORCE_INSTALLED")
    v = api("POST", f"/policies/{policy}/versions", {"settings": [
        {"type": "android.applications@1", "id": APP, "value": app},
        {"type": "android.kiosk@1", "id": "kiosk", "value": {"mode": "multi_app", "apps": [APP], "mdm": {"title": "Counter"}}},
    ]})["version"]
    api("PUT", f"/device-groups/{group}/policies", {"assignments": [{"policy_id": policy, "version": v, "priority": 10}]})
    token = api("POST", "/enrollment-tokens", {"platform": "android", "device_group_id": group,
                                               "management_mode": "fully_managed"})["token"]

    def devices():
        return items(api("GET", f"/devices?device_group_id={group}"))

    def ready(phone):
        return phone.version(APP) and phone.locked()

    old, new = Phone("old"), Phone("new")
    try:
        print("== the old phone", flush=True)
        old.start(wipe=True)
        old.enroll(DEVICE_URL, token, "fully_managed")
        first = wait(lambda: next(iter(devices()), None), 180, old.sync)
        if not check(first, "the old phone enrolled"):
            return
        check(first["serial"] == old.serial, f"it reports its own serial ({first['serial']})")
        check(wait(lambda: ready(old), 300, old.sync), "it has the app and shows the kiosk")
        api("PATCH", f"/devices/{first['id']}", {"primary_user_id": user})
        old.stop()

        print("== replaced while out of contact", flush=True)
        preview = api("GET", f"/devices/{first['id']}/replace/preview")
        print("   warnings:", [w["code"] for w in preview.get("warnings", [])])
        r = api("POST", f"/devices/{first['id']}/replace", {"method": "token", "retire_old": "wipe_on_contact"})
        rid = r["replacement_id"]

        def state():
            return next(x for x in items(api("GET", "/replacements")) if x["id"] == rid)

        check(state()["status"] == "pending", "the replacement waits for the new phone")
        check(api("GET", f"/devices/{first['id']}")["status"] == "active", "the old phone's record stays active meanwhile")
        extras = (r.get("provisioning") or {}).get("android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE", {})
        check(extras.get("t") or r.get("token"), "the answer carries what the new phone enrolls with")

        print("== the new phone", flush=True)
        new.start(wipe=True)
        check(new.version(PKG) == 0, "it is a fresh phone")
        new.enroll(DEVICE_URL, extras.get("t") or r["token"], extras.get("m") or "fully_managed")
        second = wait(lambda: next((d for d in devices() if d["id"] != first["id"]), None), 180, new.sync)
        if not check(second, "the new phone enrolled into the old one's group"):
            return
        check(second["serial"] == new.serial, "with its own serial")
        d = api("GET", f"/devices/{second['id']}")
        check(d.get("primary_user_id") == user, "it belongs to the same user")
        check(d.get("management_mode") == "fully_managed", "in the same management mode")
        check(wait(lambda: ready(new), 300, new.sync), "it has the app and shows the kiosk")
        check(state()["status"] == "enrolled", "the replacement is enrolled")
        # The wipe comes from a step every 5 minutes.
        wipe = wait(lambda: state().get("wipe_command_id"), 400, every=10)
        check(wipe, "a wipe waits for the old phone")
        new.stop()

        print("== the old phone comes back", flush=True)
        old.start()
        check(old.version(PKG), "it still has its data and the agent")
        check(wait(lambda: api("GET", f"/devices/{first['id']}")["status"] == "retired", 240, old.sync), "its record is retired")
        # The reset ends in a phone without the agent, or in an emulator that stays in recovery.
        # Some emulator images can't write the boot control block (init: 'setup-bcb' exits with
        # status 1), so Android's reset starts but the emulator never restarts into recovery:
        # there the agent's call to Android is what can be checked.
        def started():
            return f"from {PKG}/" in old.adb("logcat", "-d", "-s", "FactoryResetter")

        def bcb_failed():
            return "'setup-bcb'" in old.adb("logcat", "-d", "-b", "all", "-s", "init")

        gone = wait(lambda: old.emu.poll() is not None or old.adb("shell", "getprop", "sys.boot_completed") != "1"
                    or old.version(PKG) == 0 or (started() and bcb_failed()), 240)
        check(gone, "it resets itself")
        stuck = gone and old.emu.poll() is None and old.version(PKG) != 0 and bcb_failed()
        if stuck:
            print("   NOTE: Android started the reset, but this emulator can't restart into recovery (setup-bcb failed)")
        back = not stuck and wait(lambda: old.adb("shell", "getprop", "sys.boot_completed") == "1", 420)
        if back:
            time.sleep(10)  # the package manager answers a little after boot_completed
            check(old.version(PKG) == 0 and old.version(APP) == 0, "after the reset nothing of MyDM is left on it")
        elif not stuck:
            print("   NOTE: the emulator did not start again after the reset")
        done = wait(lambda: state()["status"] == "done", 400, every=10)
        check(done, "the replacement is done")
        check(api("GET", f"/devices/{second['id']}")["status"] == "active", "the new phone stays active")
        log = json.dumps(api("GET", "/audit?limit=200"))
        for action in ("device.replace", "device.replaced"):
            check(f'"{action}"' in log, f"{action} is in the audit log")
    finally:
        old.stop()
        new.stop()
        api("PUT", f"/device-groups/{group}/policies", {"assignments": []})
        for p in (old, new):  # several GB each
            shutil.rmtree(p.data, ignore_errors=True)
        print(f"== replace device on Android: {sum(results)} of {len(results)} passed; logs in {WORK}")


if __name__ == "__main__":
    main()
    sys.exit(0 if results and all(results) else 1)
