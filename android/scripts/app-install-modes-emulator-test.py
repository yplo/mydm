# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: which app installs ask the person, per management mode, on the Android emulator
(docs/design/android-management-modes.md "Apps in the work profile").

For each mode (fully managed, personal phone with a work profile, company-owned work profile) it
wipes and boots the AVD headless, enrolls against the shared lab server in a group of its own, and
publishes required apps from the content store:
  1. a first install: silent on a fully managed phone. In a work profile Android wants the person's
     confirmation: the agent reports waiting_for_user, its notification opens Android's own
     question, and answering it installs the app;
  2. an update of that app: never asks, in any mode;
  3. work profiles: an app that is already on the personal side (reported, not assumed, how it
     reaches the profile).

Build three test apps first (one signing key, the debug key) into one folder:
    ./gradlew :testapp:assembleDebug -PtestappVersionCode=1|2              -> testapp-1.apk, testapp-2.apk
    ./gradlew :testapp:assembleDebug -PtestappId=net.yplo.mydm.copyapp -PtestappLabel="MyDM copy app" -> copyapp-1.apk
    TESTAPPS=<that folder> ADMIN_FILE=<file with the server's admin token> \\
      python -X utf8 android/scripts/app-install-modes-emulator-test.py [fully_managed] [byod] [cope]

Always targets emulator-5554 and refuses to start while one runs: a real phone may be attached too.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

import emu

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SERVER = os.environ.get("API", "http://127.0.0.1:8080") + "/api/v1"
DEVICE_URL = os.environ.get("DEVICE_URL", "http://10.0.2.2:8081")
ADMIN_FILE = os.environ.get("ADMIN_FILE", os.path.join(ROOT, "..", "mydm", ".lab-demo", "admin.txt"))
APK = os.environ.get("APK", os.path.join(ROOT, "android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk"))
TESTAPPS = os.environ["TESTAPPS"]
OUT = os.environ.get("OUT", TESTAPPS)
AVD = os.environ.get("AVD", "mdm35")
SDK = os.environ.get("ANDROID_SDK", os.path.expanduser("~/AppData/Local/Android/Sdk"))
ADB = os.path.join(SDK, "platform-tools", "adb.exe")
SERIAL = "emulator-5554"
PKG = "net.yplo.mydm.agent"
APP, COPY = "net.yplo.mydm.testapp", "net.yplo.mydm.copyapp"
BOOT_SECS = 1500  # a wiped phone starts in 2 minutes, or in 30 while the PC's disk is busy
RUN = str(int(time.time()))
TOKEN = open(ADMIN_FILE).read().strip()
results = []


def check(ok, what):
    results.append(bool(ok))
    print(("PASS: " if ok else "FAIL: ") + what, flush=True)
    return ok


def adb(*a, timeout=180):
    r = subprocess.run([ADB, "-s", SERIAL, *a], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout)
    return (r.stdout + r.stderr).replace("\r", "").strip()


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


class Phone:
    """One wiped emulator in one management mode, with its own group, policy and token."""

    def __init__(self, mode):
        self.mode, self.user, self.dev, self.emu = mode, 0, None, None
        self.data = os.path.join(OUT, f"data-{mode}")  # several GB, beside the logs rather than in the AVD
        os.makedirs(self.data, exist_ok=True)
        self.group = api("POST", "/device-groups", {"name": f"installs-{mode}-{RUN}"})["id"]
        self.policy = api("POST", "/policies", {"name": f"Installs {mode} {RUN}"})["id"]
        self.token = api("POST", "/enrollment-tokens", {"platform": "android", "device_group_id": self.group,
                                                       "management_mode": mode})["token"]

    def boot(self):
        self.emu = emu.start(
            ADB, [os.path.join(SDK, "emulator", "emulator.exe"), "-avd", AVD, "-no-window", "-no-audio", "-no-snapshot",
             "-no-boot-anim", "-wipe-data", "-gpu", "swiftshader_indirect", "-datadir", self.data,
             "-data", os.path.join(self.data, "userdata-qemu.img")],
            open(os.path.join(OUT, f"emulator-{self.mode}.log"), "w"), BOOT_SECS)
        adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
        adb("shell", "wm", "dismiss-keyguard")
        adb("shell", "svc", "power", "stayon", "true")

    def enroll(self):
        adb("install", "-r", APK)
        if self.mode == "fully_managed":
            print("  ", emu.device_owner(lambda *a: adb("shell", *a), f"{PKG}/.AdminReceiver")[:300])
        else:
            self.user = int(re.search(r"id (\d+)", adb("shell", "pm", "create-user", "--profileOf", "0", "--managed", "Work"))[1])
            u = str(self.user)
            adb("shell", "pm", "install-existing", "--user", u, PKG)
            adb("shell", "dpm", "set-profile-owner", "--user", u, f"{PKG}/.AdminReceiver")
            if self.mode == "cope_work_profile":
                adb("shell", "dpm", "mark-profile-owner-on-organization-owned-device", "--user", u, f"{PKG}/.AdminReceiver")
            adb("shell", "am", "start-user", "-w", u)
            wait(lambda: f"package:{PKG}" in adb("shell", "pm", "list", "packages", "--user", u, PKG), 60)
        adb("shell", "am", "start", "--user", str(self.user), "-n", f"{PKG}/.provisioning.AdbEnrollActivity",
            "--es", "server_url", DEVICE_URL, "--es", "enroll_token", self.token, "--es", "management_mode", self.mode)
        self.dev = wait(self.device, 180, self.sync)
        return self.dev

    def device(self):
        d = api("GET", f"/devices?device_group_id={self.group}")
        items = d["items"] if isinstance(d, dict) else d
        return items[0]["id"] if items else None

    def sync(self):
        adb("shell", "am", "broadcast", "--user", str(self.user), "-n", f"{PKG}/.sync.SyncNowReceiver")

    def publish(self, apps):
        v = api("POST", f"/policies/{self.policy}/versions", {"settings": [
            {"type": "android.applications@1", "id": a["packageName"], "value": a} for a in apps]})["version"]
        api("PUT", f"/device-groups/{self.group}/policies",
            {"assignments": [{"policy_id": self.policy, "version": v, "priority": 10}]})

    def report(self, pkg):
        d = api("GET", f"/devices/{self.dev}/reports")
        d = d if isinstance(d, list) else d["items"]
        for s in d[0]["settings"] if d else []:
            if s.get("id") == pkg:
                return f"{s['state']}: {s.get('detail') or ''}"
        return ""

    def version(self, pkg):
        """versionCode in this mode's user, 0 when the app isn't installed there."""
        m = re.search(rf"package:{re.escape(pkg)} versionCode:(\d+)",
                      adb("shell", "pm", "list", "packages", "--show-versioncode", "--user", str(self.user), pkg))
        return int(m[1]) if m else 0

    def close(self):
        if not self.emu or self.emu.poll() is not None:
            return
        with open(os.path.join(OUT, f"logcat-{self.mode}.txt"), "w", encoding="utf-8") as f:
            f.write(adb("logcat", "-d"))
        adb("emu", "kill")
        try:
            self.emu.wait(60)
        except subprocess.TimeoutExpired:
            subprocess.run(["taskkill", "/PID", str(self.emu.pid), "/T", "/F"], capture_output=True)
        shutil.rmtree(self.data, ignore_errors=True)
        api("PUT", f"/device-groups/{self.group}/policies", {"assignments": []})


def wait(f, seconds, nudge=None):
    end = time.time() + seconds
    while True:
        v = f()
        if v or time.time() > end:
            return v
        if nudge:
            nudge()
        time.sleep(4)


def required(name):
    """Uploads an APK and gives the setting that requires it."""
    with open(os.path.join(TESTAPPS, name), "rb") as f:
        a = api("POST", "/apps/android", raw=f.read())
    s = a.get("setting") or a
    s = dict(s, installType="FORCE_INSTALLED")
    return s


def screen():
    adb("shell", "uiautomator", "dump", "/data/local/tmp/ui.xml")
    return adb("shell", "cat", "/data/local/tmp/ui.xml")


def texts():
    return [t for t in re.findall(r'text="([^"]+)"', screen())]


def tap(*words):
    """Taps the first view whose text is (or, with a trailing *, starts with) one of the words."""
    for node in re.findall(r"<node[^>]*>", screen()):
        t = re.search(r'text="([^"]*)"', node)[1]
        if any(t == w or (w.endswith("*") and t.startswith(w[:-1])) for w in words):
            x1, y1, x2, y2 = map(int, re.search(r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', node).groups())
            adb("shell", "input", "tap", str((x1 + x2) // 2), str((y1 + y2) // 2))
            return t
    return None


def shot(name):
    with open(os.path.join(OUT, name + ".png"), "wb") as f:
        f.write(subprocess.run([ADB, "-s", SERIAL, "exec-out", "screencap", "-p"], capture_output=True, timeout=60).stdout)


def answer(phone, pkg):
    """The person taps the agent's notification and answers Android's question."""
    before = sources_blocked()
    check(before, "installs from other sources are blocked in the work profile")
    adb("shell", "cmd", "statusbar", "expand-notifications")
    time.sleep(3)
    shot(f"{phone.mode}-notification")
    if not check(tap("Install MyDM*"), f"the notification is there ({pkg})"):
        print("   on screen:", texts())
        return False
    # What the profile's restrictions say, and who set them: Android refuses with one sentence for all.
    users = adb("shell", "dumpsys", "user")
    for line in sorted({x.strip() for x in users.splitlines() if "install" in x}):
        print("   restriction:", line[:200])
    policy = adb("shell", "dumpsys", "device_policy")
    for line in sorted({x.strip() for x in policy.splitlines() if "no_install" in x}):
        print("   device policy:", line[:200])
    for step in range(12):
        time.sleep(3)
        if phone.version(pkg):
            break
        shot(f"{phone.mode}-confirm-{step}")
        print("   Android shows:", texts()[:8], flush=True)
        if "Allow from this source" in texts():
            tap("Allow from this source")
            time.sleep(3)
            # Settings closes itself once allowed and Android asks again; a back then would say no.
            if "Allow from this source" in texts():
                adb("shell", "input", "keyevent", "KEYCODE_BACK")
            continue
        tap("Install", "INSTALL", "Settings", "SETTINGS", "Continue", "Update")
    if not phone.version(pkg):
        return False
    # Android's own restriction was lifted for the question only, so nothing else can be installed
    # from other sources in the work profile afterwards.
    check(wait(lambda: sources_blocked() == before, 30), f"other sources are blocked again ({before} as before)")
    return True


def sources_blocked():
    """How often the users' restrictions name the block on installs from other sources."""
    return adb("shell", "dumpsys", "user").count("no_install_unknown_sources")


def run(mode, v1, v2, copied):
    print(f"== {mode}", flush=True)
    phone = Phone(mode)
    try:
        phone.boot()
        if not check(phone.enroll(), "enrolled"):
            return
        profile = mode != "fully_managed"
        phone.publish([v1])
        first = wait(lambda: "installed" if phone.version(APP) else
                     "asks" if "waiting_for_user" in phone.report(APP) else None, 240, phone.sync)
        print(f"   first install: {first}; report: {phone.report(APP)}", flush=True)
        if profile:
            check(first in ("asks", "installed"), "first install in the work profile: installed, or waiting for the person")
            if first == "asks":
                check(answer(phone, APP), "the person's answer installs the app")
        else:
            check(first == "installed", "first install is silent")
        if check(phone.version(APP) == 1, "version 1 is installed"):
            # who Android holds as the installer decides whether an update may be silent
            for line in adb("shell", "dumpsys", "package", APP).splitlines():
                if re.search(r"installer|initiating|updateOwner|User \d+:", line, re.I):
                    print(f"   {line.strip()}", flush=True)
            adb("shell", "input", "keyevent", "KEYCODE_HOME")
            # the last report may still be version 1's question: only a new report counts as asking
            stale = phone.report(APP)
            phone.publish([v2])
            second = wait(lambda: "installed" if phone.version(APP) == 2 else
                          "asks" if "waiting_for_user" in phone.report(APP) and phone.report(APP) != stale
                          else None, 240, phone.sync)
            check(second == "installed", f"the update is silent ({second}; {phone.report(APP)})")
        if profile:
            adb("install", "--user", "0", os.path.join(TESTAPPS, "copyapp-1.apk"))
            check(phone.version(COPY) == 0, "the other app is on the personal side only")
            phone.publish([v2, copied])
            third = wait(lambda: "installed" if phone.version(COPY) else
                         "asks" if "waiting_for_user" in phone.report(COPY) else None, 240, phone.sync)
            print(f"   NOTE: an app the personal side has: {third}; report: {phone.report(COPY)}", flush=True)
            check(third in ("installed", "asks"), "an app from the personal side: installed, or waiting for the person")
            if third == "asks":
                check(answer(phone, COPY), "the person's answer installs it")
    finally:
        phone.close()


def main():
    if SERIAL in subprocess.run([ADB, "devices"], capture_output=True, text=True).stdout:
        sys.exit("an emulator is running already")
    names = {"fully_managed": "fully_managed", "byod": "byod_work_profile", "cope": "cope_work_profile"}
    modes = [names[a] for a in sys.argv[1:]] or list(names.values())
    apps = required("testapp-1.apk"), required("testapp-2.apk"), required("copyapp-1.apk")
    for mode in modes:
        run(mode, *apps)
    print(f"== app installs by mode: {sum(results)} of {len(results)} passed")
    sys.exit(0 if results and all(results) else 1)


if __name__ == "__main__":
    main()
