# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the online passcode reset of a fully managed Android device (contract §40) on the
emulator. Boots an emulator of its own headless (a new AVD in the lab folder with the configuration
of --avd, which stays untouched; deleted at the end), sets a PIN, makes the agent device owner and enrolls it.
The reset token isn't active while the person hasn't entered the PIN since it was installed, so the
first reset must fail and say so and leave the PIN alone; after one unlock the second one removes
it. Stops the emulator at the end.

    BIN=<branch target>/debug sh server/deploy/lab-dirsignin-run.sh up     # any branch test server
    python android/scripts/passcode-reset-emulator-test.py --lab .lab-dirsignin \
        --api http://127.0.0.1:19380 --device-url http://10.0.2.2:19381 [--apk <offline debug APK>]

Always targets emulator-5554: a real phone may be attached too.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request


def arg(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LAB = arg("--lab", ".lab-dirsignin")
API = arg("--api", "http://127.0.0.1:19380") + "/api/v1"
DEVICE_URL = arg("--device-url", "http://10.0.2.2:19381")
APK = arg("--apk", os.path.join(ROOT, "android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk"))
AVD = arg("--avd", "mdm35")
SDK = os.environ.get("ANDROID_SDK", os.path.expanduser("~/AppData/Local/Android/Sdk"))
SERIAL = "emulator-5554"
PKG = "net.yplo.mydm.agent"
PIN = "482715"
ADMIN = open(os.path.join(LAB, "admin.txt")).read().strip()
results = []


def check(ok, what):
    results.append(bool(ok))
    print(("PASS: " if ok else "FAIL: ") + what, flush=True)
    return ok


def adb(*a, timeout=120):
    r = subprocess.run([os.path.join(SDK, "platform-tools", "adb.exe"), "-s", SERIAL, *a],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    return (r.stdout + r.stderr).replace("\r", "").strip()


def call(method, path, body=None, token=ADMIN):
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(API + path, method=method, headers=h,
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read()
            return r.status, json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def api(method, path, body=None):
    s, r = call(method, path, body)
    if s >= 300:
        sys.exit(f"{method} {path}: {s} {r}")
    return r


last_code = None


def totp(b32):
    """The current code, once: codes are single-use, so this waits for the next window."""
    global last_code
    key = base64.b32decode(b32 + "=" * (-len(b32) % 8))
    while True:
        h = hmac.new(key, struct.pack(">Q", int(time.time() // 30)), hashlib.sha1).digest()
        o = h[-1] & 15
        c = "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)
        if c != last_code:
            last_code = c
            return c
        time.sleep(1)


def helpdesk():
    """A throwaway Helpdesk account signed in with a second factor: (session, TOTP secret)."""
    name, pw = "resethelp" + secrets.token_hex(3), secrets.token_urlsafe(18)
    api("POST", "/users", {"username": name, "role": "helpdesk", "password": pw})
    s, r = call("POST", "/auth/login", {"username": name, "password": pw}, token=None)
    if s != 200:
        sys.exit(f"sign-in: {s} {r}")
    secret = r["enroll"]["secret"]
    s, v = call("POST", "/auth/login/verify", {"challenge": r["challenge"], "kind": "totp", "code": totp(secret)}, token=None)
    if s != 200:
        sys.exit(f"second factor: {s} {v}")
    return v["token"], secret


def pin_set():
    """Whether the device has a PIN: an empty credential verifies only without one."""
    return "verified successfully" not in adb("shell", "locksettings", "verify")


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
        time.sleep(5)
    return None


def main():
    print(f"== an emulator of its own, configured like {AVD}", flush=True)
    home = os.path.abspath(os.path.join(LAB, "passcode-avd"))
    avd = os.path.join(home, "passcode.avd")
    if os.path.exists(home):
        sys.exit(f"{home} is left from an earlier run: stop its emulator and remove it")
    os.makedirs(avd)
    conf = open(os.path.expanduser(f"~/.android/avd/{AVD}.avd/config.ini"), encoding="utf-8").read()
    with open(os.path.join(avd, "config.ini"), "w", encoding="utf-8") as f:
        f.write(conf.replace(f"AvdId={AVD}", "AvdId=passcode").replace(f"displayname={AVD}", "displayname=passcode"))
    with open(os.path.join(home, "passcode.ini"), "w", encoding="utf-8") as f:
        f.write(f"avd.ini.encoding=UTF-8\npath={avd}\ntarget=android-35\n")
    emu = subprocess.Popen([os.path.join(SDK, "emulator", "emulator.exe"), "-avd", "passcode", "-no-window", "-no-audio",
                            "-no-snapshot", "-no-boot-anim", "-gpu", "swiftshader_indirect"], env={**os.environ, "ANDROID_AVD_HOME": home},
                           stdout=open(os.path.join(LAB, "emulator.log"), "w"), stderr=subprocess.STDOUT)
    try:
        run()
    finally:
        adb("emu", "kill")
        try:
            emu.wait(60)
            time.sleep(3)
            shutil.rmtree(home, ignore_errors=True)
        except subprocess.TimeoutExpired:
            print("the emulator is still running")
    print(f"== passcode reset on the emulator: {sum(results)} of {len(results)} passed")
    sys.exit(0 if results and all(results) else 1)


def run():
    adb("wait-for-device", timeout=180)
    if not wait(lambda: adb("shell", "getprop", "sys.boot_completed") == "1", 400, nudge=False):
        check(False, "the emulator booted")
        return
    time.sleep(5)
    out = adb("shell", "locksettings", "set-pin", PIN)
    if not check(pin_set(), f"a PIN is set before enrollment ({out[:60]})"):
        return
    owner = wait(lambda: "Success" in adb("install", "-r", APK, timeout=300)
                 and "Success" in adb("shell", "dpm", "set-device-owner", f"{PKG}/.AdminReceiver"), 60, nudge=False)
    if not check(owner, "agent installed as device owner"):
        return
    gid = api("POST", "/device-groups", {"name": "passcode-" + secrets.token_hex(3)})["id"]
    tok = api("POST", "/enrollment-tokens", {"platform": "android", "device_group_id": gid})["token"]
    adb("shell", "am", "start", "-n", f"{PKG}/.provisioning.AdbEnrollActivity", "--es", "server_url", DEVICE_URL,
        "--es", "enroll_token", tok)

    def device():
        items = api("GET", f"/devices?device_group_id={gid}")["items"]
        return items[0]["id"] if items else None

    dev = wait(device, 180)
    if not check(dev, "enrolled"):
        return

    def escrowed():
        return any(v["account"] == "android_reset_token" and v["status"] == "applied"
                   for v in api("GET", f"/devices/{dev}/credentials").get("versions", []))

    check(wait(escrowed, 180), "the reset token is installed and escrowed")
    session, secret = helpdesk()
    url = f"/devices/{dev}/password-resets"

    def reset(reason):
        s, r = call("POST", url, {"reason": reason, "second_factor": {"kind": "totp", "code": totp(secret)}}, session)
        check(s == 201 and r.get("password") is None, f"helpdesk sends the reset with a second factor ({s})")
        if s != 201:
            print("  ", r)
            return None
        rid = r["reset"]["id"]

        def done():
            for x in api("GET", url)["resets"]:
                if x["id"] == rid and x["status"] not in ("sent",):
                    return x
            return None

        return wait(done, 120)

    s, r = call("POST", url, {"reason": "no second factor"}, session)
    check(s == 403, f"refused without a second factor ({s})")
    r = reset("lab: the PIN wasn't entered since enrollment")
    print("  ", r and (r["status"], r.get("detail")))
    check(r and r["status"] == "failed" and "unlock" in (r.get("detail") or ""),
          "before the first unlock the reset fails and says why")
    check(pin_set(), "the PIN is still there")

    # What the person does: wake the phone, swipe up, enter the PIN.
    adb("shell", "input", "keyevent", "KEYCODE_SLEEP")
    time.sleep(2)
    adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
    time.sleep(1)
    adb("shell", "wm", "dismiss-keyguard")
    time.sleep(2)
    adb("shell", "input", "text", PIN)
    adb("shell", "input", "keyevent", "KEYCODE_ENTER")
    time.sleep(4)
    check("mDreamingLockscreen=false" in adb("shell", "dumpsys", "window"), "unlocked once with the PIN")
    r = reset("lab: the person forgot the PIN")
    print("  ", r and (r["status"], r.get("detail")))
    check(r and r["status"] in ("set", "changed"), "after one unlock the reset is carried out")
    check(not pin_set(), "the PIN is gone")
    audit = json.dumps(api("GET", "/audit?limit=200"))
    check("device.password_reset.sent" in audit, "the reset is in the audit log")


main()
