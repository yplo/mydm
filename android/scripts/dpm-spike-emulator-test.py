# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the phase 0 spike "clearDeviceOwnerApp, resetPasswordWithToken and foreground-service
time limits on current Android versions" (docs/design/android-device-owner-spike.md). Makes an AVD
of its own from a system image in the lab folder (deleted at the end), boots it headless, sets a
PIN, makes the agent device owner and enrolls it over HTTPS with the lab root pinned, then checks:

- the agent sits in a standby bucket without limits (EXEMPTED or ACTIVE) and its push service runs in the foreground with
  type systemExempted, and stays there through forced Doze;
- the periodic sync job runs when JobScheduler is told to, and the device checks in again;
- the passcode reset token (resetPasswordWithToken): refused before the first unlock, works after;
- a server `unenroll` releases the device: restrictions gone, device owner given up
  (clearDeviceOwnerApp), the app and the person's data still there, the device retired.

    sh server/deploy/lab.sh up dpmspike   # with IMAGE=localhost/mydm/mdm:lab
    python android/scripts/dpm-spike-emulator-test.py --image <system image folder, e.g. E:/Development/mydm-lab/android-images/android-36/x86_64> \
        [--lab .lab-dpmspike] [--api http://127.0.0.1:20140] [--device-url https://10.0.2.2:20143] [--apk ...]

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
LAB = arg("--lab", ".lab-dpmspike")
API = arg("--api", "http://127.0.0.1:20140") + "/api/v1"
DEVICE_URL = arg("--device-url", "https://10.0.2.2:20143")
# A system image folder (the one holding system.img): in the SDK, or unpacked elsewhere (E:) when
# C: has no room for another image.
IMAGE = arg("--image", os.path.join(os.path.expanduser("~/AppData/Local/Android/Sdk"), "system-images", "android-35", "google_apis", "x86_64"))
TEMPLATE = arg("--avd", "mdm35")
APK = arg("--apk", os.path.join(ROOT, "android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk"))
SDK = os.environ.get("ANDROID_SDK", os.path.expanduser("~/AppData/Local/Android/Sdk"))
SERIAL = "emulator-5554"
PKG = "net.yplo.mydm.agent"
PIN = "482715"
ADMIN = open(os.path.join(LAB, "admin.txt")).read().strip()
CA_SHA256 = open(os.path.join(LAB, "ca_sha256.txt")).read().strip()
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
    name, pw = "spikehelp" + secrets.token_hex(3), secrets.token_urlsafe(18)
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


def unlock():
    """What the person does: wake the phone, swipe up, enter the PIN."""
    adb("shell", "input", "keyevent", "KEYCODE_SLEEP")
    time.sleep(2)
    adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
    time.sleep(1)
    adb("shell", "wm", "dismiss-keyguard")
    time.sleep(2)
    adb("shell", "input", "text", PIN)
    adb("shell", "input", "keyevent", "KEYCODE_ENTER")
    time.sleep(4)


def main():
    name = "dpmspike"
    home = os.path.abspath(os.path.join(LAB, "spike-avd"))
    if os.path.exists(home):
        sys.exit(f"{home} is left from an earlier run: stop its emulator and remove it")
    if adb("get-state") == "device":
        sys.exit(f"{SERIAL} is already running: it belongs to someone else")
    os.makedirs(home)
    env = {**os.environ, "ANDROID_AVD_HOME": home}
    # Configured like the lab AVD, with the image's folder as an absolute path.
    conf = open(os.path.expanduser(f"~/.android/avd/{TEMPLATE}.ini"), encoding="utf-8").read()
    tpath = [l.split("=", 1)[1].strip() for l in conf.splitlines() if l.startswith("path=")][0]
    cfg = []
    for line in open(os.path.join(tpath, "config.ini"), encoding="utf-8").read().splitlines():
        k = line.split("=", 1)[0]
        if k == "image.sysdir.1":
            line = "image.sysdir.1=" + os.path.abspath(IMAGE).rstrip("\\/") + os.sep
        elif k in ("AvdId", "avd.ini.displayname"):
            line = f"{k}={name}"
        cfg.append(line)
    avd = os.path.join(home, name + ".avd")
    os.makedirs(avd)
    with open(os.path.join(avd, "config.ini"), "w", encoding="utf-8") as f:
        f.write("\n".join(cfg) + "\n")
    with open(os.path.join(home, name + ".ini"), "w", encoding="utf-8") as f:
        f.write(f"avd.ini.encoding=UTF-8\npath={avd}\n")
    print(f"== {IMAGE}", flush=True)
    emu = subprocess.Popen([os.path.join(SDK, "emulator", "emulator.exe"), "-avd", name, "-no-window", "-no-audio",
                            "-no-snapshot", "-no-boot-anim", "-gpu", "swiftshader_indirect"], env=env,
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
    print(f"== {IMAGE}: {sum(results)} of {len(results)} passed")
    sys.exit(0 if results and all(results) else 1)


def run():
    adb("wait-for-device", timeout=180)
    if not wait(lambda: adb("shell", "getprop", "sys.boot_completed") == "1", 600, nudge=False):
        check(False, "the emulator booted")
        return
    time.sleep(5)
    sdk = adb("shell", "getprop", "ro.build.version.sdk")
    print(f"   API level {sdk}, build {adb('shell', 'getprop', 'ro.build.fingerprint')}", flush=True)
    adb("shell", "locksettings", "set-pin", PIN)
    if not check(pin_set(), "a PIN is set before enrollment"):
        return
    owner = wait(lambda: "Success" in adb("install", "-r", APK, timeout=300)
                 and "Success" in adb("shell", "dpm", "set-device-owner", f"{PKG}/.AdminReceiver"), 60, nudge=False)
    if not check(owner, "agent installed as device owner"):
        return
    gid = api("POST", "/device-groups", {"name": "dpmspike-" + secrets.token_hex(3)})["id"]
    tok = api("POST", "/enrollment-tokens", {"platform": "android", "device_group_id": gid})["token"]
    adb("shell", "am", "start", "-n", f"{PKG}/.provisioning.AdbEnrollActivity", "--es", "server_url", DEVICE_URL,
        "--es", "enroll_token", tok, "--es", "ca_sha256", CA_SHA256)

    def device():
        items = api("GET", f"/devices?device_group_id={gid}")["items"]
        return items[0]["id"] if items else None

    dev = wait(device, 180)
    if not check(dev, "enrolled over HTTPS with the pinned root"):
        return

    # ---- foreground service and standby ----
    bucket = adb("shell", "am", "get-standby-bucket", PKG)
    check(bucket.strip() in ("5", "10"), f"the agent is in a standby bucket without limits: EXEMPTED 5 or ACTIVE 10 ({bucket})")

    def push_fg():
        out = adb("shell", "dumpsys", "activity", "services", f"{PKG}/.push.PushService")
        return "isForeground=true" in out and out

    out = wait(push_fg, 90, nudge=False)
    check(out, "the push service runs in the foreground")
    check(out and ("0x00000400" in out or "systemExempted" in out.replace("SYSTEM_EXEMPTED", "systemExempted")),
          "its foreground type is systemExempted")
    adb("shell", "dumpsys", "deviceidle", "force-idle")
    print("   Doze forced, waiting 3 minutes", flush=True)
    time.sleep(180)
    check(push_fg(), "still in the foreground after 3 minutes of forced Doze")
    adb("shell", "dumpsys", "deviceidle", "unforce")
    adb("shell", "dumpsys", "battery", "reset")

    # ---- the periodic sync job ----
    jobs = adb("shell", "dumpsys", "jobscheduler", PKG)
    check(f"{PKG}/.sync.SyncJobService" in jobs, "the sync job is scheduled")
    before = api("GET", f"/devices/{dev}").get("last_seen")
    time.sleep(2)
    adb("shell", "cmd", "jobscheduler", "run", "-f", PKG, "1001")  # SyncJobService.PERIODIC_ID
    seen = wait(lambda: (api("GET", f"/devices/{dev}").get("last_seen") or "") > (before or ""), 120, nudge=False)
    check(seen, "a forced run of the periodic job checks in again")

    # ---- resetPasswordWithToken ----
    def escrowed():
        return any(v["account"] == "android_reset_token" and v["status"] == "applied"
                   for v in api("GET", f"/devices/{dev}/credentials").get("versions", []))

    check(wait(escrowed, 180), "the reset token is installed and escrowed")
    session, secret = helpdesk()
    url = f"/devices/{dev}/password-resets"

    def reset(reason):
        s, r = call("POST", url, {"reason": reason, "second_factor": {"kind": "totp", "code": totp(secret)}}, session)
        if s != 201:
            check(False, f"helpdesk sends the reset ({s} {r})")
            return None
        rid = r["reset"]["id"]

        def done():
            for x in api("GET", url)["resets"]:
                if x["id"] == rid and x["status"] != "sent":
                    return x
            return None

        return wait(done, 120)

    r = reset("spike: before the first unlock")
    check(r and r["status"] == "failed" and pin_set(), f"before the first unlock the token is not active ({r and r.get('detail')})")
    unlock()
    r = reset("spike: after one unlock")
    check(r and r["status"] in ("set", "changed") and not pin_set(), f"after one unlock resetPasswordWithToken clears the PIN ({r and r['status']})")

    # ---- release: clearDeviceOwnerApp ----
    pid = api("POST", "/policies", {"name": "dpmspike restrictions " + secrets.token_hex(3)})["id"]
    v = api("POST", f"/policies/{pid}/versions",
            {"settings": [{"type": "android.restrictions@1", "value": {"dataRoamingDisabled": True}}]})["version"]
    api("PUT", f"/device-groups/{gid}/policies", {"assignments": [{"policy_id": pid, "version": v, "priority": 10}]})
    check(wait(lambda: "no_data_roaming" in adb("shell", "dumpsys", "user"), 180), "a restriction from policy is in force")
    adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
    marker = "/sdcard/Download/dpmspike-" + secrets.token_hex(4)
    adb("shell", "touch", marker)
    api("POST", f"/devices/{dev}/commands", {"type": "unenroll"})
    released = wait(lambda: PKG not in adb("shell", "dpm", "list-owners"), 240)
    check(released, "the unenroll command gives up device owner (clearDeviceOwnerApp)")
    check("no_data_roaming" not in adb("shell", "dumpsys", "user"), "the restriction is gone")
    check(PKG in adb("shell", "pm", "list", "packages", PKG), "the app stays installed")
    check(marker in adb("shell", "ls", marker), "the person's files stay")

    def retired():
        d = api("GET", f"/devices/{dev}")
        return d.get("status") == "retired"

    check(wait(retired, 120, nudge=False), "the device is retired on the server")


main()
