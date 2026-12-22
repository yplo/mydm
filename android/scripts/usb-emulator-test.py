# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: USB on Android (android.usb@1, contract section 58) on the emulator.

Wipes and boots the AVD headless, enrolls the agent as device owner over HTTPS, then: charging only
(the emulator's hardware can't turn USB data off, so file transfer and USB storage are blocked
instead and the setting says so; on a phone that can, data signaling goes off), no file transfer,
a restriction both android.usb@1 and android.restrictions@1 name kept on without flipping, the
inventory section usb while monitoring, and everything put back when the setting goes.

    sh server/deploy/lab.sh build usb && sh server/deploy/lab.sh up usb
    python -X utf8 android/scripts/usb-emulator-test.py

Always targets emulator-5554 and refuses to start while one runs: a real phone may be attached too.
"""
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LAB = os.path.join(ROOT, ".lab-usb")
API = "http://127.0.0.1:22740/api/v1"
DEVICE_URL = "https://10.0.2.2:22743"
APK = os.path.join(ROOT, "android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk")
AVD = os.environ.get("AVD", "mdm35")
SDK = os.environ.get("ANDROID_SDK", os.path.expanduser("~/AppData/Local/Android/Sdk"))
ADB = os.path.join(SDK, "platform-tools", "adb.exe")
SERIAL = "emulator-5554"
PKG = "net.yplo.mydm.agent"
results = []


def check(ok, what):
    results.append(bool(ok))
    print(("PASS: " if ok else "FAIL: ") + what, flush=True)
    return ok


def adb(*a, timeout=120):
    r = subprocess.run([ADB, "-s", SERIAL, *a], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout)
    return (r.stdout + r.stderr).replace("\r", "").strip()


def api(method, path, body=None):
    with open(os.path.join(LAB, "admin.txt")) as f:
        h = {"Content-Type": "application/json", "Authorization": f"Bearer {f.read().strip()}"}
    req = urllib.request.Request(API + path, method=method, headers=h, data=json.dumps(body).encode() if body is not None else None)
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


def restrictions():
    """The user restrictions dumpsys lists (a device policy's appear in their own section, not under UserInfo)."""
    return adb("shell", "dumpsys", "user")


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
    print(f"== USB on the emulator: {sum(results)} of {len(results)} passed")
    sys.exit(0 if results and all(results) else 1)


def run():
    adb("wait-for-device", timeout=240)
    if not check(wait(lambda: adb("shell", "getprop", "sys.boot_completed") == "1", 400, nudge=False), "the emulator booted"):
        return
    owner = wait(lambda: "Success" in adb("install", "-r", APK, timeout=300)
                 and "Success" in adb("shell", "dpm", "set-device-owner", f"{PKG}/.AdminReceiver"), 90, nudge=False)
    if not check(owner, "agent installed as device owner"):
        return
    stamp = str(int(time.time()))
    gid = api("POST", "/device-groups", {"name": f"usb-{stamp}"})["id"]
    pid = api("POST", "/policies", {"name": f"USB {stamp}"})["id"]

    def publish(usb=None, restr=None):
        s = []
        if usb is not None:
            s.append({"type": "android.usb@1", "value": usb})
        if restr is not None:
            s.append({"type": "android.restrictions@1", "value": restr})
        if not s:  # a policy needs a setting: one that changes nothing USB
            s.append({"type": "android.restrictions@1", "value": {"addUserDisabled": False}})
        v = api("POST", f"/policies/{pid}/versions", {"settings": s})["version"]
        api("PUT", f"/device-groups/{gid}/policies", {"assignments": [{"policy_id": pid, "version": v, "priority": 10}]})
        return v

    publish({"usbDataAccess": "DISALLOW_USB_DATA_TRANSFER", "monitor": True})
    tok = api("POST", "/enrollment-tokens", {"platform": "android", "device_group_id": gid})["token"]
    pin = open(os.path.join(LAB, "ca_sha256.txt")).read().strip()
    adb("shell", "am", "start", "-n", f"{PKG}/.provisioning.AdbEnrollActivity", "--es", "server_url", DEVICE_URL,
        "--es", "enroll_token", tok, "--es", "ca_sha256", pin)
    dev = wait(lambda: next((d["id"] for d in api("GET", f"/devices?device_group_id={gid}")["items"]), None), 180, nudge=False)
    if not check(dev, f"enrolled ({dev})"):
        return

    def report(kind="android.usb"):
        r = api("GET", f"/devices/{dev}/reports")
        r = r if isinstance(r, list) else r["items"]
        return " | ".join(f"{s['state']}: {s.get('detail') or ''}" for s in (r[0]["settings"] if r else []) if s["type"].startswith(kind))

    def usb_section():
        inv = api("GET", f"/devices/{dev}/inventory")
        sec = (inv.get("sections") or inv).get("usb")
        return sec.get("data", sec) if isinstance(sec, dict) else sec  # the API wraps a section's data

    print("== charging only", flush=True)
    r = wait(lambda: report() or None, 120)
    sec = wait(usb_section, 120)
    check(sec is not None and "connected_to_computer" in sec and "devices" in sec and "data_signaling" in sec,
          f"inventory section usb while monitoring: {json.dumps(sec)[:300]}")
    if (sec or {}).get("data_signaling") == "off":
        check(r.startswith(("applied", "compliant")), f"USB data off: {r}")
        check("no_usb_file_transfer" not in restrictions(), "no fallback restriction where USB data can be turned off")
    else:
        check(r.startswith("unsupported") and "instead" in r, f"the emulator can't turn USB data off, and the setting says what it did: {r}")
        check("no_usb_file_transfer" in restrictions() and "no_physical_media" in restrictions(),
              "file transfer and USB storage blocked instead")

    print("== no file transfer, and a restriction both settings name", flush=True)
    publish({"usbDataAccess": "DISALLOW_USB_FILE_TRANSFER"}, {"usbFileTransferDisabled": False, "cameraDisabled": False})
    check(wait(lambda: "no_physical_media" not in restrictions(), 120), "USB storage no longer blocked")
    check(wait(lambda: "no_usb_file_transfer" in restrictions(), 120), "file transfer stays blocked although Restrictions say off")
    first = report()
    # The round that set the restriction may still be the latest report: wait for the next one.
    check(wait(lambda: report().startswith("compliant") and report("android.restrictions").startswith("compliant"), 90),
          f"the next round changes nothing, nothing flips (before: {first}; now: {report()} / {report('android.restrictions')})")
    check("no_usb_file_transfer" in restrictions(), "still blocked after the next round")

    print("== the setting dropped", flush=True)
    publish(None, {"usbFileTransferDisabled": False})
    check(wait(lambda: "no_usb_file_transfer" not in restrictions(), 120), "file transfer allowed again once no setting asks")
    check(wait(lambda: report() == "", 60), "the setting is gone from the report")

if __name__ == "__main__":
    main()
