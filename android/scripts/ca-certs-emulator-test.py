# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the shared CA certificate setting on the emulator (docs/design/built-in-certificate-authority.md,
"One setting for every platform").

Wipes and boots the AVD headless, enrolls the agent as device owner over HTTPS, then looks into the
phone's user CA store: a trusted root of desktop.ca_certificates@1 arrives when Android is ticked and
an intermediate doesn't, unticking removes it, Android alone works too, and an existing
android.ca_certificate@1 can be replaced by the shared setting.

    sh server/deploy/lab.sh build certnames && sh server/deploy/lab.sh up certnames
    python -X utf8 android/scripts/ca-certs-emulator-test.py

Always targets emulator-5554 and refuses to start while one runs: a real phone may be attached too.
"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

import emu

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LAB = os.path.join(ROOT, ".lab-certnames")
API = "http://127.0.0.1:23240/api/v1"
DEVICE_URL = "https://10.0.2.2:23243"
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


def certificate(name):
    """A throwaway CA certificate as DER; its key is deleted at once."""
    conf, key, out = (os.path.join(LAB, f"{name.replace(' ', '-')}.{x}") for x in ("cnf", "key", "der"))
    with open(conf, "w", encoding="ascii") as f:
        f.write("[req]\ndistinguished_name=dn\nx509_extensions=ca\nprompt=no\n"
                f"[dn]\nO=Example Org\nCN={name}\n[ca]\nbasicConstraints=critical,CA:true\nsubjectKeyIdentifier=hash\n")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "30",
                    "-config", conf, "-keyout", key, "-outform", "DER", "-out", out], check=True, capture_output=True)
    os.remove(key)
    with open(out, "rb") as f:
        return f.read()


def store():
    """SHA-256 of every certificate in the phone's user CA store."""
    return adb("shell", "sha256sum /data/misc/user/0/cacerts-added/* 2>/dev/null")


def main():
    if SERIAL in subprocess.run([ADB, "devices"], capture_output=True, text=True).stdout:
        sys.exit("an emulator is running already")
    with open(os.path.join(LAB, "emulator.log"), "w") as log:
        phone = emu.start(ADB, [os.path.join(SDK, "emulator", "emulator.exe"), "-avd", AVD, "-no-window", "-no-audio",
                                "-no-snapshot", "-no-boot-anim", "-wipe-data", "-gpu", "swiftshader_indirect"], log, 400)
        try:
            run()
        finally:
            with open(os.path.join(LAB, "logcat.txt"), "w", encoding="utf-8") as f:
                f.write(adb("logcat", "-d"))
            adb("emu", "kill")
            try:
                phone.wait(60)
            except subprocess.TimeoutExpired:
                emu.end(phone)
    print(f"== CA certificates on the emulator: {sum(results)} of {len(results)} passed")
    sys.exit(0 if results and all(results) else 1)


def run():
    adb("root")
    adb("wait-for-device", timeout=120)
    if not check(wait(lambda: adb("shell", "id", "-u") == "0", 60, nudge=False), "root on the emulator, to read the CA store"):
        return
    wait(lambda: "Success" in adb("install", "-r", APK, timeout=300), 90, nudge=False)
    owner = emu.device_owner(lambda *a: adb("shell", *a), f"{PKG}/.AdminReceiver")
    if not check("Success" in owner, "agent installed as device owner"):
        return
    root, issuing = certificate("Example Root"), certificate("Example Issuing")
    b64 = {c: base64.b64encode(c).decode() for c in (root, issuing)}
    held = lambda c: hashlib.sha256(c).hexdigest() in store()
    stamp = str(int(time.time()))
    gid = api("POST", "/device-groups", {"name": f"ca-{stamp}"})["id"]
    pid = api("POST", "/policies", {"name": f"CA {stamp}"})["id"]

    def publish(*settings):
        # A policy needs a setting: one that has nothing to do with certificates.
        rest = {"type": "android.restrictions@1", "value": {"addUserDisabled": False}}
        v = api("POST", f"/policies/{pid}/versions", {"settings": [rest, *settings]})["version"]
        api("PUT", f"/device-groups/{gid}/policies", {"assignments": [{"policy_id": pid, "version": v, "priority": 10}]})
        return api("GET", f"/policies/{pid}/versions/{v}")["policy"]["settings"]

    def shared(*platforms):
        """As the console sends it: no name, Android as a platform."""
        return {"type": "desktop.ca_certificates@1", "id": "corp", "platforms": list(platforms), "value": {"certificates": [
            {"name": "", "x509": b64[root], "store": "root"}, {"name": "", "x509": b64[issuing], "store": "intermediate"}]}}

    print("== Android ticked", flush=True)
    signed = publish(shared("windows", "linux", "android"))
    names = [c["name"] for s in signed if s["type"].startswith("desktop.") for c in s["value"]["certificates"]]
    check(names == ["Example Root", "Example Issuing"], f"named after their common names: {names}")
    tok = api("POST", "/enrollment-tokens", {"platform": "android", "device_group_id": gid})["token"]
    pin = open(os.path.join(LAB, "ca_sha256.txt")).read().strip()
    adb("shell", "am", "start", "-n", f"{PKG}/.provisioning.AdbEnrollActivity", "--es", "server_url", DEVICE_URL,
        "--es", "enroll_token", tok, "--es", "ca_sha256", pin)
    dev = wait(lambda: next((d["id"] for d in api("GET", f"/devices?device_group_id={gid}")["items"]), None), 180, nudge=False)
    if not check(dev, f"enrolled ({dev})"):
        return

    def report():
        r = api("GET", f"/devices/{dev}/reports")
        r = r if isinstance(r, list) else r["items"]
        return {(s["type"], s["id"]): s["state"] for s in (r[0]["settings"] if r else [])}

    mine = lambda: {k: v for k, v in report().items() if "shared-ca-corp-" in k[1]}
    check(wait(lambda: held(root), 180), "the trusted root is in the phone's user CA store")
    check(not held(issuing), "the intermediate is not")
    check(wait(lambda: list(mine().values()) == ["compliant"], 120), f"reported compliant: {mine()}")
    check(not any(t.startswith("desktop.ca_certificates") for t, _ in report()), "no desktop setting on the phone")

    print("== Android unticked", flush=True)
    publish(shared("windows", "linux"))
    check(wait(lambda: not held(root), 180), "the root is removed")
    check(wait(lambda: not mine(), 60), "the setting is gone from the report")

    print("== Android alone", flush=True)
    signed = publish(shared("android"))
    check(not any(s["type"].startswith("desktop.") for s in signed), "no desktop part is signed")
    check(wait(lambda: held(root), 180), "the root is installed")
    check(not held(issuing), "the intermediate is not")
    publish()
    check(wait(lambda: not held(root), 180), "removed with the setting")

    print("== an existing Android setting replaced by the shared one", flush=True)
    publish({"type": "android.ca_certificate@1", "id": "old", "value": {"GUID": "labca", "Type": "Authority", "X509": b64[root]}})
    check(wait(lambda: held(root), 180), "installed by the Android setting, with the id it was given")
    publish(shared("windows", "android"))
    check(wait(lambda: mine() and not any(i == "old" for _, i in report()), 120), f"the phone took the shared one: {mine()}")
    check(wait(lambda: held(root) and list(mine().values()) == ["compliant"], 120), "the root is installed after the next rounds")
    time.sleep(10)
    check(held(root), "and stays")


if __name__ == "__main__":
    main()
