# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: compliance profiles (contract section 55) on the Android emulator.

Wipes and boots the AVD headless, enrolls the agent as device owner over HTTPS, and checks the score
of the CIS Level 1 template, audit and enforce mode, the check on request, a test without a
connection, and that everything is undone with the policy. The template's ban on debugging is left
out, since it would cut adb off: its two rules must fail instead.

    sh server/deploy/lab.sh up acomp
    python -X utf8 android/scripts/compliance-emulator-test.py

Always targets emulator-5554 and refuses to start while one runs: a real phone may be attached too.
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LAB = os.path.join(ROOT, ".lab-acomp")
API = "http://127.0.0.1:21840/api/v1"
DEVICE_URL = "https://10.0.2.2:21843"
APK = os.path.join(ROOT, "android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk")
AVD = os.environ.get("AVD", "mdm35")
SDK = os.environ.get("ANDROID_SDK", os.path.expanduser("~/AppData/Local/Android/Sdk"))
ADB = os.path.join(SDK, "platform-tools", "adb.exe")
SERIAL = "emulator-5554"
PKG = "net.yplo.mydm.agent"
STATE = "no_backup/backend.json"
TYPE = "android.compliance_profile@1"
OFFLINE_JOB = "1006"
results = []


def check(ok, what):
    results.append(bool(ok))
    print(("PASS: " if ok else "FAIL: ") + what, flush=True)
    return ok


def adb(*a, timeout=120, stdin=None):
    r = subprocess.run([ADB, "-s", SERIAL, *a], input=stdin, stdin=subprocess.DEVNULL if stdin is None else None,
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    return (r.stdout + r.stderr).replace("\r", "").strip()


def api(method, path, body=None):
    with open(os.path.join(LAB, "admin.txt")) as f:
        h = {"Content-Type": "application/json", "Authorization": f"Bearer {f.read().strip()}"}
    req = urllib.request.Request(API + path, method=method, headers=h,
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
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


def backend():
    try:
        return json.loads(adb("shell", "run-as", PKG, "cat", STATE))
    except ValueError:
        return {}


def record(sid):
    return backend().get("compliance", {}).get(sid, {})


def make_due(sid):
    """A debug build lets run-as change the agent's state: the last test was long ago."""
    s = backend()
    s["compliance"][sid]["last_run"] = "2026-01-01T00:00:00Z"
    adb("shell", f"run-as {PKG} sh -c 'cat > {STATE}'", stdin=json.dumps(s))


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
    print(f"== compliance profiles on the emulator: {sum(results)} of {len(results)} passed")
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
    gid = api("POST", "/device-groups", {"name": f"compliance-{stamp}"})["id"]

    def policy(name, settings):
        pid = api("POST", "/policies", {"name": f"{name} {stamp}"})["id"]
        api("POST", f"/policies/{pid}/versions", {"settings": settings})
        return pid

    def assign(pid, version=1):
        api("PUT", f"/device-groups/{gid}/policies",
            {"assignments": [{"policy_id": pid, "version": version, "priority": 10}] if pid else []})

    template = api("GET", "/policy-templates/cis-android-l1")["settings"]
    for s in template:
        if s["type"] == "android.restrictions@1":
            del s["value"]["debuggingFeaturesAllowed"]
    cis = policy("CIS", template)
    assign(cis)
    tok = api("POST", "/enrollment-tokens", {"platform": "android", "device_group_id": gid})["token"]
    pin = open(os.path.join(LAB, "ca_sha256.txt")).read().strip()
    adb("shell", "am", "start", "-n", f"{PKG}/.provisioning.AdbEnrollActivity", "--es", "server_url", DEVICE_URL,
        "--es", "enroll_token", tok, "--es", "ca_sha256", pin)
    dev = wait(lambda: next((d["id"] for d in api("GET", f"/devices?device_group_id={gid}")["items"]), None), 180, nudge=False)
    if not check(dev, f"enrolled ({dev})"):
        return

    def result(sid):
        # The list holds every profile of the device; setting_id only picks whose rules come with it.
        r = api("GET", f"/compliance/results?device_id={dev}&setting_id={sid}")
        mine = [x for x in r["items"] if x["setting_id"] == sid]
        if not mine:
            return None
        return mine[0], {x["rule_id"]: x for x in r.get("rules") or []}

    def setting_state(sid):
        for r in api("GET", f"/devices/{dev}/reports")[:1]:
            for s in r["settings"]:
                if s["type"] == TYPE and s["id"] == sid:
                    return s["state"], s.get("detail")
        return None

    # The CIS Level 1 template gives a score.
    got = wait(lambda: result("cis"), 180)
    if not check(got, "the CIS Level 1 profile reached the server"):
        print(json.dumps(api("GET", f"/devices/{dev}/reports"))[:1500])
        return
    head, rules = got
    print("  " + ", ".join(f"{k} {v['outcome']} ({v.get('actual')})" for k, v in rules.items()))
    check(head["score"] is not None and 0 < head["score"] < 100 and len(rules) == 9, f"nine rules, score {head['score']}%, {head['state']}")
    check(rules["usb-debugging"]["outcome"] == "fail" and rules["developer-options"]["outcome"] == "fail", "debugging left on fails its rules")
    check(rules["screen-timeout"]["outcome"] == "pass" and rules["screen-timeout"]["actual"] == "120", "the screen timeout the template sets passes")
    check(rules["screen-lock"]["outcome"] == "fail", "no screen lock fails")
    check(rules["bootloader-locked"]["outcome"] in ("unsupported", "fail"), f"an emulator has no locked bootloader ({rules['bootloader-locked']['outcome']})")
    check((setting_state("cis") or [None])[0] == "failed", "the setting's state says so too")

    # Audit only reports; enforce fixes and tests again.
    def phone(mode):
        eq = {"op": "equals", "value": "yes"}
        return [{"type": TYPE, "id": "phone", "value": {"mode": mode, "profile": {"id": "phone", "version": 1, "name": "Phone", "rules": [
            {"id": "safe-boot", "title": "Safe mode off", "check": {"type": "android", "fact": "restriction:safeBootDisabled", "expect": eq},
             "remediation": {"setting_type": "android.restrictions@1", "value": {"safeBootDisabled": True}}},
            {"id": "usb-files", "title": "No files over USB", "check": {"type": "android", "fact": "restriction:usbFileTransferDisabled", "expect": eq},
             "remediation": {"setting_type": "android.restrictions@1", "value": {"usbFileTransferDisabled": True}}},
            {"id": "timeout", "title": "Locks in a minute", "check": {"type": "android", "fact": "screen_lock.timeout_seconds", "expect": {"op": "between", "min": 1, "max": 60}},
             "remediation": {"setting_type": "android.screen_lock@1", "value": {"maximumTimeToLock": "60000"}}},
            {"id": "agent", "title": "The agent is installed", "check": {"type": "android", "fact": f"app:{PKG}", "expect": {"op": "exists"}}}]}}}]

    def restrictions():
        s = adb("shell", "dumpsys", "user")
        return {r for r in ("no_safe_boot", "no_usb_file_transfer") if r in s}

    pid = policy("Phone checks", phone("audit"))
    assign(pid)
    got = wait(lambda: result("phone"), 90)
    if not check(got and got[0]["score"] == 25 and got[0]["state"] == "non_compliant", f"audit: one of four rules passes ({got and got[0]['score']}%)"):
        return
    check(not restrictions(), "and nothing is changed on the phone")
    api("POST", f"/policies/{pid}/versions", {"settings": phone("enforce")})
    assign(pid, 2)
    got = wait(lambda: (r := result("phone")) and r[0]["state"] == "compliant" and r, 90)
    check(got and got[0]["score"] == 100, f"enforce: fixed and tested again ({setting_state('phone')})")
    check(restrictions() == {"no_safe_boot", "no_usb_file_transfer"}, "both restrictions are in force")
    check(record("phone").get("fixed_rules") == ["safe-boot", "timeout", "usb-files"], "the phone remembers what it fixed")
    sync()
    time.sleep(8)
    check(len(restrictions()) == 2 and wait(lambda: (setting_state("phone") or [None])[0] == "compliant" or (setting_state("phone") or [None])[0] == "applied", 30),
          "the fixes stay in later rounds")

    # On request.
    before = record("phone")["last_run"]
    cid = api("POST", f"/devices/{dev}/commands", {"type": "compliance_check", "params": {}})["id"]
    check(wait(lambda: record("phone").get("last_run", before) > before, 60), "tested again on request")

    def answered():
        c = next(c for c in api("GET", f"/devices/{dev}/commands") if c["id"] == cid)
        return c["status"] if c["acked_at"] else None
    state = wait(answered, 60)
    check(state == "done", f"and the command is answered ({state})")

    # Without a connection.
    adb("shell", "cmd", "connectivity", "airplane-mode", "enable")
    time.sleep(5)
    make_due("phone")
    adb("shell", "cmd", "jobscheduler", "run", "-f", PKG, OFFLINE_JOB)
    off = wait(lambda: (r := record("phone")).get("last_run", "") > "2026-06" and r, 40, nudge=False)
    check(off and off["uploaded"] is False and off["state"] == "compliant", "tested without a connection, the result waits")
    adb("shell", "cmd", "connectivity", "airplane-mode", "disable")
    check(wait(lambda: record("phone").get("uploaded") is True, 120), "and is sent when the phone is back online")

    # Back to audit undoes the fixes; dropping the policy forgets the profile.
    api("POST", f"/policies/{pid}/versions", {"settings": phone("audit")})
    assign(pid, 3)
    check(wait(lambda: not restrictions(), 60), "back to audit: the fixes are undone")
    got = wait(lambda: (r := result("phone")) and r[0]["state"] == "non_compliant" and r, 60)
    check(got and got[0]["score"] == 25, "and the rules fail again")
    assign(None)
    check(wait(lambda: "compliance" not in backend(), 60), "dropped with the policy: nothing kept on the phone")
    check(OFFLINE_JOB not in [w.split("/")[-1].rstrip(":") for line in adb("shell", "dumpsys", "jobscheduler", PKG).splitlines()
                              if line.strip().startswith("JOB #") for w in line.split()[:2]], "and its hourly job is gone")
    api("POST", f"/devices/{dev}/commands", {"type": "unenroll", "params": {}})
    check(wait(lambda: api("GET", f"/devices/{dev}").get("status") == "retired", 120), "unenrolled")


main()
