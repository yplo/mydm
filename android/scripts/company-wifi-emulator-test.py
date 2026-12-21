# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: company Wi-Fi and time settings (contract section 54) on the Android emulator.

Wipes and boots the AVD headless, enrolls the agent as device owner over HTTPS, and checks that the
network is saved with a certificate whose key is in the system's key store, that a certificate the
server no longer counts is replaced, that a server that can't issue leaves the network alone, and
that everything is undone with the policy. Joining a network needs a real phone and access point.

    sh server/deploy/lab.sh up wifi
    python -X utf8 android/scripts/company-wifi-emulator-test.py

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
LAB = os.path.join(ROOT, ".lab-wifi")
API = "http://127.0.0.1:21740/api/v1"
DEVICE_URL = "https://10.0.2.2:21743"
DB = "mdm_wifi_lab"
APK = os.path.join(ROOT, "android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk")
AVD = os.environ.get("AVD", "mdm35")
SDK = os.environ.get("ANDROID_SDK", os.path.expanduser("~/AppData/Local/Android/Sdk"))
ADB = os.path.join(SDK, "platform-tools", "adb.exe")
SERIAL = "emulator-5554"
PKG = "net.yplo.mydm.agent"
STATE = "no_backup/backend.json"
ZONE = "Asia/Tokyo"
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
        with urllib.request.urlopen(req, timeout=30) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {path}: {e.code} {e.read().decode(errors='replace')[:400]}")


def sql(q):
    """In this lab's own database only."""
    r = subprocess.run(["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--", "podman", "exec", "-i",
                        "mdm-db", "psql", "-U", "mdm", "-d", DB, "-tA"], input=q.encode(), capture_output=True, timeout=60)
    return (r.stdout + r.stderr).decode("utf-8", "replace").strip()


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


def ask_the_server_now():
    """Make the hourly look at the server due (a debug build lets run-as change the agent's state)."""
    s = backend()
    if "wifi_certificate" not in s:
        return
    s["wifi_certificate"]["checked_at"] = 0
    s["wifi_certificate"].pop("retry_at", None)
    adb("shell", f"run-as {PKG} sh -c 'cat > {STATE}'", stdin=json.dumps(s))


def held():
    return backend().get("wifi_certificate", {})


def networks():
    return adb("shell", "cmd", "wifi", "list-networks")


def network_ids(ssid):
    """The saved networks of that name by number (the list has a line per security type of each)."""
    return {line.split()[0] for line in networks().splitlines() if ssid in line and line.split()[0].isdigit()}


def saved():
    """What Android itself wrote down about its networks. It never prints a key's name in dumpsys, so
    this reads the files, which the emulator's images without Google Play let root do."""
    return adb("shell", "su", "0", "cat", "/data/misc/apexdata/com.android.wifi/WifiConfigStore.xml",
               "/data/misc_ce/0/apexdata/com.android.wifi/WifiConfigStore.xml")


def keep(name, text):
    with open(os.path.join(LAB, name), "w", encoding="utf-8") as f:
        f.write(text)
    return text


def zone():
    return adb("shell", "getprop", "persist.sys.timezone")


def auto_zone():
    return adb("shell", "settings", "get", "global", "auto_time_zone")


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
    print(f"== company Wi-Fi on the emulator: {sum(results)} of {len(results)} passed")
    sys.exit(0 if results and all(results) else 1)


def run():
    adb("wait-for-device", timeout=240)
    if not check(wait(lambda: adb("shell", "getprop", "sys.boot_completed") == "1", 400, nudge=False), "the emulator booted"):
        return
    owner = wait(lambda: "Success" in adb("install", "-r", APK, timeout=300)
                 and "Success" in adb("shell", "dpm", "set-device-owner", f"{PKG}/.AdminReceiver"), 90, nudge=False)
    if not check(owner, "agent installed as device owner"):
        return
    before_zone, before_auto = zone(), auto_zone()

    stamp = str(int(time.time()))
    gid = api("POST", "/device-groups", {"name": f"company-wifi-{stamp}"})["id"]
    pid = api("POST", "/policies", {"name": f"Office {stamp}"})["id"]
    root = json.load(open(os.path.join(LAB, "root-ca.json")))["certificate_pem"]
    der = "".join(line for line in root.splitlines() if "-----" not in line)

    def network(ssid, eap):
        return {"type": "android.wifi@1", "id": ssid, "value": {"GUID": ssid, "Type": "WiFi", "WiFi": {
            "SSID": ssid, "Security": "WPA-EAP", "EAP": {"ServerCAPEMs": [der], "DomainSuffixMatch": "radius.lab.test", **eap}}}}
    api("POST", f"/policies/{pid}/versions", {"settings": [
        network("Office-TLS", {"Outer": "EAP-TLS"}),
        network("Office-PEAP", {"Outer": "PEAP", "Identity": "lab", "Password": "lab-pass-" + stamp}),
        {"type": "android.time@1", "id": "time", "value": {"automatic": True, "timezone": ZONE}}]})
    api("PUT", f"/device-groups/{gid}/policies", {"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})
    tok = api("POST", "/enrollment-tokens", {"platform": "android", "device_group_id": gid})["token"]
    pin = open(os.path.join(LAB, "ca_sha256.txt")).read().strip()
    adb("shell", "am", "start", "-n", f"{PKG}/.provisioning.AdbEnrollActivity", "--es", "server_url", DEVICE_URL,
        "--es", "enroll_token", tok, "--es", "ca_sha256", pin)
    dev = wait(lambda: next((d["id"] for d in api("GET", f"/devices?device_group_id={gid}")["items"]), None), 180, nudge=False)
    if not check(dev, f"enrolled ({dev})"):
        return

    first = wait(lambda: held() if held().get("sha256") and "Office-TLS" in networks() else None, 180)
    if not check(first, "company network saved with a certificate"):
        print(json.dumps(api("GET", f"/devices/{dev}/reports"))[:1500])
        return
    check("Office-PEAP" in networks(), "and the one with a user name and password")

    def on_server(where):
        return sql(f"SELECT count(*) FROM issued_certs WHERE network_device_id = '{dev}' AND {where}")
    check(on_server(f"sha256 = '{first['sha256']}' AND revoked_at IS NULL") == "1", "the server recorded the same certificate")
    dump = keep("dumpsys-wifi.txt", adb("shell", "dumpsys", "wifi"))
    keep("networks.txt", networks())
    # Android writes its file a few seconds after the change.
    check(wait(lambda: first["alias"] in saved(), 60, nudge=False), "Android uses the key from its key store")
    check("radius.lab.test" in keep("saved-1.xml", saved()), "and checks the server's name")
    check("lab-pass-" + stamp not in dump, "the password doesn't show in Android's diagnostics")
    check(wait(lambda: zone() == ZONE, 30) and auto_zone() == "0", f"time zone {zone()}, automatic zone off")
    check(adb("shell", "settings", "get", "global", "auto_time") == "1", "automatic time on")

    def compliant():
        return api("GET", f"/devices/{dev}").get("compliance") == "compliant"
    if not check(wait(compliant, 90), "the phone reports every setting compliant"):
        print(json.dumps(api("GET", f"/devices/{dev}/reports"))[:1500])
    for _ in range(2):
        sync()
        time.sleep(6)
    check(on_server("true") == "1" and held()["sha256"] == first["sha256"], "further rounds ask for nothing new")

    # The server no longer counts this one: a new key and certificate, and the network switches over.
    sql(f"UPDATE issued_certs SET revoked_at = now(), revocation_reason = 'key_compromise' WHERE sha256 = '{first['sha256']}'")
    ask_the_server_now()
    second = wait(lambda: held() if held().get("sha256") not in (None, first["sha256"]) else None, 120)
    if check(second, "a revoked certificate is replaced"):
        check(second["alias"] != first["alias"], f"under another name ({first['alias']}, then {second['alias']})")
        check(wait(lambda: second["alias"] in saved() and first["alias"] not in saved(), 60, nudge=False), "the network uses the new one")
        keep("saved-2.xml", saved())
        check(len(network_ids("Office-TLS")) == 1, f"and is saved once ({network_ids('Office-TLS')})")

    # Out of certificates for today: the working network stays.
    sql(f"""INSERT INTO issued_certs SELECT (r).* FROM (SELECT jsonb_populate_record(c, jsonb_build_object(
        'sha256', md5(n::text) || md5(n::text || 'x'), 'serial_hex', md5(n::text), 'id', gen_random_uuid(), 'revoked_at', now(),
        'revocation_reason', 'superseded')) AS r FROM issued_certs c, generate_series(1, 12) n WHERE c.sha256 = '{first['sha256']}') x""")
    sql(f"UPDATE issued_certs SET revoked_at = now(), revocation_reason = 'key_compromise' WHERE network_device_id = '{dev}' AND revoked_at IS NULL")
    ask_the_server_now()
    failed = wait(lambda: held().get("failures"), 60)
    check(failed and "Office-TLS" in networks() and compliant(), f"a server that refuses leaves the network as it is ({held().get('problem')})")
    sql(f"DELETE FROM issued_certs WHERE network_device_id = '{dev}' AND revocation_reason = 'superseded'")

    api("PUT", f"/device-groups/{gid}/policies", {"assignments": []})
    check(wait(lambda: "Office" not in networks(), 90), "networks removed with the policy")
    check(wait(lambda: not held(), 30), "and the certificate forgotten")
    check(zone() == before_zone or auto_zone() == before_auto, f"time zone back to automatic ({auto_zone()}; {zone()})")
    api("POST", f"/devices/{dev}/commands", {"type": "unenroll", "params": {}})
    check(wait(lambda: api("GET", f"/devices/{dev}").get("status") == "retired", 120), "unenrolled")


main()
