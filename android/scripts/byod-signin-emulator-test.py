# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: a personal phone link that needs a sign-in (docs/design/android-work-profile-follow-ups.md
part 5, contract §34) on the Android emulator, with a real identity provider (Keycloak).

    sh server/deploy/lab-byod-signin-run.sh build && sh server/deploy/lab-byod-signin-run.sh up
    python -X utf8 android/scripts/byod-signin-emulator-test.py

Sets up the realm `mydm` with the person ana and points MyDM's single sign-on at it, makes a personal
phone link with "Require sign-in", checks the token alone enrolls nothing, then on a wiped emulator:
opens the link, walks Android's work profile setup, waits for the work copy's notification "Sign in
to finish setting up work apps", taps it, and in the browser goes through MyDM's page, Keycloak's
sign-in and Approve, as the person would. Then the phone enrolls as byod_work_profile with ana as its
device user. The emulator reaches the server, the page and Keycloak as localhost through
`adb reverse`. SHOTS=<folder> keeps pictures. Always targets emulator-5554 and refuses to start while
one runs: a real phone may be attached too.
"""
import base64
import html
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LAB = os.path.join(ROOT, ".lab-byodsignin")
CONSOLE = "http://localhost:22640"
API = CONSOLE + "/api/v1"
DEVICE_HTTP = "http://127.0.0.1:22641"
DEVICE_URL = "https://localhost:22643"
KC = "http://localhost:22680"
ISSUER = KC + "/realms/mydm"
PORTS = (22640, 22643, 22680)
APK = os.environ.get("APK", os.path.join(ROOT, "android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk"))
SHOTS = os.environ.get("SHOTS")
AVD = os.environ.get("AVD", "mdm35")
SDK = os.environ.get("ANDROID_SDK", os.path.expanduser("~/AppData/Local/Android/Sdk"))
ADB = os.path.join(SDK, "platform-tools", "adb.exe")
EMU = os.path.join(SDK, "emulator", "emulator.exe")
SERIAL = "emulator-5554"
PKG = "net.yplo.mydm.agent"
results = []


def check(ok, what):
    results.append(bool(ok))
    print(("PASS: " if ok else "FAIL: ") + what, flush=True)
    if not ok:
        evidence(len(results))
    return ok


def evidence(n):
    """What the phone showed when a check failed: a picture, the screen and the agent's log."""
    d = os.path.join(LAB, "failed")
    os.makedirs(d, exist_ok=True)
    try:
        with open(os.path.join(d, f"{n:02}.png"), "wb") as f:
            f.write(subprocess.run([ADB, "-s", SERIAL, "exec-out", "screencap", "-p"], capture_output=True, timeout=60).stdout)
        log = adb("logcat", "-d", "-b", "main,system,crash")
        keep = [l for l in log.split("\n") if re.search(r" mdm\.[a-z]+ *:|ManagedProvisioning|AndroidRuntime|ActivityTaskManager: START", l)]
        with open(os.path.join(d, f"{n:02}.txt"), "w", encoding="utf-8") as f:
            f.write("== screen\n" + "\n".join(ui()) + "\n== ui\n" + adb("shell", "cat", "/sdcard/w.xml")
                    + "\n== log\n" + "\n".join(keep[-120:]))
    except Exception as e:  # evidence is a help, never a reason to stop
        print(f"   (no evidence: {e})", flush=True)


def adb(*a, timeout=120):
    r = subprocess.run([ADB, "-s", SERIAL, *a], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout)
    return (r.stdout + r.stderr).replace("\r", "").strip()


def call(method, path, body=None, base=API, token=True):
    h = {"Content-Type": "application/json"}
    if token:
        with open(os.path.join(LAB, "admin.txt")) as f:
            h["Authorization"] = "Bearer " + f.read().strip()
    req = urllib.request.Request(base + path, method=method, headers=h,
                                 data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            t = r.read()
            return r.status, json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        t = e.read()
        try:
            return e.code, json.loads(t) if t else None
        except ValueError:
            return e.code, t.decode(errors="replace")[:300]


def api(method, path, body=None):
    s, r = call(method, path, body)
    if s >= 300:
        sys.exit(f"{method} {path}: {s} {r}")
    return r


def kc(method, path, body=None, tok=None, form=None):
    h, data = {}, None
    if form is not None:
        data, h["Content-Type"] = urllib.parse.urlencode(form).encode(), "application/x-www-form-urlencoded"
    elif body is not None:
        data, h["Content-Type"] = json.dumps(body).encode(), "application/json"
    if tok:
        h["Authorization"] = "Bearer " + tok
    try:
        with urllib.request.urlopen(urllib.request.Request(KC + path, method=method, headers=h, data=data), timeout=60) as r:
            t = r.read()
            return r.status, json.loads(t) if t and t[:1] in b"[{" else None
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:300]


def wait(f, seconds, step=4):
    end = time.time() + seconds
    while time.time() < end:
        v = f()
        if v:
            return v
        time.sleep(step)
    return None


def ui():
    """Every text and description on the screen with the middle of its place."""
    adb("shell", "uiautomator", "dump", "/sdcard/w.xml")
    out = {}
    for m in re.finditer(r'(?:text|content-desc)="([^"]+)"[^>]*?bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', adb("shell", "cat", "/sdcard/w.xml")):
        x0, y0, x1, y1 = map(int, m.groups()[1:])
        out.setdefault(html.unescape(m[1]), ((x0 + x1) // 2, (y0 + y1) // 2))
    return out


def see(text, seconds=25, exact=False):
    def look():
        return next((at for t, at in ui().items() if (t.lower() == text.lower() if exact else text.lower() in t.lower())), None)
    return wait(look, seconds, step=2)


def tap(text, seconds=25, exact=False):
    at = see(text, seconds, exact)
    if at:
        adb("shell", "input", "tap", str(at[0]), str(at[1]))
        time.sleep(2)
    return at


def fields():
    """The text fields on the screen, top to bottom (the browser's page shows them as EditText)."""
    xml = adb("shell", "cat", "/sdcard/w.xml")
    out = []
    for m in re.finditer(r'<node [^>]*?class="android\.widget\.EditText"[^>]*?bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', xml):
        if "url_bar" in m.group(0) or "search_box" in m.group(0):
            continue  # the browser's own address bar, not a field of the page
        x0, y0, x1, y1 = map(int, m.groups())
        out.append(((x0 + x1) // 2, (y0 + y1) // 2))
    return sorted(out, key=lambda p: p[1])


def type_into(at, text):
    adb("shell", "input", "tap", str(at[0]), str(at[1]))
    time.sleep(1)
    adb("shell", "input", "text", text)
    time.sleep(1)


def shot(name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        with open(os.path.join(SHOTS, name + ".png"), "wb") as f:
            f.write(subprocess.run([ADB, "-s", SERIAL, "exec-out", "screencap", "-p"], capture_output=True, timeout=60).stdout)


def profile_user():
    m = re.findall(r"UserInfo\{(\d+):", adb("shell", "pm", "list", "users"))
    return next((u for u in m if u != "0"), "")


def boot():
    adb("emu", "kill")
    time.sleep(3)
    subprocess.Popen([EMU, "-avd", AVD, "-no-window", "-no-audio", "-no-snapshot", "-no-boot-anim", "-gpu",
                      "swiftshader_indirect", "-wipe-data"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(10)
    adb("wait-for-device", timeout=300)
    wait(lambda: adb("shell", "getprop", "sys.boot_completed") == "1", 450, step=3)
    adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
    adb("shell", "wm", "dismiss-keyguard")
    adb("shell", "svc", "power", "stayon", "true")
    for p in PORTS:
        adb("reverse", f"tcp:{p}", f"tcp:{p}")


def keycloak():
    """Realm mydm, the confidential client mydm-console, the person ana; MyDM's sign-in uses them."""
    with open(os.path.join(LAB, "kc-admin.txt")) as f:
        pw = f.read().strip()
    _, t = kc("POST", "/realms/master/protocol/openid-connect/token",
              form={"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": pw})
    tok = t["access_token"]
    kc("POST", "/admin/realms", {"realm": "mydm", "enabled": True}, tok)
    secret = secrets.token_urlsafe(24)
    s, _ = kc("POST", "/admin/realms/mydm/clients", {
        "clientId": "mydm-console", "publicClient": False, "secret": secret, "standardFlowEnabled": True,
        "redirectUris": [CONSOLE + "/api/v1/auth/oidc/callback"]}, tok)
    if s == 409:  # made by an earlier run: give it this run's secret
        _, cl = kc("GET", "/admin/realms/mydm/clients?clientId=mydm-console", tok=tok)
        kc("PUT", f"/admin/realms/mydm/clients/{cl[0]['id']}", {**cl[0], "secret": secret}, tok)
    ana = "Ana" + secrets.token_hex(8)
    s2, _ = kc("POST", "/admin/realms/mydm/users", {
        "username": "ana", "email": "ana@mydm.lab", "emailVerified": True, "firstName": "Ana", "lastName": "Lab",
        "enabled": True, "credentials": [{"type": "password", "value": ana, "temporary": False}]}, tok)
    if s2 == 409:
        _, us = kc("GET", "/admin/realms/mydm/users?username=ana&exact=true", tok=tok)
        kc("PUT", f"/admin/realms/mydm/users/{us[0]['id']}/reset-password",
           {"type": "password", "value": ana, "temporary": False}, tok)
    check(s in (201, 409) and s2 in (201, 409), f"Keycloak realm mydm with the client and the person ana ({s}, {s2})")
    s, r = call("PUT", "/oidc", {"issuer": ISSUER, "client_id": "mydm-console", "client_secret": secret,
                                 "redirect_uri": CONSOLE + "/api/v1/auth/oidc/callback", "role_mappings": []})
    check(s == 200, f"MyDM's single sign-on uses the realm ({s} {r if s != 200 else ''})")
    return ana


def walk_setup():
    """Android's own work profile setup screens, as a person taps through them."""
    wp = ""
    for _ in range(40):
        wp = profile_user()
        if wp:
            break
        for b in ("Accept & continue", "Accept and continue", "Next", "Continue", "Accept", "Set up"):
            if tap(b, 1):
                break
        time.sleep(3)
    if not wp:
        return ""
    # Android hands the profile to the agent only after the person leaves its last setup screen.
    for _ in range(30):
        top = adb("shell", "dumpsys", "activity", "activities")
        if not re.search(r"(mResumedActivity|topResumedActivity).*managedprovisioning", top, re.I):
            break
        for b in ("Done", "Next", "Finish", "Continue", "Got it", "OK"):
            if tap(b, 1, exact=True):
                break
        time.sleep(3)
    return wp


def browser_first_run():
    """The browser's own first screens, if it shows them, until MyDM's page is there."""
    for _ in range(12):
        if see("Continue", 2, exact=False) and see("sign in", 1):
            return True
        for b in ("Accept & continue", "Use without an account", "Continue without an account", "No thanks",
                  "No, thanks", "Got it", "Skip"):
            if tap(b, 1):
                break
        time.sleep(2)
    return bool(see("sign in", 2))


def main():
    if SERIAL in adb("devices") and "device" in adb("get-state"):
        sys.exit(f"{SERIAL} runs already: stop it first (a real phone may be attached too)")
    ana = keycloak()
    run = time.strftime("%H%M%S")
    gid = api("POST", "/device-groups", {"name": f"byod-signin-{run}"})["id"]
    with open(APK, "rb") as f:
        req = urllib.request.Request(API + "/agent-releases/android", method="POST", data=f.read(), headers={
            "Content-Type": "application/vnd.android.package-archive",
            "Authorization": "Bearer " + open(os.path.join(LAB, "admin.txt")).read().strip()})
    try:
        urllib.request.urlopen(req, timeout=120).read()
    except urllib.error.HTTPError:
        pass  # the same release uploaded by an earlier run
    link = api("POST", "/enrollment/android-byod", {"device_group_id": gid, "max_uses": 2, "require_signin": True})
    tok = link["token"]
    check(link.get("require_signin") in (True, None), "personal phone link that requires a sign-in made")

    s, r = call("POST", "/device/v1/enroll", {"token": tok, "platform": "android", "hostname": "forwarded",
                                              "management_mode": "byod_work_profile"}, base=DEVICE_HTTP, token=False)
    check(s == 403 and "signin_required" in json.dumps(r), f"the link's token alone enrolls nothing ({s} {r})")

    with open(os.path.join(LAB, "ca_sha256.txt")) as f:
        pin = base64.urlsafe_b64encode(bytes.fromhex(f.read().strip())).decode().rstrip("=")
    boot()
    check("Success" in adb("install", "-r", APK, timeout=300), "agent installed on the personal side")
    url = f"mydm://enroll?s={urllib.parse.quote(DEVICE_URL, safe='')}&t={tok}&p={pin}"
    adb("shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", f"'{url}'")
    if not check(see("Set up a work profile", 30, exact=True), "the link opens the setup screen"):
        print("  on screen:", " | ".join(list(ui())[:40]), flush=True)
        print("  top:", re.findall(r"topResumedActivity.*", adb("shell", "dumpsys", "activity", "activities"))[:2], flush=True)
        return
    print("   " + adb("logcat", "-d", "-s", "mdm.setup:I").split("\n")[-1], flush=True)
    # Turning the phone recreates the screen: the link's details must still be there.
    adb("shell", "settings", "put", "system", "accelerometer_rotation", "0")
    for rot in ("1", "0"):
        adb("shell", "settings", "put", "system", "user_rotation", rot)
        time.sleep(3)
    check(see("Set up a work profile", 15, exact=True) and not see("Enrollment code", 3),
          "the link's details survive turning the phone")
    shot("byod-signin-setup")
    # The button sits below the privacy notes: scroll until it shows.
    for _ in range(4):
        if see("Set up work profile", 3, exact=True):
            break
        adb("shell", "input", "swipe", "540", "1700", "540", "500", "300")
        time.sleep(1)
    tap("Set up work profile", exact=True)
    wp = walk_setup()
    if not check(wp, f"Android made the work profile (user {wp})"):
        return

    # The work copy is refused with signin_required and asks the person to sign in.
    def notified():
        d = adb("shell", "dumpsys", "notification", "--noredact")
        return "Sign in to finish setting up work apps" in d and f"pkg={PKG}" in d
    check(wait(notified, 120), "the work copy shows \"Sign in to finish setting up work apps\"")
    m = re.search(r"the code ([A-Za-z0-9-]+)", adb("shell", "dumpsys", "notification", "--noredact"))
    code = m[1] if m else ""
    adb("shell", "cmd", "statusbar", "expand-notifications")
    time.sleep(2)
    shot("byod-signin-notification")
    def browser_up():
        top = adb("shell", "dumpsys", "activity", "activities")
        return re.search(r"topResumedActivity=ActivityRecord\{\S+ u\d+ (?!com\.google\.android\.apps\.nexuslauncher)"
                         r"(?!com\.android\.systemui)\S+", top)
    adb("logcat", "-c")
    opened = False
    # A tap on a collapsed notification (or its group) may only expand it, and a tap while the shade
    # still moves may only close it: open the shade again and tap until something comes to the front.
    for _ in range(4):
        at = tap("Sign in to finish setting up work apps", 10)
        opened = opened or bool(at)
        if wait(browser_up, 8, step=2):
            break
        adb("shell", "cmd", "statusbar", "expand-notifications")
        time.sleep(2)
    check(opened, "notification tapped")
    for l in adb("logcat", "-d", "-s", "ActivityTaskManager:*").split("\n"):
        if "START" in l or "Abort" in l or "BAL" in l or "Background" in l:
            print("   ats: " + l.strip()[:220], flush=True)
    adb("shell", "cmd", "statusbar", "collapse")
    page = browser_first_run()
    top = adb("shell", "dumpsys", "activity", "activities")
    m = re.search(r"topResumedActivity=ActivityRecord\{\S+ u(\d+) (\S+)", top)
    print(f"   browser: {m[2] if m else '?'} as user {m[1] if m else '?'}", flush=True)
    if not check(page, "MyDM's sign-in page opens in the browser"):
        q = adb("shell", "cmd", "package", "query-activities", "--brief", "--user", wp, "-a",
                "android.intent.action.VIEW", "-c", "android.intent.category.BROWSABLE", "-d", "http://localhost/")
        print("   browsers in the work profile: " + " ".join(q.split()), flush=True)
        log = adb("logcat", "-d", "-v", "time")
        keep = [l for l in log.split("\n") if re.search(
            r"ActivityTaskManager|IntentForwarder|Resolver|chrome|BackgroundActivity|BAL|CrossProfile", l)]
        with open(os.path.join(LAB, "failed", "browser-log.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(keep[-400:]))
        return
    check(not code or see(code, 5) or see(code.replace("-", ""), 2), f"the page names the code {code}")
    shot("byod-signin-page")
    tap("Continue", 10)
    check(see("Sign in to your account", 40) or see("Username or email", 5), "Keycloak's sign-in page")
    f = wait(fields, 20, step=2) or []
    if check(len(f) >= 2, f"user name and password fields ({len(f)})"):
        type_into(f[0], "ana")
        type_into(f[1], ana)
        shot("byod-signin-keycloak")
        adb("shell", "input", "keyevent", "KEYCODE_ENTER")
        time.sleep(3)
        if not see("Approve", 10):
            tap("Sign In", 5, exact=True)
    check(see("Approve", 40), "back on MyDM's page with Approve and Deny")
    shot("byod-signin-approve")
    tap("Approve", 10, exact=True)
    check(see("Approved", 30) or see("go back", 5) or see("close", 5), "the page says the sign-in is approved")

    def enrolled():
        sync = adb("shell", "am", "broadcast", "--user", wp, "-n", f"{PKG}/.sync.SyncNowReceiver")
        items = api("GET", f"/devices?device_group_id={gid}")
        items = items["items"] if isinstance(items, dict) else items
        return items[0] if items else None
    dev = wait(enrolled, 180, step=5)
    if not check(dev, "the phone enrolled with the sign-in"):
        return
    d = api("GET", f"/devices/{dev['id']}")
    check(d.get("management_mode") == "byod_work_profile", f"enrolled as byod_work_profile ({d.get('management_mode')})")
    uid = d.get("primary_user_id")
    user = api("GET", f"/end-users/{uid}") if uid else {}
    check(uid and (user.get("email") == "ana@mydm.lab" or "ana" in json.dumps(user)),
          f"ana is the phone's device user ({user.get('email') or user.get('name') or uid})")
    audit = json.dumps(api("GET", "/audit?limit=200"))
    check("signin_request.approved" in audit, "the approval is in the audit log")
    check(wait(lambda: "Sign in to finish setting up work apps" not in adb("shell", "dumpsys", "notification", "--noredact"), 60),
          "the notification is gone")
    s, _ = call("POST", "/device/v1/enroll", {"token": tok, "platform": "android", "hostname": "again",
                                              "management_mode": "byod_work_profile"}, base=DEVICE_HTTP, token=False)
    check(s == 403, f"the token alone still enrolls nothing after use ({s})")
    shot("byod-signin-done")


try:
    main()
finally:
    for p in PORTS:
        adb("reverse", "--remove", f"tcp:{p}")
    adb("emu", "kill")
    print(f"{sum(results)}/{len(results)} passed", flush=True)
sys.exit(0 if results and all(results) else 1)
