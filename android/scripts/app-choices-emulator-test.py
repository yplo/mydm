# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: what a policy does with older, newer and uninstalled apps on Android
(docs/design/app-version-choices.md), on the emulator against `lab.sh up app-choices`.

    TESTAPPS=<folder with testapp-1.apk and testapp-2.apk> ADMIN_FILE=.lab-app-choices/admin.txt \\
      API=http://127.0.0.1:25940 DEVICE_URL=http://10.0.2.2:25941 \\
      python -X utf8 android/scripts/app-choices-emulator-test.py [fully_managed] [byod]

How the test apps are built is said in app-install-modes-emulator-test.py, whose phone this test uses.
On a fully managed phone going back deletes the app's data, only with the confirmation; in a work
profile the newer version stays.
"""
import importlib.util
import os
import sys
import time

spec = importlib.util.spec_from_file_location("modes", os.path.join(os.path.dirname(os.path.abspath(__file__)), "app-install-modes-emulator-test.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
APP, adb, check, wait = m.APP, m.adb, m.check, m.wait


def choices(app, **mdm):
    kind = mdm.pop("install_type", "FORCE_INSTALLED")
    return dict(app, installType=kind, mdm={**app["mdm"], **mdm})


def publish(phone, app):
    v = m.api("POST", f"/policies/{phone.policy}/versions", {"settings": [
        {"type": "android.applications@1", "id": APP, "value": app}]})["version"]
    m.api("PUT", f"/device-groups/{phone.group}/policies",
          {"assignments": [{"policy_id": phone.policy, "version": v, "priority": 10}]})


def stays(phone, version, words, what):
    """The device reports `words`, and the version is the same some rounds later."""
    said = wait(lambda: words in phone.report(APP), 180, phone.sync)
    phone.sync()
    time.sleep(15)
    print("   report:", phone.report(APP), flush=True)
    check(said and phone.version(APP) == version and phone.report(APP).startswith(("compliant", "applied")), what)


def becomes(phone, version, what):
    ok = wait(lambda: phone.version(APP) == version, 240, phone.sync)
    print("   report:", phone.report(APP), flush=True)
    return check(ok, what)


def file_there():
    # The answer without the file names it, so only its content counts.
    return adb("shell", "run-as", APP, "cat", "files/mine.txt").strip() == "mine"


def fully_managed(phone, v1, v2):
    publish(phone, choices(v1))
    if not becomes(phone, 1, "version 1 is installed"):
        return
    publish(phone, choices(v2, when_older="offer"))
    stays(phone, 1, "until someone updates it", "an older version stays until someone updates it")
    publish(phone, choices(v2, when_older="update"))
    becomes(phone, 2, "an older version is updated automatically")
    adb("shell", f"run-as {APP} sh -c 'mkdir -p files; echo mine > files/mine.txt'")
    check(file_there(), "the app has data")
    publish(phone, choices(v1, when_newer="keep"))
    phone.sync()
    time.sleep(40)
    check(phone.version(APP) == 2 and file_there(), "a newer version stays, with its data")
    try:
        publish(phone, choices(v1, when_newer="restore"))
        check(False, "going back without the confirmation is refused")
    except RuntimeError as e:
        check("data" in str(e), f"going back without the confirmation is refused: {str(e)[-200:]}")
    publish(phone, choices(v1, when_newer="restore", downgrade_deletes_data=True))
    if becomes(phone, 1, "with the confirmation the phone goes back to the approved version"):
        check(not file_there(), "and the app's data is gone, as the confirmation says")
    publish(phone, choices(v1, uninstallBlocked=True))
    wait(lambda: phone.report(APP).startswith(("compliant", "applied")), 60, phone.sync)
    time.sleep(20)
    print("   uninstall:", adb("uninstall", APP)[:200], flush=True)
    check(phone.version(APP) == 1, "a blocked app can't be uninstalled")
    publish(phone, choices(v2, uninstallBlocked=True))
    becomes(phone, 2, "MyDM still updates a blocked app")
    publish(phone, choices(v2))
    phone.sync()
    gone = wait(lambda: "Success" in adb("uninstall", APP), 90, phone.sync)
    check(gone, "without the block it can be uninstalled")
    becomes(phone, 2, "and is installed again")
    publish(phone, choices(v2, install_type="AVAILABLE", when_missing="nothing"))
    phone.sync()
    time.sleep(20)
    adb("uninstall", APP)
    phone.sync()
    time.sleep(40)
    print("   report:", phone.report(APP), flush=True)
    check(phone.version(APP) == 0 and "failed" not in phone.report(APP), "do nothing: a missing app stays missing")


def work_profile(phone, v1, v2):
    # Put there by the test, so that nobody has to answer Android's question.
    adb("install", "--user", str(phone.user), os.path.join(m.TESTAPPS, "testapp-2.apk"))
    check(phone.version(APP) == 2, "version 2 is in the work profile")
    publish(phone, choices(v1, when_newer="restore", downgrade_deletes_data=True))
    stays(phone, 2, "stays", "a work profile keeps the newer version, and says why")


def main():
    if m.SERIAL in m.subprocess.run([m.ADB, "devices"], capture_output=True, text=True).stdout:
        sys.exit("an emulator is running already")
    v1, v2 = m.required("testapp-1.apk"), m.required("testapp-2.apk")
    for mode in sys.argv[1:] or ["fully_managed", "byod"]:
        print(f"== {mode}", flush=True)
        phone = m.Phone("byod_work_profile" if mode == "byod" else mode)
        try:
            phone.boot()
            if check(phone.enroll(), "enrolled"):
                (fully_managed if mode == "fully_managed" else work_profile)(phone, v1, v2)
        except Exception as e:  # noqa: BLE001
            check(False, f"the run stopped: {type(e).__name__}: {e}")
        finally:
            phone.close()
    print(f"== app choices: {sum(m.results)} of {len(m.results)} passed")
    sys.exit(0 if m.results and all(m.results) else 1)


if __name__ == "__main__":
    main()
