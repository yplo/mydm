# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Starts an Android emulator for the Python lab tests, and gives up on one that hangs.

The emulator sometimes stops during its graphics setup, uses no processor time and never reaches adb
(seen 20 Dec 2026). A test that waits for it keeps the PC's build lock, so a start that adb doesn't
list within LISTED_SECS is ended and tried again.
"""
import subprocess
import time

SERIAL = "emulator-5554"
LISTED_SECS = 300
TRIES = 3


def end(proc):
    """Ends this emulator and the processes it started."""
    subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
    try:
        proc.wait(30)
    except subprocess.TimeoutExpired:
        pass


def device_owner(shell, component):
    """Makes the app device owner. Android 14 and later count a phone as having accounts until a check
    some time after the start has finished, and refuse until then."""
    for _ in range(12):
        said = shell("dpm", "set-device-owner", component)
        if "already some accounts" not in said:
            break
        time.sleep(10)
    return said


def start(adb, command, log, boot_secs, tries=TRIES):
    """Starts `command` (emulator.exe and its options) and returns its process once Android is up."""
    def out(*a):
        try:
            return subprocess.run([adb, *a], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60).stdout
        except subprocess.TimeoutExpired:
            return ""

    for attempt in range(1, tries + 1):
        proc = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
        try:
            began = time.time()
            listed = False
            while proc.poll() is None:
                listed = listed or SERIAL in out("devices")
                if listed and out("-s", SERIAL, "shell", "getprop", "sys.boot_completed").strip() == "1":
                    return proc
                if time.time() - began > (boot_secs if listed else LISTED_SECS):
                    break
                time.sleep(3)
        except BaseException:
            end(proc)
            raise
        print(f"   the emulator did not start (try {attempt} of {tries}; "
              f"{'ended by itself' if proc.poll() is not None else 'no boot' if listed else 'adb never saw it'})", flush=True)
        end(proc)
    raise RuntimeError("the emulator did not start")
