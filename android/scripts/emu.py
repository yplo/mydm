# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Starts an Android emulator for the Python lab tests, and gives up on one that hangs.

The emulator sometimes stops during its graphics setup, uses no processor time and never reaches adb
(seen 20 Dec 2026). A test that waits for it keeps the PC's build lock, so a start that adb doesn't
list within LISTED_SECS is ended and tried again.

Several sessions share the PC, so ending touches this emulator only (AGENTS.md "Ending processes on
Windows"): it is asked to stop through adb when the serial's port is its own, and what stays is ended
one process at a time, each checked by ID, start time and program. Never `taskkill /T`: it follows
parent IDs, which Windows gives out again.
"""
import ctypes
import json
import os
import subprocess
import time

SERIAL = "emulator-5554"
LISTED_SECS = 300
TRIES = 3


# The emulator's own programs. Not adb's server or netsimd, which other emulators may be using.
PARTS = ("emulator", "qemu-system", "crashpad_handler")

LOOK = """$ErrorActionPreference = 'Stop'
$l = @(Get-NetTCPConnection -State Listen -LocalPort $env:EMU_PORT -ErrorAction SilentlyContinue | ForEach-Object { $_.OwningProcess })
$p = @(Get-CimInstance Win32_Process | Where-Object { $_.CreationDate } | ForEach-Object {
  @{ id = $_.ProcessId; parent = $_.ParentProcessId; started = $_.CreationDate.ToFileTimeUtc(); name = $_.Name; path = $_.ExecutablePath } })
ConvertTo-Json -Compress -Depth 3 @{ listening = $l; processes = $p }"""


def _look(port):
    """Every process, and the IDs of those listening on `port`. Changes nothing."""
    said = subprocess.run(["powershell", "-NoProfile", "-Command", LOOK], stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, encoding="utf-8", errors="replace", timeout=120, env={**os.environ, "EMU_PORT": str(port)})
    seen = json.loads(said.stdout)
    return seen["processes"], set(seen["listening"])


def _started(handle):
    """When the process behind this handle started (100 ns units), as Windows itself says."""
    times = (ctypes.c_uint64 * 4)()
    part = [ctypes.byref(times, 8 * i) for i in range(4)]
    return times[0] if ctypes.windll.kernel32.GetProcessTimes(ctypes.c_void_p(handle), *part) else None


def family(processes, pid, started, folder):
    """The emulator's own processes below `pid`: started after their parent (an older one only has a
    parent ID that was given out again) and run from the emulator's folder."""
    found, parents = [], [(pid, started)]
    while parents:
        parent, since = parents.pop()
        for p in processes:
            if p["parent"] == parent and p["id"] != parent and p["started"] >= since and p not in found:
                path = os.path.normcase(p["path"] or "")
                if path.startswith(os.path.normcase(os.path.join(folder, ""))) and p["name"].lower().startswith(PARTS):
                    found.append(p)
                    parents.append((p["id"], p["started"]))
    return found


def _end_one(process):
    """Ends this one process, through a handle whose start time is still the one that was seen."""
    k = ctypes.windll.kernel32
    k.OpenProcess.restype = ctypes.c_void_p
    handle = k.OpenProcess(0x1001, False, process["id"])  # terminate, query limited information
    if not handle:
        return
    try:
        now = _started(handle)
        if now is not None and abs(now - process["started"]) < 20:  # WMI rounds to a microsecond
            k.TerminateProcess(ctypes.c_void_p(handle), 1)
    finally:
        k.CloseHandle(ctypes.c_void_p(handle))


def end(proc, adb=None, serial=SERIAL, secs=60):
    """Ends the emulator `proc` (a Popen) and the processes it started, and no other emulator. It is
    asked first, and gets `secs` to stop. `start` remembers its adb, so callers needn't pass one."""
    if os.name != "nt":
        proc.terminate()
        try:
            proc.wait(secs)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(30)
        return
    # The Popen's handle keeps the ID from being given out again, also once the process has ended.
    folder, root = os.path.dirname(os.path.abspath(proc.args[0])), _started(int(proc._handle))
    adb = adb or getattr(proc, "adb", None)

    def look():
        try:
            processes, listening = _look(int(serial.rsplit("-", 1)[1]))
            return family(processes, proc.pid, root, folder), listening
        except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as e:
            print(f"   could not look at the emulator's processes: {e}", flush=True)
            return [], set()

    parts, listening = look()
    if adb and listening & {proc.pid, *(p["id"] for p in parts)}:
        try:
            subprocess.run([adb, "-s", serial, "emu", "kill"], stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
            proc.wait(secs)
        except subprocess.TimeoutExpired:
            pass
        for _ in range(5):  # its parts may still be writing the phone's data
            parts, _ = look()
            if not parts:
                break
            time.sleep(2)
    if proc.poll() is None:
        proc.kill()
    for p in parts:
        _end_one(p)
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
        proc.adb = adb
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
