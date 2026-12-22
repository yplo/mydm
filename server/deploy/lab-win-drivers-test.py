# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: driver updates from the MDM's cache (PLAN.md, "Driver updates from Windows Update") on
a Windows VM, against the branch test server of lab-win-drivers-run.sh (staging reads the real
Microsoft Update Catalog; the VM never contacts Microsoft for drivers).

    python server/deploy/lab-win-drivers-test.py <vm ip> [--hwid <hardware id prefix>]

Runs a second agent copy (this branch's debug build) beside the VM's own, with its own state
directory, through an SSH reverse tunnel to 127.0.0.1:18681. Checks: the agent reports its
hardware (pnp_devices); staging looks it up and lists candidate drivers; the newest candidate for
the chosen hardware (default: the VMware SVGA display adapter, which runs Microsoft Basic Display)
is an update for the VM; approved, staging downloads it and the group's Drivers policy carries it;
the agent installs it from the MDM (Windows now uses that driver); offered as optional instead it
shows in the agent's App store; rolled back, the VM is back on its previous driver. Blocks: with the maker's class of drivers blocked
the driver can't be approved, isn't counted and Windows Update's own drivers are off on the VM;
lifted, Windows Update's value is back; blocked after the install, the driver leaves the policy and
stays in use. Dates: the same in every time zone, and of two approved drivers only the one with
the later date is installed. Origin: a driver put on by hand is left alone, one from Windows or MyDM
isn't. Prints PASS /
FAIL lines and a total, then removes the copy (the test server is dropped afterwards; revert the VM to its snapshot to
leave it exactly as found).
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
LAB = os.path.join(ROOT, ".lab-drivers")
API = "http://127.0.0.1:18680"
DIR = r"C:\ProgramData\MDM-drivers"
PIPE = r"\\.\pipe\MyDM.Agent.Drivers"

ip = sys.argv[1]
hwid = sys.argv[sys.argv.index("--hwid") + 1] if "--hwid" in sys.argv else r"PCI\VEN_15AD&DEV_0405"
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", f"lab@{ip}"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what, flush=True)
    else:
        failed += 1
        print("FAIL:", what, flush=True)


def vm(cmd, timeout=900):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip()


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


def refused(path, body):
    try:
        api(path, body)
        return None
    except urllib.error.HTTPError as e:
        return e.code


def wu_drivers():
    """Windows Update's "do not include drivers" policy value on the VM ("" = not set)."""
    return vm("(Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate' -ErrorAction SilentlyContinue)"
              ".ExcludeWUDriversInQualityUpdate")


def wait(what, check, minutes=20, every=15):
    end = time.time() + minutes * 60
    while time.time() < end:
        v = check()
        if v:
            return v
        time.sleep(every)
    print("  (timed out waiting for", what + ")", flush=True)
    return None


A = rf'& "{DIR}\mdm-agent.exe" --dir "{DIR}"'


def _devices(v):
    """Every reported device in an inventory answer, wherever the section sits."""
    if isinstance(v, dict):
        if isinstance(v.get("devices"), list) and v["devices"] and isinstance(v["devices"][0], dict) and "instance_id" in v["devices"][0]:
            return v["devices"]
        return [d for x in v.values() for d in _devices(x)]
    return [d for x in v for d in _devices(x)] if isinstance(v, list) else []


def blob(sha):
    """The lab server's copy of a content-store file."""
    top = os.path.join(LAB, "content")
    return next(os.path.join(d, f) for d, _, fs in os.walk(top) for f in fs if f.startswith(sha))


def sync():
    return vm(f"{A} sync 2>&1 | Out-String")


def display():
    # Live device properties (Win32_PnPSignedDriver lags behind a driver change).
    return vm(f"$d = Get-PnpDevice -PresentOnly | Where-Object {{ $_.HardwareID -like '{hwid}*' }} | Select-Object -First 1; "
              "$p = Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName DEVPKEY_Device_DriverVersion,DEVPKEY_Device_DriverInfPath; "
              "\"$($d.FriendlyName)|$(($p | ? KeyName -eq 'DEVPKEY_Device_DriverVersion').Data)|$(($p | ? KeyName -eq 'DEVPKEY_Device_DriverInfPath').Data)\"")


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "18681:127.0.0.1:18681", f"lab@{ip}"])
try:
    time.sleep(3)
    before = display()
    print("  device before:", before, flush=True)
    subprocess.run(["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                    "-o", "UserKnownHostsFile=/dev/null", os.path.join(TARGET, "debug", "mdm-agent.exe"),
                    f"lab@{ip}:C:/Users/lab/mdm-agent-drivers.exe"], check=True)
    vm(f'New-Item -ItemType Directory -Force "{DIR}" | Out-Null; Copy-Item C:\\Users\\lab\\mdm-agent-drivers.exe "{DIR}\\mdm-agent.exe" -Force')

    # A group of its own per run: approvals an earlier run left would install at the first sync.
    group = api("/device-groups", {"name": time.strftime("Drivers lab %Y-%m-%d %H:%M:%S")})
    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group["id"]})["token"]
    vm(f"{A} enroll --server http://127.0.0.1:18681 --token {token} --allow-http 2>&1 | Out-Null")
    sync()
    dev = api("/devices?hide_retired=true")["items"][0]["id"]
    inv = api(f"/devices/{dev}/inventory")
    pnp = json.dumps(inv)
    ok("pnp_devices" in pnp and hwid.split("\\")[1].split("&")[0] in pnp.upper(), "the agent reports its hardware")

    shown = [d for s in ([inv] if isinstance(inv, dict) else inv) for d in _devices(s) if d["instance_id"].upper().startswith(hwid.upper())]
    ok(bool(shown) and bool((shown[0].get("driver") or {}).get("date")), "the agent reports the date of the driver in use")

    # Windows keeps the date in UTC: west of it the agent must not report the day before.
    def dates():
        got = json.loads(vm(f"{A} inventory pnp_devices") or "{}")
        return {d["instance_id"]: (d.get("driver") or {}).get("date") for d in _devices(got)}

    def origin():
        got = json.loads(vm(f"{A} inventory pnp_devices") or "{}")
        return next(((d.get("driver") or {}).get("origin") for d in _devices(got) if d["instance_id"].upper().startswith(hwid.upper())), None)
    ok(origin() == "windows", "the agent reports that the driver is part of Windows")
    zone = vm("tzutil /g")
    try:
        vm('tzutil /s "UTC"')
        utc = dates()
        vm('tzutil /s "Pacific Standard Time"')
        pacific = dates()
    finally:
        vm(f'tzutil /s "{zone}"')
    ok(any(utc.values()) and utc == pacific, "drivers have the same date in every time zone")

    # Staging looks the hardware up (2 s between requests; about 30 hardware IDs on a VM).
    def candidates():
        lst = api("/drivers")
        mine = [d for d in lst["drivers"] if any(h.startswith(hwid.lower()) for h in d["driver"]["hardware_ids"])
                or any(h.startswith(hwid.upper()) for h in d["driver"]["hardware_ids"])]
        return mine if mine and lst["lookups"]["checked"] >= 1 else None
    found = wait("staging's lookups", candidates, minutes=30, every=20)
    ok(bool(found), f"staging found drivers for {hwid}")
    lst = api("/drivers")
    ok(not lst["catalog"]["changed"], "the catalog's pages were read as expected")
    needed = [d for d in (found or []) if d["devices_needing"] >= 1]
    ok(bool(needed), "a driver is an update for the VM")
    if not needed:
        raise SystemExit("nothing to install")
    pick = max(needed, key=lambda d: (d["driver"].get("version_date") or "", d["driver"].get("version") or ""))
    drv = pick["driver"]
    for d in found:
        d = d["driver"]
        print("  candidate", d.get("version_date"), d.get("version"), d["update_id"], flush=True)
    older = [d["driver"] for d in needed if d["driver"].get("version_date") and d["driver"]["version_date"] < (drv.get("version_date") or "")]
    # A later driver with the lower version number, where the catalog has such a pair.
    older.sort(key=lambda d: tuple(int(p) for p in d["version"].split(".")), reverse=True)
    print(f"  picked {drv['title']} {drv['version']} ({drv['update_id']})", flush=True)

    # Blocked: not counted, not approvable, and Windows Update installs no drivers by itself.
    wu_before = wu_drivers()
    block = api("/drivers/blocks", {"group_id": group["id"], "driver_class": drv["driver_class"], "provider": drv["provider"],
                                    "reason": "lab"})
    row = next(d for d in api("/drivers")["drivers"] if d["driver"]["update_id"] == drv["update_id"])
    ok(row["devices_needing"] == 0 and row["devices_blocked"] >= 1, "a blocked driver isn't counted as needed")
    ok(refused(f"/drivers/{drv['update_id']}/approve", {"group_id": group["id"]}) == 409, "a blocked driver can't be approved")
    sync()
    ok(wu_drivers() == "1", "with a block, Windows Update installs no drivers on the VM")
    ok(display() == before, "nothing was installed")
    api(f"/drivers/blocks/{block['id']}", method="DELETE")
    sync()
    ok(wu_drivers() == wu_before, "with the block lifted, Windows Update's setting is back as it was")

    # Optional first: offered in the App store, nothing installed.
    api(f"/drivers/{drv['update_id']}/approve", {"group_id": group["id"], "action": "optional"})
    kept = wait("the download", lambda: (api(f"/drivers/{drv['update_id']}")["driver"].get("file_sha256")), minutes=15)
    ok(bool(kept), "staging downloaded the approved driver into the content store")
    time.sleep(20)  # the API's engine round puts it into the Drivers policy
    out = sync()
    ok("offered to users" in out, "the agent offers it to users")
    ok(display() == before, "an optional driver isn't installed until a user asks")

    # Required: installed from the MDM. With an older driver approved too, only the newest is.
    if older:
        api(f"/drivers/{older[0]['update_id']}/approve", {"group_id": group["id"], "action": "install"})
        ok(bool(wait("the older driver's download", lambda: api(f"/drivers/{older[0]['update_id']}")["driver"].get("file_sha256"), minutes=15)),
           f"an older driver is approved too ({older[0]['version_date']}, {older[0]['version']})")
    api(f"/drivers/{drv['update_id']}/approve", {"group_id": group["id"], "action": "install"})
    time.sleep(20)
    out = sync()
    after = wait("the install", lambda: (lambda d: d if d != before else None)(display()), minutes=5, every=10)
    print("  device after:", after, flush=True)
    ok(after is not None and drv["version"] in after, "the approved driver is in use on the VM")
    ok(origin() == "mydm", "the agent reports that MyDM installed it")
    rep = api(f"/devices/{dev}/reports")
    ok(any(s["type"].startswith("windows.driver_updates") and s["state"] == "applied" and "1 installed" in (s["detail"] or "")
           for r in rep for s in r["settings"]), "the device reports the driver installed")
    if older:
        sync()
        ok(display() == after, "the older approved driver doesn't replace it")
        api(f"/drivers/{older[0]['update_id']}/approve", {"group_id": group["id"], "action": "uninstall"})

    # Blocked after the install: out of the policy, still in use.
    block = api("/drivers/blocks", {"group_id": group["id"], "update_id": drv["update_id"]})
    out = sync()
    ok(display() == after, "a driver blocked after its install stays in use")
    api(f"/drivers/blocks/{block['id']}", method="DELETE")

    # Roll back: the previous driver is back.
    api(f"/drivers/{drv['update_id']}/approve", {"group_id": group["id"], "action": "uninstall"})
    time.sleep(20)
    sync()
    back = wait("the rollback", lambda: (lambda d: d if d == before else None)(display()), minutes=5, every=10)
    print("  device after rollback:", display(), flush=True)
    ok(back is not None, "rolled back to the previous driver")

    # A driver that didn't come from Windows: the older one, put on by hand from a folder of its own.
    if older:
        cab = api(f"/drivers/{older[0]['update_id']}")["driver"]["file_sha256"]
        src = r"C:\Users\lab\maker-driver"
        subprocess.run(["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                        "-o", "UserKnownHostsFile=/dev/null", blob(cab), f"lab@{ip}:C:/Users/lab/maker.cab"], check=True)
        vm(f"New-Item -ItemType Directory -Force {src} | Out-Null; expand.exe C:\\Users\\lab\\maker.cab -F:* {src} | Out-Null; "
           f"Get-ChildItem {src} -Recurse -Filter *.inf | ForEach-Object {{ pnputil /add-driver $_.FullName /install }} | Out-Null")
        own = display()
        ok(older[0]["version"] in own, "the older driver is in use, installed by hand")
        ok(origin() == "other", "the agent reports that it didn't come from Windows")
        api(f"/drivers/{drv['update_id']}/approve", {"group_id": group["id"], "action": "install"})
        time.sleep(20)
        out = sync()
        ok(display() == own and "left out" in out, "a newer approved driver doesn't replace it")
        # The page goes by the inventory, which the agent sends every 6 hours: have it sent now.
        vm(f"$f = '{DIR}\\state.json'; $q = [char]34; $k = $q + 'inventory_at' + $q + ':'; "
           "$t = [IO.File]::ReadAllText($f) -replace ($k + '\\s*' + $q + '[^' + $q + ']*' + $q), ($k + 'null'); "
           "[IO.File]::WriteAllText($f, $t)")
        sync()
        row = next(d for d in api("/drivers")["drivers"] if d["driver"]["update_id"] == drv["update_id"])
        print("  needing it:", row["devices_needing"], " keeping their own:", row["devices_own_driver"], flush=True)
        ok(row["devices_needing"] == 0 and row["devices_own_driver"] == 1, "the page counts it as kept, not as needed")
    else:
        print("SKIP: no second driver to install by hand", flush=True)
finally:
    try:
        vm(f'Remove-Item -Recurse -Force "{DIR}","C:\\Users\\lab\\mdm-agent-drivers.exe" -ErrorAction SilentlyContinue')
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed")
