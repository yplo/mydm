# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: removing driver packages a Windows PC no longer needs (docs/design/driver-cleanup.md), on
a Windows lab VM that is put back to a snapshot afterwards, against `lab.sh up drvclean`.

    python server/deploy/lab-win-driver-cleanup-test.py <vm ip> [--shots]

Never on a real PC: it removes driver packages and trusts a test certificate. It runs this branch's
debug agent beside the VM's own, through an SSH reverse tunnel, with small test packages of its own
(lab-win-driver-cleanup.ps1): four versions of a driver whose device is connected, an extension of it,
two versions of a driver whose device was unplugged 100 days ago (the VM's clock is moved), and one that never had a
device. The devices are a virtual disk and a virtual DVD. Checks the report, that report-only removes
nothing, removal by an admin and by the policy, that the version the unplugged device's
record names stays with that reason, that the option to remove old device records removes that record
and its driver only, that the device works when plugged in again, and that every other package of the VM is still there.
"""
import datetime
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
KEY = os.path.abspath(os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519"))
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
API, DEVICE = "http://127.0.0.1:24840", 24841
DIR = r"C:\ProgramData\MDM-drvclean"
ip = sys.argv[1]
admin = open(os.path.join(ROOT, ".lab-drvclean", "admin.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
SSH = ["ssh", *OPTS, "-o", "ServerAliveInterval=15", f"lab@{ip}"]
A = rf'& "{DIR}\mdm-agent.exe" --dir "{DIR}"'
PS = r"powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\lab\drv.ps1"
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what, flush=True)


def vm(cmd, timeout=600):
    r = subprocess.run(SSH + [cmd], capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
    return (r.stdout + r.stderr).decode("utf-8", "replace").strip()


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


def store():
    """Every third-party package on the VM, as Windows lists it: (file name, version) -> entry."""
    return {(d["name"].lower(), d["version"]): d for d in json.loads(vm(f"{PS} list").splitlines()[-1])}


def section(dev):
    inv = api(f"/devices/{dev}/inventory")
    items = inv if isinstance(inv, list) else inv.get("sections") or inv.get("items") or inv
    if isinstance(items, dict):
        found = items.get("driver_store")
        return found.get("data", found) if isinstance(found, dict) else None
    return next((i.get("data") or i.get("content") for i in items if (i.get("section") or i.get("name")) == "driver_store"), None)


def verdict(sec, name, ver):
    p = next((p for p in sec["packages"] if p["original_name"].lower().endswith(name) and p["version"] == ver), None)
    return (p["verdict"], p["why"]) if p else None


def sync():
    out = vm(f"{A} sync 2>&1 | Out-String")
    print("  sync:", " / ".join(line for line in out.splitlines() if "driver" in line.lower())[:600], flush=True)
    return out


def plug(name):
    out = vm(f"{PS} plug {name}")
    ok("plugged SCSI" in out, f"virtual drive {name} connected ({out[-200:]})")


def unplug(name):
    out = vm(f"{PS} unplug {name}")
    ok(out.strip() == "left:", f"virtual drive {name} unplugged ({out[-200:]})")


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", f"{DEVICE}:127.0.0.1:{DEVICE}", SSH[-1]])
try:
    time.sleep(3)
    for src, dst in ((os.path.join(TARGET, "debug", "mdm-agent.exe"), "drvclean-agent.exe"), (os.path.join(HERE, "lab-win-driver-cleanup.ps1"), "drv.ps1")):
        subprocess.run(["scp", "-q", *OPTS, src, f"lab@{ip}:C:/Users/lab/{dst}"], check=True)
    vm(rf'New-Item -ItemType Directory -Force "{DIR}" | Out-Null; Copy-Item C:\Users\lab\drvclean-agent.exe "{DIR}\mdm-agent.exe" -Force')
    ok("ready" in vm(f"{PS} prepare"), "test packages made and signed on the VM")
    before = store()

    # A driver whose device was unplugged 100 days ago: the VM's clock is moved back for it.
    vm("Stop-Service w32time -ErrorAction SilentlyContinue; Set-Date (Get-Date).AddDays(-100) | Out-Null")
    plug("B")
    vm(f"{PS} add mydmtb 0.9.0.0")
    print("  ", vm(f"{PS} add mydmtb 1.0.0.0")[-300:].replace("\n", " / "), flush=True)
    time.sleep(3)
    unplug("B")
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    vm(f"Set-Date ([DateTime]::Parse('{now}', [Globalization.CultureInfo]::InvariantCulture)) | Out-Null")

    plug("A")
    for name, ver in (("mydmta", "0.5.0.0"), ("mydmta", "1.0.0.0"), ("mydmta", "2.0.0.0"), ("mydmta", "3.0.0.0"), ("mydmtx", "1.0.0.0"), ("mydmtc", "1.0.0.0"), ("mydmts", "1.0.0.0")):
        vm(f"{PS} add {name} {ver}")
    time.sleep(3)
    added = store()
    ok(len(added) == len(before) + 9, f"nine test packages in the driver store ({len(before)} others)")

    group = api("/device-groups", {"name": time.strftime("Driver cleanup lab %Y-%m-%d %H:%M:%S")})
    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group["id"]})["token"]
    vm(f"{A} enroll --server http://127.0.0.1:{DEVICE} --token {token} --allow-http 2>&1 | Out-Null")
    sync()
    dev = next(d for d in api("/devices?hide_retired=true")["items"])["id"]  # the newest
    sec = section(dev)
    ok(sec is not None, "without a policy the agent reports the driver store")
    want = {("mydmta.inf", "0.5.0.0"): ("removable", "superseded"), ("mydmta.inf", "1.0.0.0"): ("removable", "superseded"), ("mydmta.inf", "2.0.0.0"): ("kept", "previous"),
            ("mydmta.inf", "3.0.0.0"): ("kept", "in_use"), ("mydmtx.inf", "1.0.0.0"): ("kept", "in_use"),
            ("mydmtb.inf", "0.9.0.0"): ("removable", "hardware_gone"), ("mydmtb.inf", "1.0.0.0"): ("kept", "device_record"), ("mydmtc.inf", "1.0.0.0"): ("kept", "undetermined"),
            ("mydmts.inf", "1.0.0.0"): ("kept", "boot_critical")}
    for (n, v), w in want.items():
        got = verdict(sec, n, v)
        ok(got == w, f"{n} {v}: {w[0]}, {w[1]} (reported {got})")
    boot = [k for k, d in added.items() if d["boot"]]
    kept = [verdict(sec, *k) for k in boot]
    ok(boot and all(k and k[0] == "kept" for k in kept), f"{len(boot)} packages Windows needs to start all stay")
    mine = {(p["original_name"].lower(), p["version"]) for p in sec["packages"] if p["verdict"] == "removable"}
    print("  removable:", sorted(mine), flush=True)
    ok({(p["original_name"].lower(), p["version"]) for p in sec["packages"]} == set(added), "the report lists every package of the VM")

    policy = api("/policies", {"name": time.strftime("Driver cleanup %H:%M:%S")})

    def publish(value):
        body = {"settings": [{"id": "cleanup", "type": "windows.driver_cleanup@1", "value": value}]}
        n = api(f"/policies/{policy['id']}/versions", body)["version"]
        api(f"/device-groups/{group['id']}/policies", {"assignments": [{"policy_id": policy["id"], "version": n, "priority": 10}]}, "PUT")
    publish({"mode": "report"})
    sync()
    ok(store().keys() == added.keys(), "report only: nothing was removed")
    if "--shots" in sys.argv:
        print(f"SHOTS {dev} {policy['id']}", flush=True)
        subprocess.run(["bash", os.environ["SHOTS_CMD"], dev, policy["id"], "before"], check=False)

    # An admin removes one of them; one the PC needs is refused by the server.
    pick = next(p for p in sec["packages"] if p["original_name"].lower() == "mydmta.inf" and p["version"] == "1.0.0.0")
    use = next(p for p in sec["packages"] if p["original_name"].lower() == "mydmta.inf" and p["version"] == "3.0.0.0")
    ref = lambda p: {"inf": p["inf"], "original_name": p["original_name"], "version": p["version"]}
    try:
        api(f"/devices/{dev}/driver-cleanup", {"packages": [ref(use)]})
        code = 201
    except urllib.error.HTTPError as e:
        code = e.code
    ok(code == 409, f"the server refuses to remove a driver in use ({code})")
    api(f"/devices/{dev}/driver-cleanup", {"packages": [ref(pick)]})
    sync()
    after = store()
    ok(set(added) - set(after) == {("mydmta.inf", "1.0.0.0")}, "the admin's choice is gone and nothing else")

    # The policy removes the rest of what the list showed.
    publish({"mode": "remove"})
    out = sync()
    after = store()
    gone = set(added) - set(after)
    ok(("mydmta.inf", "0.5.0.0") in gone, "the policy removed the other old version")
    ok(gone == mine, f"everything listed was removed and nothing else: {sorted(gone)}")
    print("  ", out[-600:].replace("\n", " / "), flush=True)
    ok(all(k in after for k in want if want[k][0] == "kept"), "in use, previous version, extension and unknown stay")
    ok(all(k in after for k in boot), "what Windows needs to start stays")
    sync()
    sec = section(dev)
    got = verdict(sec, "mydmtb.inf", "1.0.0.0")
    ok(got == ("kept", "device_record"), f"the driver an unplugged device's record names stays, with the reason ({got})")
    names = {(r["original_name"].lower(), r["version"]) for r in sec.get("removed") or []}
    ok(gone <= names, "the device reports what was removed")
    log = json.dumps(api("/audit?limit=200"))
    ok(log.count("drivers.removed") >= len(gone), "every removal is in the audit log")
    if "--shots" in sys.argv:
        subprocess.run(["bash", os.environ["SHOTS_CMD"], dev, policy["id"], "after"], check=False)

    # The option to remove old device records, by the same policy: listed first, then done.
    held = ("mydmtb.inf", "1.0.0.0")
    publish({"mode": "report", "remove_device_records": True})
    sync()
    p = next(p for p in section(dev)["packages"] if p["original_name"].lower() == held[0])
    ok((p["verdict"], p["why"]) == ("removable", "hardware_gone") and p.get("devices"), f"with the option the list names the old device ({p.get('devices')})")
    records = set(json.loads(vm(f"{PS} records").splitlines()[-1]))
    others = {(p["original_name"].lower(), p["version"]) for p in section(dev)["packages"] if p["verdict"] == "removable"}
    ok(others == {held}, f"nothing else becomes removable ({others})")
    ok(held in store() and any("CDROM" in r.upper() for r in records), "report only: the record and the driver are still there")
    if "--shots" in sys.argv:
        subprocess.run(["bash", os.environ["SHOTS_CMD"], dev, policy["id"], "records"], check=False)
    before = store()
    publish({"mode": "remove", "remove_device_records": True})
    print("  ", sync()[-600:].replace("\n", " / "), flush=True)
    left = set(json.loads(vm(f"{PS} records").splitlines()[-1]))
    lost = records - left
    ok(len(lost) == 1 and "CDROM" in next(iter(lost)).upper(), f"exactly one device record is gone: {sorted(lost)}")
    ok(set(before) - set(store()) == {held}, "its driver is gone and nothing else")
    log = json.dumps(api("/audit?limit=200"))
    ok(log.count("drivers.device_record_removed") >= 1, "the removed record is in the audit log")

    # Plugged in again: set up as new with Windows' own driver, and then with ours again.
    plug("B")
    # A virtual drive may come back at another number, so any new record of its kind counts.
    new = {r for r in set(json.loads(vm(f"{PS} records").splitlines()[-1])) - left if "CDROM" in r.upper()}
    ok(len(new) == 1, f"plugged in again, the device is set up anew ({sorted(new)})")
    ok("cdrom.inf" in vm(f"{PS} driver B").lower(), "with Windows' own driver")
    vm(f"{PS} add mydmtb 1.0.0.0")
    time.sleep(3)
    got = vm(f"{PS} driver B").lower()
    ok("oem" in got, f"its driver can be installed again ({got})")
    publish({"mode": "report", "remove_device_records": True})  # a changed setting sends the list at once
    sync()
    got = verdict(section(dev), *held)
    ok(got == ("kept", "in_use"), f"and then stays as a driver in use ({got})")
finally:
    tunnel.terminate()
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
