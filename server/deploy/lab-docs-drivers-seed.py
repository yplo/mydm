#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Made-up driver packages for the pictures of driver cleanup (docs/LAB-SETUP.md "Pictures for the
guides"), sent as the devices of lab-docs-seed.py would: what a PC no longer needs, a PC after a
cleanup, and a policy with the setting.

    LAB=<folder> API=… DEVICE_API=… python server/deploy/lab-docs-drivers-seed.py
"""
import datetime
import json
import os
import urllib.request

LAB = os.environ["LAB"]
API = os.environ.get("API", "http://127.0.0.1:24940/api/v1")
DEV = os.environ.get("DEVICE_API", "http://127.0.0.1:24941/device/v1")
TOKEN = open(os.path.join(LAB, "admin.txt")).read().strip()
FLEET = json.load(open(os.path.join(LAB, "fleet.json")))
NOW = datetime.datetime.now(datetime.timezone.utc)
MB = 1 << 20


def post(url, body, bearer):
    r = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                               headers={"Authorization": "Bearer " + bearer, "Content-Type": "application/json"})
    return json.loads(urllib.request.urlopen(r, timeout=60).read() or b"{}")


def day(ago):
    return (NOW - datetime.timedelta(days=ago)).strftime("%Y-%m-%d")


def at(**ago):
    return (NOW - datetime.timedelta(**ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def pkg(n, name, provider, cls, version, date, mb, why, **more):
    may_go = why in ("superseded", "hardware_gone")
    return {"inf": f"oem{n}.inf", "original_name": name, "provider": provider, "class": cls, "version": version, "date": date,
            "size": int(mb * MB), "verdict": "removable" if may_go else "kept", "why": why, **more}


OLD = [
    pkg(3, "iigd_dch.inf", "Intel Corporation", "Display", "31.0.101.4502", "2023-06-15", 1184.2, "superseded", newer="31.0.101.5186"),
    pkg(5, "netwtw14.inf", "Intel", "Net", "23.20.0.4", "2023-11-14", 21.7, "superseded", newer="23.60.0.10"),
    pkg(9, "hdxdell.inf", "Realtek", "MEDIA", "6.0.9549.1", "2023-08-01", 312.6, "superseded", newer="6.0.9689.1"),
    pkg(15, "dlidusb.inf", "DisplayLink Corp.", "Display", "11.2.3146.0", "2023-12-06", 48.3, "hardware_gone", last_connected=day(203)),
]
KEPT = [
    pkg(12, "iigd_dch.inf", "Intel Corporation", "Display", "31.0.101.5186", "2024-01-11", 1203.9, "in_use"),
    pkg(8, "iigd_dch.inf", "Intel Corporation", "Display", "31.0.101.5085", "2023-12-04", 1197.5, "previous"),
    pkg(7, "netwtw14.inf", "Intel", "Net", "23.60.0.10", "2024-05-02", 22.4, "in_use"),
    pkg(11, "hdxdell.inf", "Realtek", "MEDIA", "6.0.9689.1", "2024-05-14", 318.0, "in_use"),
    pkg(16, "dlidusb.inf", "DisplayLink Corp.", "Display", "11.4.9747.0", "2024-07-01", 49.1, "device_record", last_connected=day(203)),
    pkg(18, "ftdibus.inf", "FTDI", "USB", "2.12.36.20", "2024-09-02", 1.3, "recently_connected", last_connected=day(12)),
    pkg(2, "iastorvd.inf", "Intel Corporation", "SCSIAdapter", "20.0.0.1038", "2024-02-20", 3.6, "boot_critical"),
    pkg(21, "hpcu290u.inf", "HP", "Printer", "61.290.1.27156", "2024-03-18", 26.8, "printer"),
    pkg(4, "wgnt.inf", "WireGuard LLC", "Net", "0.10.1.0", "2021-10-13", 0.6, "undetermined"),
]


def report(host, packages, mode="report", removed=(), **setting):
    s = {"mode": mode, "superseded": True, "absent_hardware": True, "absent_days": 90, "keep_previous": 1, **setting}
    body = {"observed_at": at(), "sections": {"driver_store": {"setting": s, "from_policy": mode == "remove" or bool(setting), "packages": packages, "removed": list(removed)}}}
    r = post(DEV + "/inventory", body, FLEET[host]["credential"])
    assert "driver_store" not in (r.get("ignored") or []), "this server doesn't know driver cleanup"
    print("driver packages:", host)


def gone(p, **ago):
    return {k: p[k] for k in ("inf", "original_name", "provider", "version", "size", "why")} | {"at": at(**ago)}


report("FIN-LT-014", OLD + KEPT)
report("SALES-LT-031", KEPT, "remove", [gone(p, hours=3, minutes=i) for i, p in enumerate(OLD)])
DOCK = pkg(16, "dlidusb.inf", "DisplayLink Corp.", "Display", "11.4.9747.0", "2024-07-01", 49.1, "hardware_gone", last_connected=day(203), devices=["Dell Universal Dock D6000"])
report("ENG-WS-022", OLD + [DOCK] + [p for p in KEPT if p["why"] != "device_record"], remove_device_records=True)
policy = post(API + "/policies", {"name": "Office PCs: old drivers", "description": "Lists drivers the office PCs no longer need."}, TOKEN)["id"]
post(f"{API}/policies/{policy}/versions", {"settings": [{"type": "windows.driver_cleanup@1", "value": {"mode": "report"}}]}, TOKEN)
print("policy: Office PCs: old drivers")
