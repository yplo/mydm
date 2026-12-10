#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: temporary admin rights requests for the fictional fleet of lab-docs-seed.py.

Reports requests as the agents would (`POST /device/v1/admin-access/report`, contract §18): two
waiting for an admin, one granted automatically and running, one that ended. No agent runs, and
nothing is granted on any machine. Run after lab-docs-seed.py, with the same LAB and DEVICE_API:
    python server/deploy/lab-docs-admin-seed.py
"""
import datetime
import json
import os
import sys
import urllib.error
import urllib.request
import uuid

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LAB = os.environ.get("LAB") or next(
    (d for d in (os.path.join(ROOT, ".lab"), os.path.join(ROOT, "..", "mydm", ".lab")) if os.path.isfile(os.path.join(d, "fleet.json"))),
    os.path.join(ROOT, ".lab"),
)
DEV = os.environ.get("DEVICE_API", "http://127.0.0.1:8081/device/v1")
NOW = datetime.datetime.now(datetime.timezone.utc)


def t(minutes=0):
    return (NOW - datetime.timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def post(body, bearer):
    r = urllib.request.Request(DEV + "/admin-access/report", data=json.dumps(body).encode(), method="POST",
                               headers={"Content-Type": "application/json", "Authorization": f"Bearer {bearer}"})
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        print("report:", e.code, e.read()[:300].decode(errors="replace"))


def sid(rid):
    return f"S-1-5-21-3623811015-3361044348-30300820-{rid}"


ITEMS = {
    "ENG-WS-022": [{
        "request_id": str(uuid.uuid4()), "account": {"id": sid(1104), "name": "ENG-WS-022\\ben.lim"}, "minutes": 60,
        "reason": "Install the vendor's USB-serial driver for the lab switches", "requested_at": t(12), "state": "requested",
    }],
    "eng-lt-07": [{
        "request_id": str(uuid.uuid4()), "account": {"id": "1001", "name": "farah.aziz"}, "minutes": 30,
        "reason": "Add the printer queue for level 3", "requested_at": t(4), "state": "requested",
    }],
    "FIN-LT-014": [{
        "request_id": str(uuid.uuid4()), "account": {"id": sid(1107), "name": "FIN-LT-014\\alice.tan"}, "minutes": 15,
        "reason": "Update the bank's signing add-in", "requested_at": t(40), "state": "granted", "approval": "auto",
        "granted_at": t(39), "expires_at": (NOW + datetime.timedelta(minutes=-24 + 15 * 2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }],
    "HR-DT-008": [{
        "request_id": str(uuid.uuid4()), "account": {"id": sid(1112), "name": "HR-DT-008\\emma.schmidt"}, "minutes": 30,
        "reason": "Install the payroll export tool", "requested_at": t(26 * 60), "state": "removed", "approval": "auto",
        "granted_at": t(26 * 60 - 1), "expires_at": t(25 * 60 + 31), "removed_at": t(25 * 60 + 31), "removed_reason": "expired",
    }],
}


def main():
    fleet = json.load(open(os.path.join(LAB, "fleet.json"), encoding="utf-8"))
    for host, items in ITEMS.items():
        if host in fleet:
            post({"items": items}, fleet[host]["credential"])
            print("reported", host, ", ".join(i["state"] for i in items))


if __name__ == "__main__":
    sys.exit(main())
