#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: app control data for the fictional fleet of lab-docs-seed.py, for the screenshots.

As the agents would report them (contract §24): a week of programs seen running on the seeded
Windows and Linux devices (`POST /device/v1/app-control/observations`), a few blocked and
would-block runs and two pending approval requests (`/device/v1/app-control/events`), and a
training run started from the console API on one Linux device. No agent runs. Run after
lab-docs-seed.py, with the same LAB, API and DEVICE_API:
    python server/deploy/lab-docs-appctl-seed.py
"""
import datetime
import hashlib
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
API = os.environ.get("API", "http://127.0.0.1:8080/api/v1")
DEV = os.environ.get("DEVICE_API", "http://127.0.0.1:8081/device/v1")
TOKEN = open(os.path.join(LAB, "admin.txt")).read().strip()
NOW = datetime.datetime.now(datetime.timezone.utc)


def req(method, url, body, bearer):
    r = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None, method=method,
                               headers={"Content-Type": "application/json", "Authorization": f"Bearer {bearer}"})
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        print(method, url, e.code, e.read()[:300].decode(errors="replace"))
        return None


def t(days=0, hours=0):
    return (NOW - datetime.timedelta(days=days, hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def win(path, product, publisher, version, signed=True):
    return {"path": path, "file_name": path.rsplit("\\", 1)[-1], "sha256": sha(path + version), "signed": signed,
            "publisher": publisher, "product": product, "version": version}


def lin(path, package, version):
    return {"path": path, "file_name": path.rsplit("/", 1)[-1], "sha256": sha(path + version), "package": package,
            "package_version": version, "package_verified": True, "distribution": True}


WINDOWS = [
    (win(r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE", "Microsoft Outlook", "Microsoft Corporation", "16.0.19328.20190"), 40),
    (win(r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE", "Microsoft Excel", "Microsoft Corporation", "16.0.19328.20190"), 18),
    (win(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "Microsoft Edge", "Microsoft Corporation", "143.0.3650.66"), 60),
    (win(r"C:\Program Files\Notepad++\notepad++.exe", "Notepad++", "Notepad++", "8.8.8"), 9),
    (win(r"C:\Program Files\WinMerge\WinMergeU.exe", "WinMerge", "Thingamahoochie Software", "2.16.52"), 3),
    (win(r"C:\Program Files\7-Zip\7zFM.exe", "7-Zip", "Igor Pavlov", "25.01", signed=False), 4),
    (win(r"C:\Users\chloe.ng\AppData\Local\Programs\Zoom\bin\Zoom.exe", "Zoom Workplace", "Zoom Communications, Inc.", "6.6.11"), 12),
]
LINUX = [
    (lin("/usr/lib/firefox/firefox", "firefox", "145.0.2+build1-0ubuntu0.24.04.1"), 35),
    (lin("/usr/bin/geany", "geany", "2.0-1build2"), 6),
    (lin("/usr/bin/meld", "meld", "3.22.2-1"), 2),
    (lin("/usr/bin/git", "git", "1:2.43.0-1ubuntu7.3"), 80),
    (lin("/usr/bin/python3.12", "python3.12", "3.12.3-1ubuntu0.9"), 50),
    (lin("/usr/bin/podman", "podman", "4.9.3+ds1-1ubuntu0.2"), 14),
]


def observations(programs, skip=0):
    out = []
    for day in range(7):
        d = (NOW - datetime.timedelta(days=day)).date().isoformat()
        for i, (p, runs) in enumerate(programs):
            if (i + day + skip) % 5 == 4:
                continue
            out.append({"day": d, "program": p, "runs": max(1, runs - day * 2 - i), "blocked": 0,
                        "first_seen": t(days=day, hours=9), "last_seen": t(days=day, hours=1)})
    return {"v": 1, "observations": out}


def main():
    fleet = json.load(open(os.path.join(LAB, "fleet.json"), encoding="utf-8"))
    # Agents that can train list `app_control_train` in the mdm section's capabilities; the seeded
    # devices get it added to what lab-docs-seed.py reported.
    for host in ["FIN-LT-014", "ENG-WS-022", "SALES-LT-031", "HR-DT-008", "LOBBY-KIOSK-01", "eng-build-03", "eng-lt-07", "web-rocky-01"]:
        if host not in fleet:
            continue
        inv = req("GET", f"{API}/devices/{fleet[host]['id']}/inventory", None, TOKEN) or {}
        mdm = ((inv.get("sections") or {}).get("mdm") or {}).get("data") or {}
        mdm["capabilities"] = sorted(set(mdm.get("capabilities", [])) | {"app_control_train"})
        req("POST", DEV + "/inventory", {"observed_at": t(), "sections": {"mdm": mdm}}, fleet[host]["credential"])
    for n, host in enumerate(["FIN-LT-014", "ENG-WS-022", "SALES-LT-031", "HR-DT-008"]):
        if host in fleet:
            req("POST", DEV + "/app-control/observations", observations(WINDOWS, n), fleet[host]["credential"])
            print("observations", host)
    for n, host in enumerate(["eng-build-03", "eng-lt-07", "web-rocky-01"]):
        if host in fleet:
            req("POST", DEV + "/app-control/observations", observations(LINUX, n), fleet[host]["credential"])
            print("observations", host)

    tor = win(r"C:\Users\chloe.ng\Downloads\TorBrowser\Browser\firefox.exe", "Tor Browser", "The Tor Project", "15.0.2", signed=False)
    tor["user_writable"] = True
    games = win(r"C:\Program Files (x86)\Steam\steam.exe", "Steam", "Valve Corp.", "1764194337")
    putty = win(r"C:\Users\ben.lim\Downloads\putty.exe", "PuTTY", "Simon Tatham", "0.83")
    putty["user_writable"] = True
    events = {
        "SALES-LT-031": {"v": 1, "events": [
            {"id": str(uuid.uuid4()), "at": t(hours=3), "kind": "blocked", "program": tor, "reason": {"kind": "not_listed"},
             "count": 2, "mode": "enforce", "user": "chloe.ng", "mechanism": "wdac"},
            {"id": str(uuid.uuid4()), "at": t(days=1, hours=2), "kind": "blocked", "program": games,
             "reason": {"kind": "blocked", "entry": "Steam"}, "count": 1, "mode": "enforce", "user": "chloe.ng", "mechanism": "wdac"},
        ], "requests": [
            {"id": str(uuid.uuid4()), "at": t(hours=2), "program": tor, "reason": "Need it for a customer's onion site test", "minutes": 60, "user": "chloe.ng"},
        ]},
        "ENG-WS-022": {"v": 1, "events": [
            {"id": str(uuid.uuid4()), "at": t(hours=5), "kind": "would_block", "program": putty, "reason": {"kind": "not_listed"},
             "count": 4, "mode": "audit", "user": "ben.lim", "mechanism": "wdac"},
        ], "requests": [
            {"id": str(uuid.uuid4()), "at": t(hours=1), "program": putty, "reason": "SSH to the lab switches", "minutes": 480, "user": "ben.lim"},
        ]},
    }
    for host, batch in events.items():
        if host in fleet:
            req("POST", DEV + "/app-control/events", batch, fleet[host]["credential"])
            print("events", host)

    if "eng-lt-07" in fleet:
        r = req("POST", f"{API}/devices/{fleet['eng-lt-07']['id']}/app-control/training",
                {"minutes": 7 * 24 * 60, "note": "New starter's laptop: learn what Farah uses"}, TOKEN)
        print("training", "started" if r else "not started")


if __name__ == "__main__":
    sys.exit(main())
