#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: versions waiting for approval for the user guides, one app from many feeds.

Adds public feeds from the presets, tracks PuTTY in all of them and a few more apps, enrolls two
made-up Linux devices (Fedora 44, Debian 12), waits until staging has the packages, and checks what
the list by app says about them (docs/design/app-lifecycle-and-internal-app-store.md, "Approving by
app"). Safe to run again. Needs internet and a server with staging:

    python server/deploy/lab-docs-approval-seed.py
API (default http://127.0.0.1:25580/api/v1), DEVICE_API (…:25581/device/v1) and LAB (the folder with
admin.txt, default .lab-approval) can be overridden.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

LAB = os.environ.get("LAB", ".lab-approval")
API = os.environ.get("API", "http://127.0.0.1:25580/api/v1")
DEV = os.environ.get("DEVICE_API", "http://127.0.0.1:25581/device/v1")
TOKEN = open(os.path.join(LAB, "admin.txt")).read().strip()
MANUAL = {"approval": "manual", "quarantine_days": 0, "min_watch_hours": 0}
PUTTY = ["fedora-44", "fedora-44-updates", "fedora-45", "debian-12", "debian-12-security", "debian-13", "epel-9"]
WINGET = [("PuTTY.PuTTY", "PuTTY", "manual"), ("Audacity.Audacity", "Audacity", "manual"), ("WinMerge.WinMerge", "WinMerge", "manual"), ("7zip.7zip", "7-Zip", "auto")]


def req(method, url, body=None, bearer=TOKEN):
    h = {"Content-Type": "application/json"}
    if bearer:
        h["Authorization"] = "Bearer " + bearer
    r = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(), method=method, headers=h)
    try:
        with urllib.request.urlopen(r, timeout=60) as resp:
            t = resp.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        raise SystemExit(f"{method} {url}: {e.code} {e.read().decode(errors='replace')}")


def api(method, path, body=None):
    return req(method, API + path, body)


def items(path):
    d = api("GET", path)
    return d["items"] if isinstance(d, dict) else d


presets = {p["id"]: p for p in items("/app-feeds/presets")}
feeds = {f["name"]: f["id"] for f in items("/app-feeds")}
for pid in PUTTY + ["winget"]:
    p = presets[pid]
    if p["name"] not in feeds:
        feeds[p["name"]] = api("POST", "/app-feeds", {"name": p["name"], "kind": p["kind"], "url": p["url"], "options": p.get("options", {})})["id"]
        print("feed", p["name"])

have = {(s["feed_id"], s["package_id"]) for s in items("/app-updates/sources")}
wanted = [(presets[f]["name"], "putty", "PuTTY", "manual") for f in PUTTY] + [(presets["winget"]["name"], *w) for w in WINGET]
for feed, package, name, approval in wanted:
    if (feeds[feed], package) not in have:
        api("POST", "/app-updates/sources", {**MANUAL, "feed_id": feeds[feed], "package_id": package, "name": name, "approval": approval})
        print("tracked", name, "from", feed)

hosts = {d["hostname"] for d in items("/devices?limit=200")}
for host, distribution, version in [("lab-fedora-01", "fedora", "44"), ("web-debian-01", "debian", "12")]:
    if host in hosts:
        continue
    t = api("POST", "/enrollment-tokens", {"platform": "linux", "max_uses": 1, "ttl_hours": 1, "description": "docs seed"})
    os_facts = {"platform": "linux", "distribution": distribution, "os_version": version}
    req("POST", DEV + "/enroll", {
        "token": t.get("token") or t.get("secret"), "platform": "linux", "hostname": host, "serial": "DEMO-" + host.upper(),
        "os_version": version, "agent_version": "26.12.28",
        "inventory": {"observed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "sections": {"os": os_facts}},
    }, bearer=None)
    print("enrolled", host)

end = time.time() + 60 * int(os.environ.get("MINUTES", "25"))
while True:
    page = api("GET", "/app-updates/versions?status=all&by=app&limit=100")
    got = {(v["feed_name"], v["package_id"]) for v in page["items"] if v.get("format")}
    left = sorted(f"{name} from {feed}" for feed, package, name, _ in wanted if (feed, package) not in got)
    if not left or time.time() > end:
        break
    print("waiting for", len(left), flush=True)
    time.sleep(20)
if left:
    print("not there:", ", ".join(left))
    for s in items("/app-updates/sources"):
        if s.get("last_error"):
            print("  ", s["name"], s.get("feed_name"), s["last_error"])

bad = 0


def check(ok, what):
    global bad
    bad += not ok
    print("ok  " if ok else "FAIL", what)


rows = page["items"]
putty = [v for v in rows if v["group"]["name"].lower() == "putty"]
check(len({v["group"]["key"] for v in putty}) == 1, f"PuTTY is one app with {len(putty)} versions from {len({v['feed_name'] for v in putty})} feeds")
first = [v["group"]["key"] for v in rows]
check(all(first[i] == k or k not in first[: i] for i, k in enumerate(first) if i and first[i - 1] != k), "an app's versions stand together")
for v in putty:
    print("    ", v["feed_name"], v["version"], v["status"], "in use:", v["group"].get("release_in_use"), "newer:", (v["group"].get("newer") or {}).get("feed_name"))
used = {v["feed_name"]: v["group"].get("release_in_use") for v in putty}
for feed, want in [("Fedora 44", True), ("Fedora 45", False), ("Debian 13 (trixie)", False), ("winget community", None)]:
    if feed in used:
        check(used[feed] == want, f"{feed}: release in use {want}")
less = api("GET", "/app-updates/versions?status=all&by=app&limit=100&release_in_use=true")
check(less["left_out"] == sum(v["group"].get("release_in_use") is False for v in rows) and less["left_out"] + less["total"] == page["total"], f"the filter leaves out {less['left_out']} of {page['total']} versions")
sys.exit(1 if bad or left else 0)
