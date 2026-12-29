#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: real icons for the installed apps of the made-up devices.

Run after lab-docs-seed.py, once the server's catalog has its sample apps with their icons
(docs/LAB-SETUP.md "Pictures for the guides"). Every device then reports only installed apps whose
real icon the catalog has (and MyDM's own), and sends that icon as an agent does (contract §62), so
no list of installed apps shows a stand-in. The versions are the seed's. Apps the catalog has no
icon for get it from the real packages of lab-real-apps.json (lab_real_apps.py: uploaded, not
offered; OFFLINE=1 takes them from its cache, NO_DOWNLOADS=1 leaves them out).
    LAB=<folder> API=… DEVICE_API=… python server/deploy/lab-docs-icons-seed.py
Prints the catalog's apps that have no icon yet. Needs Pillow for MyDM's own icon.
"""
import hashlib
import io
import json
import os
import re
import urllib.request

from PIL import Image

import lab_real_apps

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LAB = os.environ["LAB"]
API = os.environ.get("API", "http://127.0.0.1:24940/api/v1")
DEV = os.environ.get("DEVICE_API", "http://127.0.0.1:24941/device/v1")
TOKEN = open(os.path.join(LAB, "admin.txt")).read().strip()
FLEET = json.load(open(os.path.join(LAB, "fleet.json")))


def req(method, url, body=None, bearer=TOKEN, kind="application/json"):
    data = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
    r = urllib.request.Request(url, data=data, method=method, headers={"Authorization": "Bearer " + bearer, "Content-Type": kind})
    with urllib.request.urlopen(r, timeout=60) as a:
        return a.read(), a.headers


def get(path):
    v = json.loads(req("GET", API + path)[0])
    return v.get("items", v) if isinstance(v, dict) else v


def plain(name):
    """'Notepad++ (64-bit x64)' and 'Notepad++' are the same app here, 'VLC' and 'VLC media player' too."""
    n = re.sub(r"\(.*?\)|\b\d[\w.]*|\bmozilla\b|\bmedia player\b|\bmicrosoft\b", " ", name.lower())
    return re.sub(r"[^a-z+]+", "", n)


def small(picture):
    """As agents send it (mdm_core::app_icon): a PNG of 64 pixels."""
    out = io.BytesIO()
    Image.open(picture).convert("RGBA").resize((64, 64), Image.LANCZOS).save(out, "PNG")
    return out.getvalue()


icons, without = {}, []
for a in get("/apps?limit=500"):
    data, head = req("GET", f"{API}/apps/{a['id']}/icon?px=128")
    if not lab_real_apps.is_own_icon(head.get("ETag")) or not data.startswith(b"\x89PNG"):
        without.append(a["name"])
        continue
    icons.setdefault(plain(a["name"]), small(io.BytesIO(data)))
if os.environ.get("NO_DOWNLOADS") != "1":
    more = [a for a in lab_real_apps.load_list() if plain(a["name"]) not in icons]
    try:
        files = lab_real_apps.files(more, lab_real_apps.cache_folder(), offline=os.environ.get("OFFLINE") == "1")
        pngs = lab_real_apps.package_icons(lab_real_apps.Server(API, TOKEN), more, files)
    except lab_real_apps.Problem as e:
        raise SystemExit(f"{e}\n(NO_DOWNLOADS=1 leaves these apps out)") from None
    for a in more:
        icons[plain(a["name"])] = small(io.BytesIO(pngs[a["id"]]))
    without = [n for n in without if plain(n) not in icons]
icons["mydmagent"] = icons["mydm"] = small(os.path.join(ROOT, "ui", "assets", "mydm.ico"))

for host, d in FLEET.items():
    inv = json.loads(req("GET", f"{API}/devices/{d['id']}/inventory")[0])
    rows = (inv.get("sections") or {}).get("apps") or []
    rows = rows.get("data", rows) if isinstance(rows, dict) else rows
    kept, send = [], {}
    for r in rows:
        png = icons.get(plain(r["name"]))
        if png:
            digest = hashlib.sha256(png).hexdigest()
            send[digest] = png
            kept.append({k: v for k, v in r.items() if k != "icon"} | {"icon": digest})
    if not kept:
        continue
    req("POST", DEV + "/inventory", {"sections": {"apps": kept}}, d["credential"])
    sent = 0
    while True:  # the server names a few at a time, and takes them only from the device it asked
        asked = [x for x in json.loads(req("GET", DEV + "/app-icons", None, d["credential"])[0])["icons_wanted"] if x in send]
        if not asked:
            break
        for digest in asked:
            req("PUT", f"{DEV}/app-icons/{digest}", send.pop(digest), d["credential"], "image/png")
            sent += 1
    print(f"{host}: {len(kept)} of {len(rows)} apps, {sent} icons sent")
print("no icon yet:", ", ".join(sorted(set(without))) or "none")
