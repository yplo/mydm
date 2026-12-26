#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: this Windows PC's own Administrative Templates (en-US), and a policy that uses two.

For the pictures of Admin Templates. Microsoft's files are only sent to the lab server, never
committed. Run on Windows after lab-docs-seed.py:
    LAB=<folder> API=… python server/deploy/lab-docs-admx-seed.py
"""
import glob
import json
import os
import urllib.error
import urllib.parse
import urllib.request

API = os.environ.get("API", "http://127.0.0.1:24940/api/v1")
TOKEN = open(os.path.join(os.environ["LAB"], "admin.txt")).read().strip()
FOLDER = os.path.join(os.environ["SystemRoot"], "PolicyDefinitions")


def adm(method, path, body=None):
    r = urllib.request.Request(API + path, data=None if body is None else json.dumps(body).encode(), method=method,
                               headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
    try:
        return json.loads(urllib.request.urlopen(r, timeout=60).read() or b"{}")
    except urllib.error.HTTPError as e:
        print(method, path, e.code, e.read()[:200])
        return {}


def text(path):
    raw = open(path, "rb").read()
    return raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8-sig")


done = 0
for admx in sorted(glob.glob(os.path.join(FOLDER, "*.admx"))):
    name = os.path.basename(admx)
    adml = os.path.join(FOLDER, "en-US", name[:-5] + ".adml")
    if os.path.isfile(adml):
        done += bool(adm("PUT", "/admx/" + urllib.parse.quote(name), {"admx": text(admx), "adml": {"en-US": text(adml)}}))
print(done, "templates imported")

NS = "Microsoft.Policies.ControlPanelDisplay:CPL_Personalization_"
p = adm("POST", "/policies", {"name": "Windows baseline", "description": "Lock screen and screen saver for office PCs."})
if p:
    adm("POST", f"/policies/{p['id']}/versions", {"settings": [{"type": "windows.admin_templates@1", "value": {"policies": [
        {"id": NS + "NoLockScreenCamera", "class": "machine", "state": "enabled", "values": []},
        {"id": NS + "ScreenSaverTimeOut", "class": "user", "state": "enabled", "elements": {"ScreenSaverTimeOutFreqSpin": 600}, "values": []},
    ]}}]})
