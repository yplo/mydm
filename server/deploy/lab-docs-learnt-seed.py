#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: made-up install traces for the picture of "Versions learned from install traces".

Run against the test server of `STAGING=1 sh server/deploy/lab-appctl-run.sh up` (never another
one: it changes first-seen dates in that server's database). Six fictional Windows PCs report three
catalog apps as the agents would (contract §24): Firefox updated itself and is learnt and in policy,
Notepad++ has another signer and is held, WinMerge is still learning. Prints the list's ID:
    python server/deploy/lab-docs-learnt-seed.py
LAB (folder with admin.txt), API, DEVICE_API and DB (that server's database) name another lab.
"""
import hashlib
import json
import os
import subprocess
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TOKEN = open(os.path.join(os.environ.get("LAB") or os.path.join(ROOT, ".lab-appctl"), "admin.txt")).read().strip()
API = os.environ.get("API", "http://127.0.0.1:18780/api/v1")
DEV = os.environ.get("DEVICE_API", "http://127.0.0.1:18781/device/v1")
DB = os.environ.get("DB", "mdm_appctl_lab")


def req(method, url, body=None, bearer=None):
    h = {"Content-Type": "application/json"}
    if bearer:
        h["Authorization"] = f"Bearer {bearer}"
    r = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(), method=method, headers=h)
    try:
        return json.loads(urllib.request.urlopen(r, timeout=60).read() or b"{}")
    except urllib.error.HTTPError as e:
        raise SystemExit(f"{method} {url}: {e.code} {e.read()[:400]!r}")


def adm(method, path, body=None):
    return req(method, API + path, body, TOKEN)


def sql(q):
    subprocess.run(["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--", "podman", "exec", "-i", os.environ.get("MYDM_DB_CONTAINER", "mydm-docs-db"),
                    "psql", "-q", "-U", "mdm", "-d", DB, "-v", "ON_ERROR_STOP=1"], input=q.encode(), check=True)


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


APPS = {
    "firefox": ("Mozilla.Firefox", "Mozilla Firefox", "Mozilla Corporation", r"C:\Program Files\Mozilla Firefox", ["firefox.exe", "updater.exe", "plugin-container.exe"]),
    "npp": ("Notepad++.Notepad++", "Notepad++", "Notepad++", r"C:\Program Files\Notepad++", ["notepad++.exe", r"updater\GUP.exe"]),
    "winmerge": ("WinMerge.WinMerge", "WinMerge", "WinMerge", r"C:\Program Files\WinMerge", ["WinMergeU.exe"]),
}
feed = adm("POST", "/app-feeds", {"name": "winget", "kind": "winget_github", "url": "https://github.com/microsoft/winget-pkgs", "enabled": False})["id"]
group = adm("POST", "/device-groups", {"name": "Office PCs"})["id"]
lst = adm("POST", "/app-lists", {"name": "Office PCs", "platform": "windows", "kind": "allow"})["id"]
ids = {}
for key, (package, name, *_rest) in APPS.items():
    s = adm("POST", "/app-updates/sources", {"feed_id": feed, "package_id": package, "name": name, "approval": "manual"})
    ids[key] = s["app_id"]
    pkg = sha(key)
    sql(f"""INSERT INTO content_blobs (tenant_id, sha256, size, media_type, created_by)
              SELECT tenant_id, '{pkg}', 1, 'application/octet-stream', 'lab' FROM app_sources WHERE id = '{s["id"]}';
            INSERT INTO app_upstream_versions (tenant_id, source_id, version, status, sha256, approved_by, approved_at)
              SELECT tenant_id, id, 'lab', 'approved', '{pkg}', 'lab', now() FROM app_sources WHERE id = '{s["id"]}';""")
adm("POST", f"/app-lists/{lst}/publish", {})
policy = adm("POST", "/policies", {"name": "Office app control"})["id"]
adm("POST", f"/policies/{policy}/versions", {"settings": [{"type": "desktop.app_control@1", "value": {"mode": "audit", "lists": [{"id": lst}]}}]})
adm("PUT", f"/device-groups/{group}/policies", {"assignments": [{"policy_id": policy, "version": 1, "priority": 10}]})
adm("POST", f"/app-lists/{lst}/rules", {"kind": "trace", "update_policies": True})
pcs = []
for n in range(1, 7):
    token = adm("POST", "/enrollment-tokens", {"platform": "windows", "device_group_id": group})["token"]
    pcs.append(req("POST", DEV + "/enroll", {"token": token, "platform": "windows", "serial": f"LAB-LEARN-{n}", "hostname": f"OFFICE-{n:02}"})["device_credential"])


def trace(key, version, mdm, signer=None):
    _, name, usual, folder, files = APPS[key]
    t = {"app_key": "win:" + name, "name": name, "version": version, "channel": "mdm" if mdm else "user_installer",
         "app_signer": {"by": signer or usual},
         "programs": [{"path": f"{folder}\\{f}", "sha256": sha(f + version)} for f in files]}
    if mdm:
        t |= {"app_id": ids[key], "installer": {"sha256": sha(key)}}
    return t


def catalog_icon(name):
    """The icon the catalog has for this app, from the sample apps' feeds; None when it only has a stand-in."""
    for a in adm("GET", "/apps?limit=500"):
        if a["icon_sha256"] and a["name"] in name:
            with urllib.request.urlopen(urllib.request.Request(f"{API}/apps/{a['id']}/icon?px=64", headers={"Authorization": "Bearer " + TOKEN})) as r:
                data = r.read()
            return data if data.startswith(b"\x89PNG") else None


ICONS = {name: catalog_icon(name) for _, name, *_rest in APPS.values()}
SEND = {hashlib.sha256(png).hexdigest(): png for png in ICONS.values() if png}


def report(rows):
    """rows: (trace, number of PCs); a PC has the first version listed for it."""
    for i, cred in enumerate(pcs):
        mine = list({t["app_key"]: t for t, count in reversed(rows) if i < count}.values())
        apps = [{"app_key": t["app_key"], "name": t["name"], "version": t["version"]}
                | ({"icon": hashlib.sha256(ICONS[t["name"]]).hexdigest()} if ICONS[t["name"]] else {}) for t in mine]
        req("POST", DEV + "/inventory", {"sections": {"apps": apps, "app_provenance": {"apps": mine}}}, cred)
        for digest in req("GET", DEV + "/app-icons", None, cred)["icons_wanted"]:  # asked of one PC each, as of agents
            if digest in SEND:
                urllib.request.urlopen(urllib.request.Request(f"{DEV}/app-icons/{digest}", data=SEND[digest], method="PUT",
                                                              headers={"Authorization": "Bearer " + cred, "Content-Type": "image/png"}))


def learn(older=True):
    adm("POST", f"/app-lists/{lst}/auto-approve", {})
    if older:
        sql("""UPDATE app_list_learnt SET programs = (SELECT jsonb_agg(p || jsonb_build_object('first_seen',
                 now() - interval '4 days')) FROM jsonb_array_elements(programs) p) WHERE jsonb_array_length(programs) > 0;""")
        adm("POST", f"/app-lists/{lst}/auto-approve", {})


report([(trace("firefox", "145.0", True), 6), (trace("npp", "8.8.8", True), 6), (trace("winmerge", "2.16.50", True), 6)])
learn()
report([(trace("firefox", "145.0.2", False), 6), (trace("npp", "8.9", False, "Example Software Ltd"), 5), (trace("winmerge", "2.16.50", True), 6)])
learn()
report([(trace("firefox", "145.0.2", False), 6), (trace("npp", "8.9", False, "Example Software Ltd"), 5), (trace("winmerge", "2.16.52", False), 3),
        (trace("winmerge", "2.16.50", True), 6)])
learn(older=False)
print(lst)
