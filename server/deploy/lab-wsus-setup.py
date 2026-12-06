# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
r"""Lab run of the built-in WSUS endpoint against a branch test server (build plan phase 14).

Server: lab-run.sh with LAB=.lab/wsus, MDM_DATABASE_URL=.../mdm_wsus, MDM_API_LISTEN=127.0.0.1:18680,
MDM_DEVICE_LISTEN=127.0.0.1:18681, then lab-setup.sh against it. The catalog and the update's files
are hard links from .lab/content into .lab/wsus/content. The VM reaches the server through
`ssh -N -R 18681:127.0.0.1:18681 lab@<vm>` (the host firewall only admits the main mdm-device).

  python server/deploy/lab-wsus-setup.py setup     content rows, group, policy v1 (windows.update_source@1)
                                                   and v2 (+ windows.updates@1 approving KB5127690), token
  python server/deploy/lab-wsus-setup.py assign N  assign policy version N to the group (0 = none)
  python server/deploy/lab-wsus-setup.py sql "..." query the test database

On the VM (29/30 Nov 2026): a second agent copy enrolls with `--dir C:\ProgramData\MDM-wsus` and
syncs v1 (Windows Update now points at the MDM), then v2 is assigned without syncing that agent again
(so it doesn't install the update itself), the update is removed with DISM, and
`lab-wsus-client.ps1 install` lets Windows Update find, download and install it from the MDM.
"""
import json, subprocess, sys, urllib.request

API = "http://127.0.0.1:18680"
LAB = r"D:\Development\mydm\.lab\wsus"
ADMIN = open(LAB + r"\admin.txt").read().strip()
CAT = "dc92a1c6285eab68d76360d4de4447e1f8b88241e196db7b9f8404a4e68e3518"
XML = "9966b91b80ec276d9681b68bd03c2f4acea0a5d0da3e408380de5ba69eaea4db"
NDP = "df471a4afb67951bb63997096995e87c91bbf1c8167424b90569af8401c283a0"
SIZES = {CAT: 690399498, XML: 10888, NDP: 96721052}


def call(method, path, body=None):
    req = urllib.request.Request(API + path, method=method, headers={"Authorization": "Bearer " + ADMIN, "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def sql(q):
    out = subprocess.run(["wsl", "-d", "podman-machine-default", "-u", "root", "--", "podman", "exec", "mdm-db", "psql", "-U", "mdm", "-d", "mdm_wsus", "-tAc", q], capture_output=True, text=True)
    return out.stdout.strip() + out.stderr.strip()


def update_source():
    return {"type": "windows.update_source@1", "id": "default", "value": {"server_url": "http://127.0.0.1:18681", "block_internet": True, "install": "download_notify", "install_hour": 3}}


def updates():
    return {"type": "windows.updates@1", "id": "default", "value": {"mdm": {"sha256": CAT, "size": SIZES[CAT]}, "defer_days": 0, "install": [
        {"update_id": "70ac95c1-9e68-467d-9f66-16b186dfb8b2", "kb": "5127690", "title": "2026-10 Cumulative Update for .NET Framework 3.5 and 4.8.1 (KB5127690)", "files": [
            {"name": "dotnetservicingcompdb_kb5127690.xml_9adfb9cab9abeef3e9e3fa2e9b110df0f32900d7.cab", "sha256": XML, "size": SIZES[XML]},
            {"name": "windows11.0-kb5127690-x64-ndp481_0da81c5bc3ca1c425f383eb8b713d4949f11a9c6.cab", "sha256": NDP, "size": SIZES[NDP]}]}]}}


step = sys.argv[1]
if step == "setup":
    for sha, size in SIZES.items():
        print(sql(f"INSERT INTO content_blobs (tenant_id, sha256, size, media_type, created_by) VALUES ('00000000-0000-0000-0000-000000000001', '{sha}', {size}, 'application/vnd.ms-cab-compressed', 'lab') ON CONFLICT DO NOTHING"))
    s, g = call("POST", "/api/v1/device-groups", {"name": "WSUS lab"})
    print(s, g)
    s, p = call("POST", "/api/v1/policies", {"name": "WSUS lab"})
    print(s, p)
    pid = p["id"]
    s, v = call("POST", f"/api/v1/policies/{pid}/versions", {"settings": [update_source()]})
    print("v1", s, v if s >= 300 else "")
    s, v = call("POST", f"/api/v1/policies/{pid}/versions", {"settings": [update_source(), updates()]})
    print("v2", s, v if s >= 300 else "")
    s, v = call("PUT", f"/api/v1/device-groups/{g['id']}/policies", {"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})
    print("assign v1", s)
    s, t = call("POST", "/api/v1/enrollment-tokens", {"platform": "windows", "device_group_id": g["id"]})
    print("token", s)
    json.dump({"group": g["id"], "policy": pid}, open(LAB + r"\ids.json", "w"))
    open(LAB + r"\token.txt", "w").write(t["token"])
elif step == "assign":
    ids = json.load(open(LAB + r"\ids.json"))
    version = int(sys.argv[2])
    body = {"assignments": [] if version == 0 else [{"policy_id": ids["policy"], "version": version, "priority": 10}]}
    print(call("PUT", f"/api/v1/device-groups/{ids['group']}/policies", body)[0])
elif step == "sql":
    print(sql(sys.argv[2]))
