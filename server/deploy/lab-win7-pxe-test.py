# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: a network-boot install of Windows 7 or 8.1 that ends enrolled, and the MyDM sign-in
tile on it (docs/design/windows-7-8-and-8-1-agent.md), against the network-boot test server of
lab-netboot-run.sh. `--target 7` (default; VM mdm-pxe-win7, MAC 00:50:56:3a:10:02) or `--target
8.1` (VM mdm-pxe-win81, MAC 00:50:56:3a:10:01; prerequisites KB2919442, KB2919355 and WMF 5.1,
and Microsoft's generic setup key for 8.1 Pro, which installs without activating).

    python server/deploy/lab-win7-pxe-test.py setup --msi <signed win7 MSI> --iso <Win7 SP1 x64 ISO> \
        --prereqs <folder with the four update files> --cert <lab code-signing .cer>
    python server/deploy/lab-win7-pxe-test.py watch      # after starting the PXE VM

`setup` uploads the win7 agent MSI (variant win7), the prerequisite updates and the ISO, checks the
server read the image as Windows 6.1, makes a group with a policy (registry value, rotated admin
password, the sign-in tile) and a boot profile with `windows_prereqs`, and registers the PXE VM's
MAC (00:50:56:3a:10:02, lab-pxe-dhcp.ps1) for it. `watch` follows the install session's events
until it ends, then checks the device enrolled with the win7 agent and its settings applied.
Prints PASS / FAIL and a total.
"""
import argparse
import json
import os
import sys
import time
import urllib.request

API = os.environ.get("API", "http://192.168.243.10:18280/api/v1")
LAB = os.environ.get("LAB") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "mydm-lab", "netboot")
TARGETS = {
    "7": {"label": "Windows 7", "mac": "00:50:56:3a:10:02", "host": "pxe-win7", "version": "6.1.",
          "build": 7601, "edition": "Windows 7 ULTIMATE", "key": "",
          "prereqs": ["windows6.1-kb4490628-x64.msu", "windows6.1-kb4474419-v3-x64.msu",
                      "ndp48-x86-x64-allos-enu.exe", "Win7AndW2K8R2-KB3191566-x64.msu"]},
    "8.1": {"label": "Windows 8.1", "mac": "00:50:56:3a:10:01", "host": "pxe-win81", "version": "6.3.",
            "build": 9600, "edition": "Windows 8.1 Pro", "key": "GCRJD-8NW9H-F2CDX-CCM8D-9D6T9",
            "prereqs": ["Windows8.1-KB2919442-x64.msu", "Windows8.1-KB2919355-x64.msu",
                        "Win8.1AndW2K12R2-KB3191564-x64.msu"]},
}
TOKEN = open(os.path.join(LAB, "admin.txt")).read().strip()
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
netboot = __import__("lab-netboot-setup")
netboot.API, netboot.LAB, netboot.TOKEN = API, LAB, TOKEN
call = netboot.call
passed = failed = 0


def ok(cond, what, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what, flush=True)
    else:
        failed += 1
        print("FAIL:", what, ("| " + str(detail)[:800]) if detail else "", flush=True)


def setup(a):
    T = TARGETS[a.target]
    MAC, NAME = T["mac"], "PXE " + T["label"]
    with open(a.msi, "rb") as f:
        rel = call("POST", "/agent-releases/desktop?variant=win7", raw=f.read(),
                   headers={"Content-Type": "application/octet-stream", "X-Filename": os.path.basename(a.msi)})
    ok(rel.get("flavour") == "msi-win7_x86_64", "win7 agent MSI registered as msi-win7_x86_64", rel)
    prereqs = []
    for name in T["prereqs"]:
        prereqs.append({"name": name, "sha256": netboot.upload_content(os.path.join(a.prereqs, name),
                                                                         "application/octet-stream")})
    iso_sha = netboot.upload_content(a.iso, "application/x-iso9660-image")
    img = next((i for i in call("GET", "/boot/images") if i["sha256"] == iso_sha and not i.get("retired_at")), None) \
        or call("POST", "/boot/images", {"name": os.path.basename(a.iso), "os_family": "windows", "sha256": iso_sha})
    ok((img.get("version") or "").startswith(T["version"]), "the server read the ISO as Windows " + T["version"].rstrip("."), img)

    groups = call("GET", "/device-groups")
    gid = next((g["id"] for g in groups if g["name"] == NAME), None) or \
        call("POST", "/device-groups", {"name": NAME})["id"]
    pols = call("GET", "/policies")
    pid = next((p["id"] for p in pols if p["name"] == NAME), None) or \
        call("POST", "/policies", {"name": NAME})["id"]
    ver = call("POST", f"/policies/{pid}/versions", {"settings": [
        {"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 60}},
        {"type": "windows.registry@1", "value": {"values": [
            {"key": "HKLM\\SOFTWARE\\MyDMLab", "name": "Pxe", "type": "dword", "data": 7}]}},
        {"type": "desktop.credential_rotation@1", "value": {"account": "labadmin", "length": 24}},
        {"type": "desktop.user_signin@1", "value": {"enabled": True, "who": "any_user"}},
    ]})["version"]
    call("PUT", f"/device-groups/{gid}/policies", {"assignments": [{"policy_id": pid, "version": ver, "priority": 10}]})
    import base64
    cert = open(a.cert, "rb").read()
    settings = {"hostname": T["host"], "windows_timezone": "Singapore Standard Time",
                "windows_edition": T["edition"], "windows_product_key": T["key"],
                "accounts": [{"name": "labadmin", "full_name": "Lab Admin", "admin": True}],
                "windows_trusted_certs": [base64.b64encode(cert).decode()],
                "windows_prereqs": prereqs}
    body = {"name": NAME, "image_id": img["id"], "device_group_id": gid, "settings": settings}
    p = next((p for p in call("GET", "/boot/profiles") if p["name"] == NAME and not p.get("retired_at")), None)
    p = call("PUT", f"/boot/profiles/{p['id']}", body) if p else call("POST", "/boot/profiles", body)
    ok(p.get("id"), "boot profile with windows_prereqs saved", p)
    hosts = call("GET", "/boot/hosts")
    h = next((h for h in hosts if MAC in json.dumps(h).lower()), None)
    hb = {"macs": [MAC], "profile_id": p["id"], "hostname": T["host"]}
    h = call("PUT", f"/boot/hosts/{h['id']}", hb) if h else call("POST", "/boot/hosts", hb)
    ok(h.get("id"), "PXE VM's MAC registered for the profile", h)


def watch(a):
    T = TARGETS[a.target]
    seen, end, sess = set(), time.time() + a.minutes * 60, None
    # Only sessions this run starts (earlier attempts stay in the list).
    since = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - 120))
    while time.time() < end:
        for s in call("GET", "/boot/sessions") or []:
            if T["host"] in json.dumps(s) and s.get("created_at", "") >= since:
                sess = call("GET", f"/boot/sessions/{s['id']}")
                break
        for e in (sess or {}).get("events", []):
            k = (e.get("at"), e.get("kind"), e.get("message"))
            if k not in seen:
                seen.add(k)
                print(f"  {e.get('at', '')[11:19]} {e.get('kind')}: {e.get('message')}", flush=True)
        kinds = {e.get("kind") for e in (sess or {}).get("events", [])}
        if "enrolled" in kinds or "failed" in kinds:
            break
        time.sleep(30)
    kinds = {e.get("kind") for e in (sess or {}).get("events", [])}
    ok("installed" in kinds, "Windows PE applied " + T["label"])
    ok("enrolled" in kinds, "first boot installed the prerequisites and enrolled", sess)
    dev = None
    for _ in range(20):
        dev = next((d for d in call("GET", "/devices?hide_retired=true")["items"] if d.get("hostname", "").lower().startswith(T["host"])), None)
        if dev:
            break
        time.sleep(15)
    ok(dev is not None, "the device is in the console", dev)
    if not dev:
        return
    rep = {}
    for _ in range(20):
        r = call("GET", f"/devices/{dev['id']}/reports?limit=1") or []
        rep = {x["type"]: x for x in (r[0]["settings"] if r else [])}
        if len(rep) >= 4:
            break
        time.sleep(30)
    for t, x in sorted(rep.items()):
        print(f"  {t}: {x.get('state')} {x.get('detail') or ''}", flush=True)
    good = ("applied", "compliant")
    ok((rep.get("windows.registry@1") or {}).get("state") in good, "registry setting applied")
    ok((rep.get("desktop.user_signin@1") or {}).get("state") in good, "sign-in tile registered (desktop.user_signin@1)",
       rep.get("desktop.user_signin@1"))
    inv = (call("GET", f"/devices/{dev['id']}/inventory")["sections"].get("mdm") or {}).get("data") or {}
    ok(inv.get("os_build") == T["build"] and "desktop.user_signin@1" in inv.get("setting_types", []),
       "win7 agent reports build %d and lists the sign-in tile" % T["build"], inv)
    cred = call("GET", f"/devices/{dev['id']}/credentials")
    ok(any(v["account"] == "labadmin" and v["status"] == "applied" for v in cred.get("versions", [])),
       "labadmin password rotated and escrowed", cred)


ap = argparse.ArgumentParser()
ap.add_argument("--target", choices=sorted(TARGETS), default="7")
sub = ap.add_subparsers(dest="cmd", required=True)
s = sub.add_parser("setup")
s.add_argument("--msi", required=True)
s.add_argument("--iso", required=True)
s.add_argument("--prereqs", required=True)
s.add_argument("--cert", required=True)
w = sub.add_parser("watch")
w.add_argument("--minutes", type=int, default=120)
a = ap.parse_args()
setup(a) if a.cmd == "setup" else watch(a)
print(f"\n{passed} passed, {failed} failed", flush=True)
sys.exit(1 if failed else 0)
