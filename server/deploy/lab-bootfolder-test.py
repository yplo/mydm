# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab: network installs from ISOs of a folder mounted into the server (docs/NETBOOT.md "Boot images
from a folder on the server"), through a UDP relay like the one of a NAS's Docker.

    sh server/deploy/lab.sh up bootfolder         # labs/bootfolder.env says which folder is mounted
    python server/deploy/lab-port-relay.py --listen 192.168.243.1 --to <Podman machine> \\
        udp:69:1069 tcp:19981:19981 tcp:19990:19990
    python server/deploy/lab-bootfolder-test.py agents --deb <deb> --msi <signed msi> --win7-msi <signed msi>
    python server/deploy/lab-bootfolder-test.py image ubuntu        # adds the ISO, makes group and profile
    python server/deploy/lab-bootfolder-test.py watch ubuntu        # after starting the PXE VM

Targets: ubuntu, win11, win10, win7. `image` registers the PXE VM's MAC for that profile, so the VM
installs after the menu's countdown. `watch` follows the install until the device is enrolled and
its policy applied. Prints PASS / FAIL and a total.
"""
import argparse
import base64
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.environ.get("LAB") or os.path.join(HERE, "..", "..", ".lab-bootfolder")
os.environ["LAB"] = LAB
os.environ.setdefault("API", "http://127.0.0.1:19980/api/v1")
sys.path.insert(0, HERE)
netboot = __import__("lab-netboot-setup")
call = netboot.call
KB = ["windows6.1-kb4490628-x64.msu", "windows6.1-kb4474419-v3-x64.msu",
      "ndp48-x86-x64-allos-enu.exe", "Win7AndW2K8R2-KB3191566-x64.msu"]
WIN = {"windows_timezone": "Singapore Standard Time"}
# The ISO is found by the end of its path; `version` is what the server must read from it.
TARGETS = {
    "ubuntu": {"iso": "ubuntu-24.04.4-live-server-amd64.iso", "mac": "00:50:56:3a:10:01",
               "settings": {"timezone": "Asia/Singapore", "ssh_server": True}, "platform": "linux"},
    "win11": {"iso": "Win11_25H2_EnglishInternational_x64_v2.iso", "mac": "00:50:56:3a:10:01",
              "settings": WIN, "platform": "windows", "version": "10.0.2"},
    "win10": {"iso": "en_windows_10_business_editions_version_1903_x64_dvd_37200948.iso",
              "mac": "00:50:56:3a:10:02", "settings": WIN, "platform": "windows", "version": "10.0.18362"},
    "win7": {"iso": "en_windows_7_ultimate_with_sp1_x64_dvd_618240.iso", "mac": "00:50:56:3a:10:02",
             "settings": {**WIN, "windows_edition": "Windows 7 ULTIMATE"}, "platform": "windows",
             "version": "6.1.7601", "prereqs": KB},
}
passed = failed = 0


def ok(cond, what, detail=""):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what, "" if cond or not detail else f"| {str(detail)[:800]}", flush=True)


def agents(a):
    for path, query in [(a.deb, f"package=deb&arch=x86_64&version={a.version}"), (a.msi, ""),
                        (a.win7_msi, "variant=win7")]:
        if path:
            with open(path, "rb") as f:
                r = call("POST", "/agent-releases/desktop?" + query, raw=f.read(), headers={
                    "Content-Type": "application/octet-stream", "X-Filename": os.path.basename(path)})
            ok(r.get("flavour"), f"agent release {r.get('flavour')} {r.get('version')}", r)


def image(a):
    T, NAME = TARGETS[a.target], "PXE " + a.target
    folder = call("GET", "/boot/folder")
    f = next((f for f in folder["files"] if f["path"].endswith(T["iso"])), None)
    ok(f, f"{T['iso']} is in the server's folder ({len(folder['files'])} ISOs)", folder.get("error"))
    if not f:
        return
    if (f.get("last") or {}).get("status") != "added":
        start = time.time()
        call("POST", "/boot/folder", {"path": f["path"]})
        while True:
            time.sleep(5)
            f = next(x for x in call("GET", "/boot/folder")["files"] if x["path"] == f["path"])
            if f["last"]["status"] != "downloading":
                break
        print(f"  copied in {time.time() - start:.0f} s")
    ok(f["last"]["status"] == "added", "copied, checked and added as a boot image", f["last"])
    img = next(i for i in call("GET", "/boot/images") if i["id"] == f["last"]["image_id"])
    # Windows 7 media has no EFI/BOOT loader to read the processor from: left for the admin to set.
    ok(img["arch"] in ("x86_64", None if a.target == "win7" else "x86_64") and (img.get("version") or "").startswith(T.get("version", "")),
       f"read as {img['os_family']} {img.get('version') or ''} {img['arch']}", img)

    gid = next((g["id"] for g in call("GET", "/device-groups") if g["name"] == NAME), None) or \
        call("POST", "/device-groups", {"name": NAME})["id"]
    pid = next((p["id"] for p in call("GET", "/policies") if p["name"] == NAME), None) or \
        call("POST", "/policies", {"name": NAME})["id"]
    ver = call("POST", f"/policies/{pid}/versions", {"settings": [
        {"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 60}},
        {"type": "desktop.credential_rotation@1", "value": {"account": "labadmin", "length": 24}},
    ]})["version"]
    call("PUT", f"/device-groups/{gid}/policies",
         {"assignments": [{"policy_id": pid, "version": ver, "priority": 10}]})
    settings = {**T["settings"], "hostname": "pxe-" + a.target,
                "accounts": [{"name": "labadmin", "full_name": "Lab Admin", "admin": True}]}
    if T["platform"] == "windows" and a.cert:
        settings["windows_trusted_certs"] = [base64.b64encode(open(a.cert, "rb").read()).decode()]
    if T.get("prereqs"):
        settings["windows_prereqs"] = [
            {"name": n, "sha256": netboot.upload_content(os.path.join(a.prereqs, n), "application/octet-stream")}
            for n in T["prereqs"]]
    body = {"name": NAME, "image_id": img["id"], "device_group_id": gid, "settings": settings}
    p = next((p for p in call("GET", "/boot/profiles") if p["name"] == NAME and not p.get("retired_at")), None)
    p = call("PUT", f"/boot/profiles/{p['id']}", body) if p else call("POST", "/boot/profiles", body)
    # A fresh machine each time: the VMs share MACs, and a known device would boot its disk.
    for h in call("GET", "/boot/hosts"):
        if T["mac"] in json.dumps(h).lower():
            call("DELETE", f"/boot/hosts/{h['id']}")
    h = call("POST", "/boot/hosts", {"macs": [T["mac"]], "profile_id": p["id"], "hostname": "pxe-" + a.target})
    ok(h.get("id"), f"boot profile saved, {T['mac']} registered for it", h)


def watch(a):
    T, host = TARGETS[a.target], "pxe-" + a.target
    seen, sess, end = set(), None, time.time() + a.minutes * 60
    since = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - 300))
    kinds = set()
    while time.time() < end and not kinds & {"enrolled", "failed"}:
        for s in call("GET", "/boot/sessions") or []:
            if s.get("hostname") == host and s.get("created_at", "") >= since:
                sess = call("GET", f"/boot/sessions/{s['id']}")
                break
        for e in (sess or {}).get("events", []):
            k = (e.get("at"), e.get("kind"), e.get("message"))
            if k not in seen:
                seen.add(k)
                kinds.add(e.get("kind"))
                print(f"  {(e.get('at') or '')[11:19]} {e.get('kind')}: {e.get('message')}", flush=True)
        time.sleep(15)
    ok("installed" in kinds, "the installer finished", sess)
    ok("enrolled" in kinds, "the installed system enrolled by itself", sess)
    dev = next((d for d in call("GET", "/devices?hide_retired=true")["items"]
                if (d.get("hostname") or "").lower() == host), None)
    ok(dev and dev["platform"] == T["platform"], f"device {host} is in the console", dev)
    applied = False
    for _ in range(40 if dev else 0):
        cred = call("GET", f"/devices/{dev['id']}/credentials")
        applied = any(v["account"] == "labadmin" and v["status"] == "applied" for v in cred.get("versions", []))
        if applied:
            break
        time.sleep(15)
    ok(applied, "its policy applied: the administrator's password is set and escrowed")


ap = argparse.ArgumentParser()
sub = ap.add_subparsers(dest="cmd", required=True)
s = sub.add_parser("agents")
for o in ("--deb", "--msi", "--win7-msi"):
    s.add_argument(o)
s.add_argument("--version", default="0.9.716", help="version of the .deb")
s = sub.add_parser("image")
s.add_argument("target", choices=TARGETS)
s.add_argument("--cert", help="lab code-signing certificate the MSI is signed with (DER)")
s.add_argument("--prereqs", help="folder with the updates Windows 7 needs")
s = sub.add_parser("watch")
s.add_argument("target", choices=TARGETS)
s.add_argument("--minutes", type=int, default=120)
a = ap.parse_args()
{"agents": agents, "image": image, "watch": watch}[a.cmd](a)
print(f"\n{passed} passed, {failed} failed", flush=True)
sys.exit(1 if failed else 0)
