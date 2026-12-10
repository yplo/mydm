# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab: load the network-boot test server (lab-netboot-run.sh) with what a PXE test needs.

Idempotent. Uploads the Linux agent .deb as the current desktop release (and an agent MSI when
given), the lab test app, a device group with a policy (test app + rotated admin password for the
profile's admin account), boot images from ISOs, and one boot profile per image.

  python server/deploy/lab-netboot-setup.py --deb <agent.deb> --app <mydm-lab-app.deb> \
      --iso ubuntu=<ubuntu-live-server.iso> [--iso windows=<Win11.iso>] [--msi <agent.msi>]

Bazzite (docs/NETBOOT.md "Bazzite and other bootc images"): the static agent and a Fedora
netinstall ISO, whose profile installs a container image:

  python server/deploy/lab-netboot-setup.py --static agent/dist/mydm-agent-<v>-x86_64 \
      --iso fedora=<Fedora-Everything-netinst-x86_64-45.iso> --bootc ghcr.io/ublue-os/bazzite:stable
"""
import argparse
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request

API = os.environ.get("API", "http://192.168.243.10:18280/api/v1")
LAB = os.environ.get("LAB") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "mydm-lab", "netboot")
TOKEN = open(os.path.join(LAB, "admin.txt")).read().strip()


def call(method, path, body=None, raw=None, headers=None):
    h = {"Authorization": "Bearer " + TOKEN, "Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    if raw is not None:
        data = raw
    h.update(headers or {})
    req = urllib.request.Request(API + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=3600) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {path}: HTTP {e.code} {e.read().decode(errors='replace')}")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(8 << 20), b""):
            h.update(b)
    return h.hexdigest()


def upload_content(path, media):
    """Upload a large file once (skipped when the store already has it)."""
    digest = sha256(path)
    have = {b["sha256"] for b in call("GET", "/content")}
    if digest in have:
        return digest
    size = os.path.getsize(path)
    print(f"uploading {os.path.basename(path)} ({size >> 20} MB)")
    with open(path, "rb") as f:
        call("POST", "/content", raw=f, headers={
            "Content-Type": media, "Content-Length": str(size),
            "X-Filename": os.path.basename(path), "X-Content-SHA256": digest})
    return digest


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--deb")
    ap.add_argument("--static", help="static agent binary (image-based Linux such as Bazzite)")
    ap.add_argument("--app")
    ap.add_argument("--bootc", help="container image for fedora profiles, e.g. ghcr.io/ublue-os/bazzite:stable")
    ap.add_argument("--msi")
    ap.add_argument("--version", default="0.3.0")
    ap.add_argument("--iso", action="append", default=[], help="family=path")
    a = ap.parse_args()

    releases = call("GET", "/agent-releases") or []
    have = json.dumps(releases)
    for path, pkg in [(a.deb, "deb"), (a.static, "static"), (a.msi, "msi")]:
        if path and sha256(path) not in have:
            with open(path, "rb") as f:
                call("POST", f"/agent-releases/desktop?package={pkg}&arch=x86_64&version={a.version}",
                     raw=f.read(), headers={"Content-Type": "application/octet-stream",
                                            "X-Filename": os.path.basename(path)})
            print(f"agent {pkg} release registered")

    app_value = None
    if a.app:
        with open(a.app, "rb") as f:
            app = call("POST", "/apps/desktop", raw=f.read(), headers={
                "Content-Type": "application/octet-stream", "X-Filename": os.path.basename(a.app)})
        app_value = app["setting"]
        app_value["uninstall_on_removal"] = True

    groups = call("GET", "/device-groups")
    gid = next((g["id"] for g in groups if g["name"] == "PXE lab"), None) or \
        call("POST", "/device-groups", {"name": "PXE lab"})["id"]
    pols = call("GET", "/policies")
    pid = next((p["id"] for p in pols if p["name"] == "PXE lab baseline"), None) or \
        call("POST", "/policies", {"name": "PXE lab baseline"})["id"]
    settings = [
        {"type": "desktop.credential_rotation@1", "value": {"account": "labadmin", "length": 24}},
        {"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 60}},
    ]
    if app_value:
        settings.insert(0, {"type": "desktop.applications@1", "id": "lab-app", "value": app_value})
    ver = call("POST", f"/policies/{pid}/versions", {"settings": settings})["version"]
    call("PUT", f"/device-groups/{gid}/policies",
         {"assignments": [{"policy_id": pid, "version": ver, "priority": 10}]})
    print(f"group PXE lab: policy v{ver}")

    key = open(os.path.expanduser("~/.ssh/id_ed25519.pub")).read().strip() \
        if os.path.exists(os.path.expanduser("~/.ssh/id_ed25519.pub")) else None
    lab_key = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "mydm", ".lab", "vm_ed25519.pub")
    images = call("GET", "/boot/images")
    profiles = call("GET", "/boot/profiles")
    for spec in a.iso:
        fam, path = spec.split("=", 1)
        digest = upload_content(path, "application/x-iso9660-image")
        img = next((i for i in images if i["sha256"] == digest and not i.get("retired_at")), None) or \
            call("POST", "/boot/images", {"name": os.path.basename(path), "os_family": fam, "sha256": digest})
        name = f"PXE lab {fam}"
        settings = {"hostname": "pxe-{serial}", "timezone": "Asia/Singapore",
                    "windows_timezone": "Singapore Standard Time",
                    "accounts": [{"name": "labadmin", "full_name": "Lab Admin", "admin": True},
                                 {"name": "alice", "full_name": "Alice Example"}],
                    "ssh_server": True}
        if fam == "fedora":
            settings["bootc_image"] = a.bootc or "ghcr.io/ublue-os/bazzite:stable"
        for k in (os.environ.get("SSH_KEY"), key):
            if k:
                settings["ssh_keys"] = [k]
                break
        cert = os.environ.get("WIN_CERT")  # lab code-signing certificate (DER or PEM) the MSI is signed with
        if fam == "windows" and cert:
            import base64
            raw = open(cert, "rb").read()
            if raw.startswith(b"-----"):
                raw = base64.b64decode(b"".join(l for l in raw.splitlines() if not l.startswith(b"-----")))
            settings["windows_trusted_certs"] = [base64.b64encode(raw).decode()]
        body = {"name": name, "image_id": img["id"], "device_group_id": gid, "settings": settings}
        p = next((p for p in profiles if p["name"] == name and not p.get("retired_at")), None)
        p = call("PUT", f"/boot/profiles/{p['id']}", body) if p else call("POST", "/boot/profiles", body)
        print(f"profile {name}: {p['id']} (image {img['id']})")


if __name__ == "__main__":
    main()
