# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: a branch-site edge end to end (docs/design/network-edge-and-staging-sites.md,
phase 1), against the branch test server of lab-edge-run.sh.

    python server/deploy/lab-edge-test.py <static linux agent binary>

Makes a group, a site serving it and an edge, publishes a policy naming a picture, and starts the
real mdm-edge of `lab.sh build edge` in a container (LAN 127.0.0.1:18882), which reaches the server only through lab-tcp-forward.py
(127.0.0.1:18885, the "WAN"). An Alpine container (podman, the device) runs the agent and reaches
the server and the edge through SSH reverse tunnels. It checks that the edge joins and prefetches
the picture; that the device gets it from the edge even when the server no longer has it; that
the edge keeps serving it with the WAN cut; and that when the edge's copy is corrupted, the device
falls back to the server, reports the mismatch, and the edge is revoked. Prints PASS / FAIL lines
and a total, and always stops the edge, the forwarder and the container.
"""
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-edge")
API = "http://127.0.0.1:18860"
EDGE = "http://127.0.0.1:18882"
NAME = "mydm-edge-lab"
DIR = "/var/lib/mdm-edge-lab"
BIN = "/usr/local/bin/mdm-agent"

agent = sys.argv[1]
RUST, EDGE_CT, WAN_CT = "docker.io/library/rust:1-bookworm", "mydm-lab-edge-box", "mydm-lab-edge-wan"
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
SSH = ["ssh", "-i", KEY, "-p", "2224", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
       "-o", "LogLevel=ERROR", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "root@127.0.0.1"]
A = f"{BIN} --dir {DIR}"
passed = failed = 0
ENV = dict(os.environ, MSYS_NO_PATHCONV="1")


def ok(cond, what):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what, flush=True)
    else:
        failed += 1
        print("FAIL:", what, flush=True)


def podman(*args, check=True):
    r = subprocess.run(["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--exec", "podman", *args],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", env=ENV, check=check)
    return (r.stdout + (r.stderr if args[0] == "logs" else "")).strip()


def in_wsl(path):
    path = os.path.abspath(path).replace("\\", "/")
    return "/mnt/" + path[0].lower() + path[2:]


def dev(cmd, timeout=600):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
    return (r.stdout.strip() or r.stderr.strip())


def api(path, body=None, method=None, raw=None, name=None):
    headers = {"Authorization": f"Bearer {admin}"}
    data = None
    if raw is not None:
        data = raw
        headers["Content-Type"] = "application/octet-stream"
        headers["x-filename"] = name or "file"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if data is not None else "GET"),
                                 data=data, headers=headers)
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


def get(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return json.loads(r.read())
    except Exception:  # noqa: BLE001
        return None


def wait(what, check, minutes=3, every=3):
    end = time.time() + minutes * 60
    while time.time() < end:
        if check():
            return True
        time.sleep(every)
    print("   timed out waiting for", what, flush=True)
    return False


def edge_row():
    sites = api("/sites")["items"]
    for s in sites:
        for e in s["edges"]:
            if e["name"] == "lab-edge":
                return e
    return {}


def blob_path(root, sha):
    return os.path.join(root, "sha256", sha[:2], sha[2:4], sha)


def start_wan():
    podman("rm", "-f", WAN_CT, check=False)
    podman("run", "-d", "--name", WAN_CT, "--network", "host", "-v", f"{in_wsl(HERE)}:/d:ro", RUST,
           "python3", "/d/lab-tcp-forward.py", "18885", "127.0.0.1:18861")


tunnel = None
try:
    # The site, its group and the edge; a policy naming a picture.
    group = next((g for g in api("/device-groups") if g["name"] == "edge lab"), None) or api("/device-groups", {"name": "edge lab"})
    site = api("/sites", {"name": "Branch lab", "group_ids": [group["id"]]})
    created = api(f"/sites/{site['id']}/edges", {"name": "lab-edge", "url": EDGE})
    token = created["join_token"]
    picture = b"\x89PNG\r\n\x1a\n" + os.urandom(300_000)
    up = api("/content/images", raw=picture, name="branch.png")
    sha = up["sha256"]
    pol = api("/policies", {"name": "edge lab"})
    v = api(f"/policies/{pol['id']}/versions", {"settings": [
        {"type": "desktop.branding@1", "id": "default",
         "value": {"wallpaper": {"image": {"sha256": sha, "name": "branch.png"}, "style": "fill"}}}]})
    assigned = api(f"/device-groups/{group['id']}/policies", None)["assignments"]
    items = [{"policy_id": a["policy_id"], "version": a["version"], "priority": a["priority"]} for a in assigned
             if a["policy_id"] != pol["id"]] + [{"policy_id": pol["id"], "version": v["version"], "priority": 10}]
    api(f"/device-groups/{group['id']}/policies", {"assignments": items}, "PUT")
    ok(len(assigned) >= 1, "the site's group has the managed Edges: policy")

    # The edge, behind the "WAN".
    start_wan()
    edge_dir = os.path.join(LAB, "edge")
    shutil.rmtree(edge_dir, ignore_errors=True)
    os.makedirs(edge_dir)
    with open(os.path.join(LAB, "edge.env"), "w", newline="\n") as f:  # the token stays off the command line
        f.write(f"MDM_SERVER_URL=http://127.0.0.1:18885\nMDM_EDGE_TOKEN={token}\nMDM_EDGE_DIR=/edge\n"
                "MDM_EDGE_LISTEN=127.0.0.1:18882\nMDM_EDGE_SYNC_SECS=30\nMDM_EDGE_CACHE_GB=1\n")
    podman("rm", "-f", EDGE_CT, check=False)
    podman("run", "-d", "--name", EDGE_CT, "--network", "host", "--env-file", in_wsl(os.path.join(LAB, "edge.env")),
           "-v", f"{in_wsl(edge_dir)}:/edge", "-v", "mydm-target-edge:/target:ro", "--entrypoint", "/target/debug/mdm-edge", RUST)
    ok(wait("the edge's prefetch", lambda: (get(EDGE + "/edge/status") or {}).get("missing_items") == 0
            and (get(EDGE + "/edge/status") or {}).get("items", 0) >= 1), "the edge joined and prefetched the picture")
    ok(wait("the edge's report", lambda: edge_row().get("status") == "active" and edge_row().get("report", {}).get("items", 0) >= 1),
       "the console shows the edge active with its cache")

    # The device.
    podman("rm", "-f", NAME, check=False)
    pub = open(KEY + ".pub").read().strip()
    podman("run", "-d", "--name", NAME, "-p", "127.0.0.1:2224:22", "docker.io/library/alpine:3.23", "sh", "-c",
           f"apk add -q openssh && ssh-keygen -A && mkdir -p /root/.ssh && echo '{pub}' > /root/.ssh/authorized_keys"
           " && chmod 700 /root/.ssh && chmod 600 /root/.ssh/authorized_keys && passwd -u root >/dev/null 2>&1;"
           " exec /usr/sbin/sshd -D -e -o AllowTcpForwarding=yes")
    wait("sshd in the container", lambda: dev("echo up") == "up", minutes=2, every=3)
    tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "18861:127.0.0.1:18861", "-R", "18882:127.0.0.1:18882", "root@127.0.0.1"])
    time.sleep(3)
    subprocess.run(["scp", "-q", "-P", "2224", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                    "-o", "LogLevel=ERROR", "-o", "UserKnownHostsFile=/dev/null", agent, f"root@127.0.0.1:{BIN}"], check=True)
    dev(f"chmod 0755 {BIN}")
    tok = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group["id"]})["token"]
    print("  ", dev(f"{A} enroll --server http://127.0.0.1:18861 --token {tok} --allow-http 2>&1 | tail -1"), flush=True)
    cached = f"{DIR}/content/{sha}.png"

    def device_has():
        return dev(f"sha256sum {cached} 2>/dev/null | cut -d' ' -f1") == sha

    # 1. The server no longer has the file: the device can only get it from the edge.
    server_copy = blob_path(os.path.join(LAB, "content"), sha)
    os.remove(server_copy)
    dev(f"rm -f {cached}")  # enrolling already synced once
    dev(f"{A} sync >/dev/null 2>&1")
    ok(device_has(), "the device downloaded the picture from the edge (the server no longer had it)")

    # 2. The WAN is cut: the edge keeps serving from its cache.
    podman("rm", "-f", "-t", "1", WAN_CT)
    ok(wait("the edge noticing the WAN is down", lambda: (get(EDGE + "/edge/status") or {}).get("wan_ok") is False, minutes=2),
       "the edge reports the server unreachable")
    dev(f"rm -f {cached}")
    dev(f"{A} sync >/dev/null 2>&1")
    ok(device_has(), "with the WAN cut, the device still gets the picture from the edge")

    # 3. The edge's copy is corrupted: the device falls back to the server and reports the edge,
    #    which is revoked (threshold set to 1 device for the lab).
    start_wan()
    os.makedirs(os.path.dirname(server_copy), exist_ok=True)
    open(server_copy, "wb").write(picture)
    edge_copy = blob_path(os.path.join(edge_dir, "cache"), sha)
    open(edge_copy, "wb").write(b"\x89PNG\r\n\x1a\n" + os.urandom(300_000))
    api("/settings", {"values": {"edge.revoke_after_mismatch_devices": 1}, "reason": "lab"}, "PATCH")
    time.sleep(11)  # the device service's settings cache
    dev(f"rm -f {cached}")
    out = dev(f"RUST_LOG=info {A} sync 2>&1 | grep -i 'edge' | tail -3")
    print("  ", out, flush=True)
    ok(device_has(), "with a corrupted edge copy, the device got the right file from the server")
    row = edge_row()
    ok(row.get("reports_24h", {}).get("hash_mismatch", {}).get("devices") == 1, "the device reported the mismatch")
    ok(row.get("status") == "revoked", "the edge was revoked automatically")
    # The revoked edge can't reach the server any more.
    ok(wait("the edge being shut out", lambda: "401" in podman("logs", EDGE_CT), minutes=2),
       "the revoked edge is shut out (401 on its next sync)")
finally:
    if tunnel:
        tunnel.terminate()
    podman("rm", "-f", "-t", "1", EDGE_CT, WAN_CT, check=False)
    if os.environ.get("KEEP") != "1":
        podman("rm", "-f", NAME, check=False)
    print(f"{passed} passed, {failed} failed")
