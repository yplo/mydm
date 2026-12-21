# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: download pacing per group (docs/contracts/v1.md §37.1) with ten agents.

    python server/deploy/lab-download-pacing-test.py build     # in rust:1-bookworm
    python server/deploy/lab-download-pacing-test.py
    python server/deploy/lab-download-pacing-test.py --down

The server (mdm-api 18896, mdm-device 18897, database mdm_pacing_lab) runs in one container on the
Podman machine's network, ten Debian 12 containers are the devices. Run both through
scripts/with-build-lock.ps1. A policy installs a 200 MB package on all ten while their group may
download two at a time. Checks: never more than two transfers at once, the devices that wait say so
as `pending` and never `failed`, all ten install it in the end without anyone's help; then the same
for a critical app, which doesn't wait.

Transfers are counted on the server: connections of the device API with data still to send.
Prints PASS / FAIL lines and a total; removes its containers and database at the end.
"""
import base64
import json
import os
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
LAB = os.path.join(ROOT, ".lab-setup")
API = "http://127.0.0.1:18896"
DB = "mdm_pacing_lab"
CT = "mydm-pacing"
VOL = "mydm-pacing-target"
AGENT = "/opt/mdm-agent --dir /var/lib/pacing-agent"
DEVICES = 10
LIMIT = 2
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def wsl(cmd, timeout=900, stdin=None):
    r = subprocess.run(["wsl", "-d", "podman-machine-default", "-u", "root", "-e", "sh", "-c", cmd],
                       capture_output=True, text=True, timeout=timeout, input=stdin, encoding="utf-8", errors="replace")
    return (r.stdout + r.stderr).strip()


def run(ct, cmd, timeout=900, stdin=None):
    return wsl(f"podman exec -i {ct} sh -c {shlex.quote(cmd)}", timeout, stdin if stdin is not None else "")


def wslpath(p):
    p = os.path.abspath(p).replace("\\", "/")
    return "/mnt/" + p[0].lower() + p[2:]


def build():
    print(wsl(f"nice -n 10 podman run --rm -e CARGO_BUILD_JOBS=2 -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_TARGET_DIR=/target "
              f"-v {wslpath(ROOT)}:/src -v mydm-cargo:/usr/local/cargo/registry -v {VOL}:/target "
              f"-w /src/server docker.io/library/rust:1-bookworm "
              f"sh -c 'cargo build --locked -p mdm-api -p mdm-device -p mdm-keytool -p mdm-agent --bins 2>&1 | tail -5'",
              timeout=10800))


def down():
    names = " ".join([CT] + [f"{CT}-{n}" for n in range(DEVICES)])
    wsl(f"podman rm -f -t 0 {names} >/dev/null 2>&1; podman exec mdm-db psql -U mdm -d mdm -c 'DROP DATABASE IF EXISTS {DB} WITH (FORCE)'")


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {ADMIN}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        t = r.read()
        return json.loads(t) if t else None


def sql(q):
    return wsl(f"podman exec mdm-db psql -U mdm -d {DB} -tAc {shlex.quote(q)}")


def package(name):
    """A .deb of 200 MB that can't be compressed, uploaded: its SHA-256."""
    return run(CT, f"""set -e; d=/tmp/{name}; mkdir -p $d/DEBIAN $d/opt/{name}
        head -c 200000000 /dev/urandom > $d/opt/{name}/data
        printf 'Package: {name}\\nVersion: 1.0\\nArchitecture: all\\nMaintainer: lab <lab@example.org>\\nDescription: lab\\n' > $d/DEBIAN/control
        dpkg-deb -Znone -b $d $d.deb >/dev/null
        curl -fsS -H "Authorization: Bearer $(cat /root/admin)" --data-binary @$d.deb {API}/api/v1/content | sed 's/.*"sha256":"\\([0-9a-f]*\\)".*/\\1/'""")


def app(name, sha, critical=False):
    mdm = {"sha256": sha}
    if critical:
        mdm["critical"] = True
    return {"type": "desktop.applications@1", "id": name, "value": {
        "name": name, "action": "install", "format": "deb", "package_name": name, "version": "1.0", "mdm": mdm}}


def assign(settings):
    v = api(f"/policies/{policy}/versions", {"settings": settings})
    api(f"/device-groups/{group}/policies",
        {"assignments": [{"policy_id": policy, "version": v["version"], "priority": 10}]}, "PUT")


def agents(cmd):
    wsl("; ".join(f"podman exec -d {CT}-{n} sh -c {shlex.quote(cmd)}" for n in range(DEVICES)))


def rollout(name, deadline=1500):
    """Start the agents and watch: (most transfers at once, devices that have it, seconds)."""
    agents(f"exec {AGENT} run > /var/log/agent.log 2>&1")
    most, done, start = 0, 0, time.time()
    while time.time() - start < deadline and done < DEVICES:
        # Twenty looks in four seconds, then count who has it.
        out = wsl("for i in $(seq 20); do ss -Htn state established '( sport = :18897 )' | awk '$2 > 0' | wc -l; sleep 0.2; done")
        most = max([most] + [int(x) for x in out.split() if x.isdigit()])
        done = int(wsl("; ".join(f"podman exec {CT}-{n} test -f /opt/{name}/data && echo y" for n in range(DEVICES)) + "; true").count("y"))
    time.sleep(5)  # the last report
    agents("pkill mdm-agent")
    return most, done, int(time.time() - start)


def reports(name):
    """Every state and detail the devices reported for the app."""
    return sql("SELECT DISTINCT s->>'state' || ': ' || coalesce(s->>'detail', '') FROM device_reports r, "
               f"jsonb_array_elements(r.settings) s WHERE s->>'id' = '{name}'").splitlines()


args = sys.argv[1:]
if args == ["--down"]:
    down()
    sys.exit(0)
if args == ["build"]:
    build()
    sys.exit(0)
if args:
    sys.exit(__doc__)
os.makedirs(LAB, exist_ok=True)
if not os.path.exists(os.path.join(LAB, "admin.txt")):
    with open(os.path.join(LAB, "admin.txt"), "w") as f:
        f.write(os.urandom(32).hex())
ADMIN = open(os.path.join(LAB, "admin.txt")).read().strip()
try:
    down()
    for f in ("root-1.json", "root-ca.json"):
        if os.path.exists(os.path.join(LAB, f)):
            os.remove(os.path.join(LAB, f))
    wsl(f"podman exec mdm-db psql -U mdm -d mdm -c 'CREATE DATABASE {DB} OWNER mdm'")
    gateway = wsl("podman network inspect podman -f '{{range .Subnets}}{{.Gateway}}{{end}}'")
    wsl(f"podman run -d --name {CT} --network host -v {VOL}:/target:ro -v {wslpath(ROOT)}:/src "
        "docker.io/library/debian:bookworm sleep infinity")
    run(CT, "umask 077; cat > /root/admin", stdin=ADMIN)
    run(CT, "apt-get update -q >/dev/null && apt-get install -y -q curl >/dev/null 2>&1; mkdir -p /opt/st /tmp/content; "
            "for b in mdm-api mdm-device mdm-keytool; do cp /target/debug/$b /opt/st/; done")
    kek = "kek-1:" + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    env = f"MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/{DB} MDM_KEK={kek} MDM_CONTENT_DIR=/tmp/content RUST_LOG=info"
    run(CT, f"{env} MDM_API_LISTEN=127.0.0.1:18896 MDM_ADMIN_TOKENS={ADMIN} MDM_DEFAULT_FEEDS=none MDM_APP_UPDATES_TICK_SECS=0 "
            f"MDM_PUBLIC_URL=http://{gateway}:18897 nohup /opt/st/mdm-api > /tmp/api.log 2>&1 &")
    run(CT, f"{env} MDM_DEVICE_LISTEN=0.0.0.0:18897 nohup /opt/st/mdm-device > /tmp/device.log 2>&1 &")
    up = False
    for _ in range(60):
        up = "v1" in run(CT, f"curl -fsS {API}/api/versions")
        if up:
            break
        time.sleep(2)
    ok(up, f"branch test server up (devices use {gateway})")
    print("  ", run(CT, f"cd /src && API={API} ADMIN={ADMIN} LAB=.lab-setup KEYTOOL=/opt/st/mdm-keytool sh server/deploy/lab-setup.sh 2>&1 | tail -1"))

    group = api("/device-groups", {"name": "Pacing"})["id"]
    policy = api("/policies", {"name": "Pacing"})["id"]
    api("/settings", {"values": {"devices.busy_retry_secs": 15}}, "PATCH")
    r = api(f"/device-groups/{group}/pacing", {"downloads_at_once": LIMIT}, "PUT")
    ok(api(f"/device-groups/{group}/pacing")["downloads_at_once"] == LIMIT, f"the group may download {LIMIT} at once")
    for n in range(DEVICES):
        ct = f"{CT}-{n}"
        wsl(f"podman run -d --name {ct} -v {VOL}:/target:ro docker.io/library/debian:bookworm sleep infinity", 1200)
        # The agent's HTTPS client needs CA certificates, which the bare image doesn't have.
        run(ct, "cp /target/debug/mdm-agent /opt/mdm-agent; apt-get update -q >/dev/null; "
                "DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates procps >/dev/null 2>&1")
        t = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group})["token"]
        # The token goes in a root-only file, never on the command line (AGENTS.md).
        run(ct, "umask 077; cat > /root/token", stdin=t + "\n")
        run(ct, f"{AGENT} enroll --server http://{gateway}:18897 --token-file /root/token --allow-http 2>&1; rm -f /root/token")
    n = sum(1 for d in api("/devices?hide_retired=true&limit=100")["items"] if d.get("device_group_id") == group)
    ok(n == DEVICES, f"{n} devices enrolled")

    assign([app("pacingapp", package("pacingapp"))])
    most, done, secs = rollout("pacingapp")
    ok(done == DEVICES, f"{done} of {DEVICES} devices installed it, after {secs} seconds")
    ok(0 < most <= LIMIT, f"at most {most} transfers at once")
    seen = reports("pacingapp")
    ok(any(s == "pending: waiting for its turn to download" for s in seen), f"waiting devices say so ({seen})")
    ok(not any(s.startswith("failed") for s in seen), "no device ever reported it failed")

    assign([app("pacingapp", sql("SELECT sha256 FROM content_blobs ORDER BY size DESC LIMIT 1")),
            app("criticalapp", package("criticalapp"), critical=True)])
    most, done, secs = rollout("criticalapp", 600)
    ok(done == DEVICES, f"critical app: {done} of {DEVICES} devices installed it, after {secs} seconds")
    ok(most > LIMIT, f"critical app: {most} transfers at once, nobody waited")
    seen = reports("criticalapp")
    ok(not any("turn" in s or s.startswith("failed") for s in seen), f"critical app: reported as {seen}")
finally:
    if "KEEP" not in os.environ:
        down()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
