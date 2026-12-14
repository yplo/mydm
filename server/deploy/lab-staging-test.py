# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: a remote staging machine end to end with the real binaries
(docs/design/network-edge-and-staging-sites.md, "Remote staging: design (phase 2)", step g).

    python server/deploy/lab-staging-test.py build   # the binaries in rust:1-bookworm
    python server/deploy/lab-staging-test.py         # the run (needs the internet: Chocolatey)
    python server/deploy/lab-staging-test.py --down

`build` compiles into the podman volume mydm-staging-target, 4 jobs at nice 10. The run starts a
branch test server (container mydm-stg-server, host network, database mdm_staging_lab in mdm-db,
mdm-api 127.0.0.1:18898, mdm-device over TLS on 18843) and, on a podman network of its own, the
staging machine (mydm-stg) with its own PostgreSQL (mydm-stg-db). The server's database listens on
the host's loopback only, so the staging machine has no route to it. Two machines, one after the
other, each with a fresh database and state:

1. connected: paired by MDM_STAGING_SETUP_FILE, syncs over HTTPS with its certificate; an app
   tracked on the server is polled, converted and delivered with its installer;
2. air-gapped: `setup --offline`, the join request brought to the server, then bundles through a
   folder: `mydmctl staging sync` on the server's side, the machine's own timer on the other.

Prints PASS / FAIL lines and a total; removes containers, network and databases at the end.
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
LAB = os.path.join(ROOT, ".lab-staging")
API = "http://127.0.0.1:18898"
URL = "https://mydm.lab:18843"
DB = "mdm_staging_lab"
SRV, STG, SDB, NET = "mydm-stg-server", "mydm-stg", "mydm-stg-db", "mydm-stg-net"
VOL = "mydm-staging-target"
BINS = ["mdm-api", "mdm-device", "mdm-keytool", "mdm-staging", "mydmctl"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def wsl(cmd, timeout=900):
    r = subprocess.run(["wsl", "-d", "podman-machine-default", "-u", "root", "-e", "sh", "-c", cmd],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    return (r.stdout + r.stderr).strip()


def ct(name, cmd, timeout=900):
    return wsl(f"podman exec {name} sh -c {shlex.quote(cmd)}", timeout)


def wslpath(p):
    p = os.path.abspath(p).replace("\\", "/")
    return "/mnt/" + p[0].lower() + p[2:]


def build():
    cmd = (f"nice -n 10 podman run --rm -e CARGO_BUILD_JOBS=4 -e CARGO_TARGET_DIR=/target "
           f"-v {wslpath(ROOT)}:/src -v mydm-cargo:/usr/local/cargo/registry -v {VOL}:/target "
           f"-w /src/server docker.io/library/rust:1-bookworm "
           f"sh -c 'cargo build --locked -p mdm-api -p mdm-device -p mdm-keytool -p mdm-staging -p mdmctl --bins 2>&1 | tail -5'")
    print(wsl(cmd, timeout=7200))


def stop_machine():
    wsl(f"podman rm -f {STG} {SDB} >/dev/null 2>&1")


def down():
    stop_machine()
    wsl(f"podman rm -f {SRV} >/dev/null 2>&1; podman network rm {NET} >/dev/null 2>&1; "
        f"podman exec mdm-db psql -U mdm -d mdm -c 'DROP DATABASE IF EXISTS {DB} WITH (FORCE)'")


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {ADMIN}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        return {"http_error": e.code, "body": e.read().decode(errors="replace")[:300]}


def wait(what, f, seconds=300, every=5):
    end = time.time() + seconds
    while time.time() < end:
        r = f()
        if r:
            return r
        time.sleep(every)
    print("  (timed out waiting for " + what + ")", flush=True)
    return None


def save(name, value):
    with open(os.path.join(LAB, name), "w", newline="\n") as f:
        f.write(value if isinstance(value, str) else json.dumps(value))


def start_server(pin=""):
    """mdm-api and mdm-device; with the root's hash and TLS once the CAs exist."""
    ct(SRV, "pkill mdm-api; pkill mdm-device; sleep 1")
    env = (f"MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/{DB} MDM_KEK={KEK} MDM_CONTENT_DIR=/tmp/content "
           f"MDM_PUBLIC_URL={URL} RUST_LOG=info" + (f" MDM_CA_SHA256={pin}" if pin else ""))
    ct(SRV, f"mkdir -p /tmp/content && {env} MDM_API_LISTEN=127.0.0.1:18898 MDM_ADMIN_TOKENS={ADMIN} "
            f"MDM_DEFAULT_FEEDS=none nohup /opt/st/mdm-api >> /tmp/api.log 2>&1 &")
    tls = "MDM_DEVICE_TLS_LISTEN=0.0.0.0:18843 MDM_TLS_NAMES=mydm.lab" if pin else ""
    ct(SRV, f"{env} {tls} MDM_DEVICE_LISTEN=127.0.0.1:18899 nohup /opt/st/mdm-device >> /tmp/device.log 2>&1 &")
    return wait("the API", lambda: "v1" in ct(SRV, f"curl -fsS {API}/api/versions"), seconds=120)


def start_machine(env):
    """A staging machine with a new database and an empty state folder."""
    stop_machine()
    wsl(f"podman run -d --name {SDB} --network {NET} -e POSTGRES_USER=staging -e POSTGRES_PASSWORD=staging "
        f"-e POSTGRES_DB=staging docker.io/library/postgres:17")
    # The server is on the Podman machine's own network; host-gateway would be the Windows host.
    gw = wsl(f"podman network inspect {NET} --format '{{{{(index .Subnets 0).Gateway}}}}'")
    wsl(f"podman run -d --name {STG} --network {NET} --add-host mydm.lab:{gw} -v {VOL}:/target:ro "
        f"-v {wslpath(LAB)}:/lab docker.io/library/debian:bookworm-slim sleep infinity")
    ct(STG, "apt-get update -q >/dev/null && apt-get install -y -q ca-certificates procps >/dev/null 2>&1; "
            "cp /target/debug/mdm-staging /usr/local/bin/; mkdir -p /var/lib/mdm/staging /var/lib/content")
    common = (f"MDM_DATABASE_URL=postgres://staging:staging@{SDB}:5432/staging MDM_CONTENT_DIR=/var/lib/content "
              f"MDM_STAGING_TICK_SECS=10 MDM_STAGING_SYNC_SECS=30 RUST_LOG=info")
    save("staging.env", "".join(f"export {v}\n" for v in (common + " " + env).split()))


def staging(cmd):
    return ct(STG, f". /lab/staging.env; mdm-staging {cmd} 2>&1")


def run_service():
    ct(STG, ". /lab/staging.env; nohup mdm-staging > /tmp/staging.log 2>&1 &")


def status():
    out = staging("status")
    try:
        return json.loads(out[out.index("{"):])
    except ValueError:
        return {"error": out[-400:]}


def track(feed, package, name):
    r = api("/app-updates/sources", {"feed_id": feed, "package_id": package, "name": name, "approval": "manual",
                                     "quarantine_days": 0, "min_watch_hours": 0})
    ok("id" in r, f"{name} tracked on the server ({str(r)[:160]})")
    return r.get("id")


def converted(source):
    rows = (api(f"/app-updates/sources/{source}") or {}).get("versions") or []  # the list has no sha256
    return next((v for v in rows if v.get("sha256")), None)


def delivered(source, name):
    v = wait(f"{name} from staging", lambda: converted(source), seconds=600, every=10)
    ok(v is not None, f"{name} polled, converted and delivered ({v and v.get('version')}, {v and v.get('status')})")
    if v:
        h = v["sha256"]
        got = ct(SRV, f"sha256sum /tmp/content/{h[:2]}/{h} 2>/dev/null || find /tmp/content -name {h} -exec sha256sum {{}} +")
        ok(got.startswith(h), "its installer is in the server's content store, byte for byte")


def machine(mid):
    return next((m for m in api("/staging-machines")["items"] if m["id"] == mid), {})


if len(sys.argv) > 1 and sys.argv[1] == "--down":
    down()
    sys.exit(0)
if len(sys.argv) > 1 and sys.argv[1] == "build":
    build()
    sys.exit(0)
os.makedirs(LAB, exist_ok=True)
if not os.path.exists(os.path.join(LAB, "admin.txt")):
    save("admin.txt", os.urandom(32).hex())
ADMIN = open(os.path.join(LAB, "admin.txt")).read().strip()
KEK = "kek-1:" + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
try:
    down()
    for f in os.listdir(LAB):  # signing keys of an earlier run belong to another database
        if f != "admin.txt" and os.path.isfile(os.path.join(LAB, f)):
            os.remove(os.path.join(LAB, f))
    wsl(f"podman exec mdm-db psql -U mdm -d mdm -c 'CREATE DATABASE {DB} OWNER mdm'; podman network create {NET}")
    wsl(f"podman run -d --name {SRV} --network host -v {VOL}:/target:ro -v {wslpath(ROOT)}:/src "
        f"docker.io/library/debian:bookworm-slim sleep infinity")
    ct(SRV, "apt-get update -q >/dev/null && apt-get install -y -q curl procps ca-certificates >/dev/null 2>&1; mkdir -p /opt/st && "
            + " && ".join(f"cp /target/debug/{b} /opt/st/" for b in BINS))
    ok(start_server(), "branch test server up")
    print("  " + ct(SRV, f"cd /src && API={API} ADMIN={ADMIN} LAB=.lab-staging EXTRA_ROLES=staging "
                         f"KEYTOOL=/opt/st/mdm-keytool sh server/deploy/lab-setup.sh 2>&1 | tail -2"))
    pin = open(os.path.join(LAB, "ca_sha256.txt")).read().strip()
    ok(len(pin) == 64 and start_server(pin), "signing and CAs ready, device API over TLS")
    feed = api("/app-feeds", {"name": "Chocolatey", "kind": "nuget_v2", "url": "https://community.chocolatey.org/api/v2/"})["id"]
    api("/settings", {"values": {"updates.catalog_cache": False}}, "PATCH")

    print("== 1. connected over HTTPS ==")
    m = api("/staging-machines", {"name": "lab-online"})
    online = m["setup"]["staging_id"]
    ok(m["setup"].get("server_url") == URL and m["setup"].get("ca_sha256") == pin, "the setup file names the server and pins its root")
    save("setup.json", m["setup"])
    start_machine("MDM_STAGING_SETUP_FILE=/lab/setup.json")
    tcp = ct(STG, "bash -c 'for h in mydm.lab 127.0.0.1; do timeout 3 bash -c \"</dev/tcp/$h/5432\" 2>/dev/null && echo reached; done; "
                  "timeout 3 bash -c \"</dev/tcp/mydm.lab/18843\" && echo device'")
    ok(tcp == "device", f"the machine reaches the server's device address and not its database ({tcp!r})")
    run_service()
    ok(wait("pairing", lambda: status().get("certificate_until"), seconds=120), f"paired from the setup file, with a certificate ({status()})")
    ok(ct(STG, "stat -c %a /var/lib/mdm/staging/staging.json") == "600", "the state file is readable by its owner only")
    delivered(track(feed, "7zip.install", "7-Zip"), "7-Zip")
    before = status()
    time.sleep(75)
    after = status()
    ok(after.get("last_results", 0) - before.get("last_results", 0) <= 2, "nothing much is sent while nothing changes "
       f"({before.get('last_results')} -> {after.get('last_results')})")
    staging("rotate-key")
    ok(wait("the key change", lambda: (status().get("next_bundle_key") is None) and
            sorted(k["status"] for k in machine(online).get("keys", [])) == ["active", "retiring"], seconds=180),
       f"the bundle key was replaced ({[(k['kid'], k['status']) for k in machine(online).get('keys', [])]})")
    ct(STG, "pkill mdm-staging")
    api(f"/staging-machines/{online}", method="DELETE")
    out = staging("sync")
    ok("401" in out, f"revoked: the server refuses it at once ({out[-160:]})")

    print("== 2. air-gapped, through a folder ==")
    m = api("/staging-machines", {"name": "lab-airgap"})
    airgap = m["setup"]["staging_id"]
    save("setup.json", m["setup"])
    for d in ("transfer", "transfer/inbox", "transfer/outbox"):
        os.makedirs(os.path.join(LAB, d), exist_ok=True)
        for f in os.listdir(os.path.join(LAB, d)):
            if os.path.isfile(os.path.join(LAB, d, f)):
                os.remove(os.path.join(LAB, d, f))
    start_machine("MDM_STAGING_TRANSFER_DIR=/lab/transfer")
    out = staging("setup /lab/setup.json --offline --request /lab/join-request.json")
    ok(os.path.exists(os.path.join(LAB, "join-request.json")), f"join request written ({out[:120]})")
    cli = f"MYDMCTL_SERVER={API} MYDMCTL_TOKEN={ADMIN} /opt/st/mydmctl staging"
    out = ct(SRV, f"{cli} join lab-airgap /src/.lab-staging/join-request.json 2>&1")
    ok(machine(airgap).get("joined_at") or machine(airgap).get("status") == "active", f"the join request paired it ({out[-160:]})")
    ok(status().get("server_url") is None, "the machine has no server address")
    run_service()
    src = track(feed, "notepadplusplus.install", "Notepad++")

    def carry():
        ct(SRV, f"{cli} sync lab-airgap --dir /src/.lab-staging/transfer 2>&1 | tail -3 >> /tmp/carry.log")
        return converted(src)
    wait("Notepad++ through the folder", carry, seconds=600, every=15)
    delivered(src, "Notepad++")
    ok(not os.listdir(os.path.join(LAB, "transfer", "failed")) if os.path.isdir(os.path.join(LAB, "transfer", "failed")) else True,
       "no bundle was refused on either side")
    log = [b for b in api(f"/staging-machines/{airgap}/bundles")["items"]]
    ok({b["kind"] for b in log} == {"work", "results"}, f"both directions are in the exchange log ({len(log)} bundles)")
finally:
    try:
        print("--- staging log tail ---\n" + ct(STG, "grep -E 'WARN|ERROR|exchange|bundle' /tmp/staging.log | tail -n 8"))
        print("--- server log tail ---\n" + ct(SRV, "grep -hE 'WARN|ERROR' /tmp/api.log /tmp/device.log | tail -n 6; tail -n 4 /tmp/carry.log"))
    except Exception:
        pass
    if "--keep" not in sys.argv:
        down()
        for f in ("setup.json", "join-request.json", "staging.env"):  # tokens
            if os.path.exists(os.path.join(LAB, f)):
                os.remove(os.path.join(LAB, f))
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
