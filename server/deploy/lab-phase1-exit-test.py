# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the phase 1 exit test (the core platform; the phase left PLAN.md when it was finished), end to end with
the real mdm image and the real Linux agent.

    python server/deploy/lab-phase1-exit-test.py <static mydm-agent for x86_64>
    python server/deploy/lab-phase1-exit-test.py --down

IMAGE (default localhost/mydm/mdm:lab) is the image to test; build it from the commit under test
(`sh server/deploy/lab-container.sh build`). On a podman network of its own (`mdmex`, so nothing
clashes with the shared lab server's ports) it starts PostgreSQL 17, the mdm container (console
published on 127.0.0.1:18190 only) and an ubuntu:24.04 container as the test client, then checks:

1. the server's offline keys and CAs are set up (server/deploy/lab-setup.sh), and the device API
   answers over TLS with the lab root pinned;
2. the client enrolls, gets a device certificate and pulls and applies a signed policy;
3. a command reaches it over MQTT (acked within seconds);
4. with the broker out of reach (the client's own firewall drops port 8883), a command still
   reaches it by polling;
5. its certificate expires (moved into the past in `issued_certs`, which is what the server checks;
   the same as a device back after months away): the agent renews it through the recovery path
   and takes commands again;
6. a Read-only API token can read devices but can't publish a policy version;
7. a backup is taken and restored into a scratch database by the server's own restore check.

Prints PASS / FAIL lines and a total; removes the containers, volumes and network at the end
(`--keep` leaves them for a look).
"""
import base64
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
LAB = os.path.join(ROOT, ".lab-exittest")
IMAGE = os.environ.get("IMAGE", "localhost/mydm/mdm:lab")
NET = "mdmex"
DB, MDM, CLIENT = "mdmex-db", "mdmex-mdm", "mdmex-client"
VOLUMES = ["mdmex-pgdata", "mdmex-data", "mdmex-backups", "mdmex-keys"]
API = "http://127.0.0.1:18190"
STATE = "/var/lib/mydm-exit"
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)
    return cond


def wsl(cmd, timeout=900):
    r = subprocess.run(["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--", "sh", "-c", cmd],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    return (r.stdout + r.stderr).strip()


def in_ct(name, cmd, timeout=900):
    return wsl(f"podman exec {name} sh -c {json.dumps(cmd)}", timeout)


def wslpath(p):
    p = os.path.abspath(p).replace("\\", "/")
    return "/mnt/" + p[0].lower() + p[2:]


def psql(q):
    return in_ct(DB, f"psql -U mdm -d mdm -tAc {json.dumps(q)}")


def down():
    wsl(f"podman rm -f {MDM} {CLIENT} {DB} >/dev/null 2>&1; podman volume rm -f {' '.join(VOLUMES)} >/dev/null 2>&1; "
        f"podman network rm -f {NET} >/dev/null 2>&1")


def call(method, path, body=None, token=None):
    token = token or ADMIN
    req = urllib.request.Request(API + "/api/v1" + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            t = r.read()
            return r.status, (json.loads(t) if t else None)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")[:300]
    except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
        return 0, str(e)


def api(method, path, body=None):
    return call(method, path, body)[1]


def wait(what, f, seconds=180, every=3):
    end = time.time() + seconds
    while time.time() < end:
        r = f()
        if r:
            return r
        time.sleep(every)
    print("  (timed out waiting for " + what + ")", flush=True)
    return None


def start_mdm(extra=""):
    wsl(f"podman rm -f {MDM} >/dev/null 2>&1")
    out = wsl(f"podman run -d --name {MDM} --network {NET} --network-alias mdm -p 127.0.0.1:18190:8080 "
              f"-v mdmex-data:/var/lib/mdm -v mdmex-backups:/backups "
              f"-e MDM_DATABASE_URL=postgres://mdm:{DBPASS}@db:5432/mdm -e MDM_KEK={KEK} -e MDM_ADMIN_TOKENS={ADMIN} "
              f"-e MDM_PUBLIC_URL=https://mdm:8443 -e MDM_BACKUP_DIR=/backups -e MDM_BACKUP_RECIPIENTS={REC} "
              f"-e MDM_APP_UPDATES_TICK_SECS=0 -e MDM_STAGING=off {extra} {IMAGE}")
    up = wait("the API", lambda: call("GET", "/me")[0] == 200, seconds=180)
    if not up:
        print(wsl(f"podman logs --tail 30 {MDM}"))
    return up


def sync_command(dev):
    """Send a `sync` command; seconds until its ack, or None."""
    t0 = time.time()
    c = api("POST", f"/devices/{dev}/commands", {"type": "sync"})
    cid = (c or {}).get("id") if isinstance(c, dict) else None
    if not cid:
        print(f"  command not queued: {c}")
        return None

    def acked():
        cs = api("GET", f"/devices/{dev}/commands")
        items = cs.get("items", cs) if isinstance(cs, dict) else cs
        for x in items or []:
            if x.get("id") == cid and x.get("status") == "done":
                return True
        return None
    return round(time.time() - t0, 1) if wait("the ack", acked, seconds=240, every=1) else None


if len(sys.argv) > 1 and sys.argv[1] == "--down":
    down()
    print("removed")
    sys.exit(0)
keep = "--keep" in sys.argv
agent_bin = os.path.abspath([a for a in sys.argv[1:] if not a.startswith("--")][0])
os.makedirs(LAB, exist_ok=True)
for f in os.listdir(LAB):  # a fresh database every run: old keys and CAs would not match it
    os.remove(os.path.join(LAB, f))
rand = lambda n=24: base64.urlsafe_b64encode(os.urandom(n)).decode().rstrip("=")
DBPASS, ADMIN, KEK = rand(), rand(32), "kek-1:" + rand(32)
try:
    down()
    wsl(f"podman network create {NET} >/dev/null")
    REC = wsl(f"podman volume create mdmex-keys >/dev/null; podman run --rm --user root -v mdmex-keys:/keys --entrypoint mdm-keytool "
              f"{IMAGE} backup-key-new --kid backup-1 --out /keys/backup-1.txt 2>/dev/null | sed -n 's/^MDM_BACKUP_RECIPIENTS = //p'")
    ok(REC.startswith("backup-1:age1"), "backup key made offline (age)")
    wsl(f"podman run -d --name {DB} --network {NET} --network-alias db -v mdmex-pgdata:/var/lib/postgresql/data "
        f"-e POSTGRES_USER=mdm -e POSTGRES_PASSWORD={DBPASS} -e POSTGRES_DB=mdm docker.io/library/postgres:17")
    wait("PostgreSQL", lambda: "accepting" in in_ct(DB, "pg_isready -U mdm"), seconds=60, every=2)
    ok(start_mdm(), f"mdm up ({IMAGE})")

    # The test client: ubuntu with the agent, the image's keytool for the key ceremony, and nft.
    wsl(f"podman run -d --name {CLIENT} --network {NET} --cap-add NET_ADMIN -v {wslpath(ROOT)}:/src "
        f"-v {wslpath(os.path.dirname(agent_bin))}:/bin-in:ro docker.io/library/ubuntu:24.04 sleep infinity")
    in_ct(CLIENT, "apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q curl ca-certificates nftables libpam-pwquality >/dev/null 2>&1", timeout=1200)
    wsl(f"podman cp {MDM}:/usr/local/bin/mdm-keytool /tmp/mdmex-keytool && podman cp /tmp/mdmex-keytool {CLIENT}:/usr/local/bin/mdm-keytool && rm /tmp/mdmex-keytool")
    in_ct(CLIENT, f"install -m 0755 /bin-in/{os.path.basename(agent_bin)} /usr/local/bin/mydm-agent")
    ok("mydm-agent" in in_ct(CLIENT, "mydm-agent --version"), "agent in the client: " + in_ct(CLIENT, "mydm-agent --version"))

    # ---- 1. offline keys and CAs, then TLS for devices and the broker ----
    print("  " + in_ct(CLIENT, f"cd /src && API=http://mdm:8080 ADMIN={ADMIN} LAB=.lab-exittest KEYTOOL=/usr/local/bin/mdm-keytool "
                               "sh server/deploy/lab-setup.sh 2>&1 | tail -2").replace("\n", "\n  "))
    ca = open(os.path.join(LAB, "ca_sha256.txt")).read().strip() if os.path.exists(os.path.join(LAB, "ca_sha256.txt")) else ""
    ok(len(ca) == 64, "trust root, key manifest, policy and command keys, root CA and intermediates set up")
    ok(start_mdm(f"-e MDM_CA_SHA256={ca} -e MDM_DEVICE_TLS_LISTEN=0.0.0.0:8443 -e MDM_TLS_NAMES=mdm"),
       "mdm restarted with the device API on TLS and the broker")
    ok(bool(wait("the device API over TLS", lambda: "v1" in in_ct(CLIENT, "curl -sk https://mdm:8443/device/discovery"), seconds=60)),
       "device API answers over TLS")

    # ---- 2. enroll and pull a signed policy ----
    _, g = call("POST", "/device-groups", {"name": "Exit test"})
    gid = g["id"]
    call("PATCH", f"/settings/groups/{gid}", {"values": {"agent.poll_interval_secs": 60}})
    _, p = call("POST", "/policies", {"name": "Exit test"})
    s, v = call("POST", f"/policies/{p['id']}/versions", {"settings": [{"type": "desktop.password@1", "value": {"min_length": 12}}]})
    ok(s in (200, 201), f"policy published and signed ({s})")
    call("PUT", f"/device-groups/{gid}/policies", {"assignments": [{"policy_id": p["id"], "version": 1, "priority": 10}]})
    _, t = call("POST", "/enrollment-tokens", {"platform": "linux", "device_group_id": gid})
    in_ct(CLIENT, f"umask 077; printf '%s' '{t['token']}' > /root/token")
    out = in_ct(CLIENT, f"mydm-agent --dir {STATE} enroll --server https://mdm:8443 --token-file /root/token --ca-sha256 {ca} 2>&1 | tail -2; rm -f /root/token")
    dev = in_ct(CLIENT, f"sed -n 's/.*\"device_id\": *\"\\([^\"]*\\)\".*/\\1/p' {STATE}/state.json | head -1")
    ok(len(dev) == 36, f"enrolled over TLS with the root pinned ({dev or out[-200:]})")
    certs = psql(f"SELECT count(*) FROM issued_certs WHERE device_id = '{dev}' AND revoked_at IS NULL")
    ok(certs == "1", f"the device holds a certificate from the device identity CA ({certs})")
    in_ct(CLIENT, f"nohup mydm-agent --dir {STATE} run > /var/log/mydm-exit.log 2>&1 &")

    def applied():
        r = api("GET", f"/devices/{dev}/reports")
        items = r if isinstance(r, list) else (r or {}).get("items", [])
        for rep in items:
            for st in rep.get("settings", []):
                if st.get("type") == "desktop.password@1" and st.get("state") in ("compliant", "applied"):
                    return rep
        return None
    rep = wait("the policy report", applied, seconds=180)
    ok(rep is not None, "the signed policy was pulled, verified and applied" + (f" (merged {rep.get('merged_policy_sha256', '')[:12]})" if rep else ""))

    # ---- 3. a command over MQTT ----
    time.sleep(10)  # let the push connection settle after the first round
    secs = sync_command(dev)
    ok(secs is not None and secs < 20, f"a command over MQTT acked in {secs} s")

    # ---- 4. broker out of reach: polling ----
    in_ct(CLIENT, "nft add table inet exit && nft add chain inet exit out '{ type filter hook output priority 0; }' && "
                  "nft add rule inet exit out tcp dport 8883 drop")
    in_ct(CLIENT, "pkill -f 'mydm-agent --dir' ; sleep 1")  # a fresh start can't reach the broker at all
    in_ct(CLIENT, f"nohup mydm-agent --dir {STATE} run >> /var/log/mydm-exit.log 2>&1 &")
    time.sleep(15)
    secs = sync_command(dev)
    ok(secs is not None, f"with port 8883 dropped, the command arrived by polling ({secs} s)")
    in_ct(CLIENT, "nft delete table inet exit")

    # ---- 5. expired certificate: recovery path ----
    old = psql(f"SELECT sha256 FROM issued_certs WHERE device_id = '{dev}' AND revoked_at IS NULL ORDER BY not_after DESC LIMIT 1")
    psql(f"UPDATE issued_certs SET not_after = now() - interval '2 days' WHERE sha256 = '{old}'")
    in_ct(CLIENT, "pkill -f 'mydm-agent --dir' ; sleep 1")
    in_ct(CLIENT, f"nohup mydm-agent --dir {STATE} run >> /var/log/mydm-exit.log 2>&1 &")
    renewed = wait("the renewal", lambda: psql(f"SELECT count(*) FROM issued_certs WHERE device_id = '{dev}' AND sha256 <> '{old}' "
                                               "AND not_after > now()") == "1" or None, seconds=180)
    ok(bool(renewed), "the agent renewed its expired certificate")
    audit = json.dumps(api("GET", "/audit?limit=200"))
    ok("device.certificate.recover" in audit, "through the recovery path (audited device.certificate.recover)")
    secs = sync_command(dev)
    ok(secs is not None, f"commands reach it again with the new certificate ({secs} s)")

    # ---- 6. a Read-only token ----
    s, tok = call("POST", "/api-tokens", {"name": "exit test reader", "role": "read_only", "ttl_days": 1})
    ro = (tok or {}).get("token") if isinstance(tok, dict) else None
    ok(bool(ro), f"Read-only API token made ({s})")
    ok(call("GET", "/devices", token=ro)[0] == 200, "the Read-only token can list devices")
    s, body = call("POST", f"/policies/{p['id']}/versions", {"settings": [{"type": "desktop.password@1", "value": {"min_length": 6}}]}, token=ro)
    ok(s == 403, f"the Read-only token can't publish a policy version ({s})")

    # ---- 7. backup restored into a scratch database ----
    call("PATCH", "/settings", {"values": {"backup.verify_every_run": True}})
    call("POST", "/backups/run", {})

    def finished():
        b = api("GET", "/backups")
        items = (b or {}).get("items", []) if isinstance(b, dict) else []
        return items[0] if items and items[0].get("status") not in ("running",) else None
    b = wait("the backup", finished, seconds=300, every=3)
    ok(b is not None and b.get("status") == "done" and b.get("verified_at"),
       f"backup done and restored into a scratch database ({(b or {}).get('status')}, verified {(b or {}).get('verified_at')})")
finally:
    if failed:
        try:
            print("--- agent log tail ---\n" + in_ct(CLIENT, "tail -n 15 /var/log/mydm-exit.log"))
        except Exception:
            pass
    if not keep:
        down()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
