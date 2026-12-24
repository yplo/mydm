# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the MyDM connection (mdm.server_access@1) and the network troubleshooter
(mdm.network_recovery@1) on Linux with the real nftables, server and agent
(docs/design/server-access-policy.md, docs/design/network-troubleshooter.md).

    python server/deploy/lab-linux-netcheck-test.py build            # in rust:1-bookworm
    python server/deploy/lab-linux-netcheck-test.py [ubuntu rocky]
    python server/deploy/lab-linux-netcheck-test.py --down

The server (mdm-api 18898, mdm-device 18899, database mdm_netcheck_lab) runs in one container on
the Podman machine's network. Each device is a container that runs systemd as its first process
with nftables (Ubuntu 24.04, Rocky 10), NET_ADMIN only in its own network namespace. Run `build`
through scripts/with-build-lock.ps1. Checks on each:

1. the built-in MyDM connection policy reaches the device and opens MyDM's address and port in
   front of a MyDM firewall that blocks all outgoing traffic, so the device keeps syncing;
2. with the server stopped, `mydm-agent netcheck` finds the connection failing and relaxes
   nothing; `--recover` runs the steps, leaving out MyDM's firewall for its step, and since
   nothing brings MyDM back, puts everything back at once (the table is there again and nothing
   stays relaxed; the end after `max_relax_minutes` is a unit test of `netcheck::hold_back`);
3. with the server back, the report reaches the console with the firewall step, and the
   relaxation is in the audit log;
4. a drop rule that MyDM didn't write is found by the firewall check, is never touched by
   `--recover`, and once it is gone the device syncs and has its firewall back.

Prints PASS / FAIL lines and a total; removes its containers and database at the end.
"""
import base64
import json
import os
import shlex
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
LAB = os.path.join(ROOT, ".lab-netcheck")
API = "http://127.0.0.1:18898"
PORT = 18899
DB = "mdm_netcheck_lab"
CT = "mydm-netcheck"
VOL = "mydm-netcheck-target"
D = "/var/lib/netcheck-agent"
AGENT = f"/opt/mdm-agent --dir {D}"
OS = {
    "ubuntu": ("docker.io/library/ubuntu:24.04",
               "apt-get update -q >/dev/null; DEBIAN_FRONTEND=noninteractive apt-get install -y -q "
               "systemd systemd-sysv dbus nftables iproute2 ca-certificates"),
    "rocky": ("docker.io/rockylinux/rockylinux:10",
              "dnf install -y -q systemd nftables iproute ca-certificates"),
}
FIREWALL = {"type": "desktop.firewall@1", "id": "lockdown", "value": {
    "default_inbound": "block",
    "rules": [{"name": "Nothing out", "direction": "out", "action": "block", "protocol": "any"}]}}
RECOVERY = {"type": "mdm.network_recovery@1", "id": "lab", "value": {
    "enabled": True, "after_minutes": 5, "min_interval_minutes": 5, "max_relax_minutes": 5, "ask_person": False}}
TABLE = "mydm_lockdown"
passed = failed = 0


def items(answer):
    """A list answer, whether it comes bare or as {"items": [...]}."""
    return answer.get("items", []) if isinstance(answer, dict) else answer


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def wsl(cmd, timeout=900, stdin=None):
    # Bytes, not text: a text pipe on Windows turns every line end into CR LF.
    r = subprocess.run(["wsl", "-d", "podman-machine-default", "-u", "root", "-e", "sh", "-c", cmd],
                       capture_output=True, timeout=timeout, input=stdin.encode() if stdin is not None else None)
    return (r.stdout + r.stderr).decode(errors="replace").strip()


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
    names = " ".join([CT] + [f"{CT}-{k}" for k in OS])
    wsl(f"podman rm -f {names} >/dev/null 2>&1; podman exec mdm-db psql -U mdm -d mdm -c 'DROP DATABASE IF EXISTS {DB} WITH (FORCE)'")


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


def server(on):
    """Starts or stops mdm-device, the only part devices talk to."""
    if on:
        run(CT, f"{ENV} MDM_DEVICE_LISTEN=0.0.0.0:{PORT} nohup /opt/st/mdm-device >> /tmp/device.log 2>&1 &")
        for _ in range(30):
            if run(CT, f"curl -fsS -o /dev/null -w '%{{http_code}}' http://127.0.0.1:{PORT}/device/discovery") == "200":
                return
            time.sleep(1)
    else:
        run(CT, "pkill -x mdm-device; sleep 1")


class Device:
    def __init__(self, name, gateway):
        self.name, self.ct = name, f"{CT}-{name}"
        image, add = OS[name]
        img = f"localhost/{self.ct}:lab"
        wsl(f"podman rm -f {self.ct} {self.ct}-base >/dev/null 2>&1")
        out = wsl(f"podman run --name {self.ct}-base {image} sh -c {shlex.quote(add)} 2>&1 | tail -3; "
                  f"podman commit -q {self.ct}-base {img} >/dev/null && podman rm -f {self.ct}-base >/dev/null", 1800)
        print("  ", name, out.splitlines()[-1][:90] if out else "", flush=True)
        # NET_ADMIN only for nftables in the container's own network namespace.
        wsl(f"podman run -d --name {self.ct} --systemd=always --cap-add NET_ADMIN -v {VOL}:/target:ro {img} /sbin/init")
        for _ in range(30):
            if self.sh("systemctl is-system-running 2>&1") in ("running", "degraded"):
                break
            time.sleep(1)
        self.sh("cp /target/debug/mdm-agent /opt/mdm-agent")
        self.gateway = gateway
        self.group = api("/device-groups", {"name": f"Netcheck {name}"})["id"]
        self.policy = api("/policies", {"name": f"Netcheck {name}"})["id"]
        self.id = None

    def sh(self, cmd, stdin=None):
        return run(self.ct, cmd, stdin=stdin)

    def assign(self, settings):
        v = api(f"/policies/{self.policy}/versions", {"settings": settings, "confirm_warnings": True})
        if "http_error" in v:
            raise RuntimeError(f"publishing: {v}")
        # The built-in policies (MyDM roots, MyDM connection) stay on the group by themselves.
        api(f"/device-groups/{self.group}/policies",
            {"assignments": [{"policy_id": self.policy, "version": v["version"], "priority": 10}]}, "PUT")

    def enroll(self):
        t = api("/enrollment-tokens", {"platform": "linux", "device_group_id": self.group})["token"]
        # The token goes in a root-only file, never on the command line (AGENTS.md).
        self.sh("umask 077; cat > /root/token", stdin=t + "\n")
        out = self.sh(f"{AGENT} enroll --server http://{self.gateway}:{PORT} --token-file /root/token --allow-http 2>&1; rm -f /root/token")
        self.id = next((d["id"] for d in api("/devices?hide_retired=true")["items"] if d.get("device_group_id") == self.group), None)
        return out

    def sync(self):
        """(worked, output) of one round."""
        out = self.sh(f"{AGENT} sync >/tmp/sync.out 2>&1; echo rc=$?; tail -3 /tmp/sync.out")
        return out.startswith("rc=0"), out

    def netcheck(self, recover):
        out = self.sh(f"{AGENT} netcheck --json {'--recover' if recover else ''} 2>/dev/null")
        try:
            return json.loads(out[out.index("{"):])
        except ValueError:
            return {"error": out[-300:]}

    def has_table(self, table):
        return f"table inet {table}" in self.sh("nft list tables 2>&1")

    def opened(self):
        """Whether a MyDM connection rule for the server's address and port is in the lockdown table."""
        t = self.sh(f"nft list table inet {TABLE} 2>&1")
        return "MyDM connection" in t and self.gateway in t and str(PORT) in t

    def report(self, type_id):
        r = api(f"/devices/{self.id}/reports?limit=1")
        s = next((s for s in r[0]["settings"] if f"{s.get('type', '').split('@')[0]}#{s['id']}" == type_id), {})
        return s.get("state"), s.get("detail") or ""


def check(rep, name):
    return next((c for c in rep.get("checks", []) if c.get("check") == name), {})


def step(rep, name):
    return next((s for s in rep.get("steps", []) if s.get("step") == name), {})


def device_run(name, gateway):
    print(f"--- {name}", flush=True)
    d = Device(name, gateway)
    d.assign([FIREWALL, RECOVERY])
    out = d.enroll()
    ok(d.id is not None, f"{name}: enrolled")
    if d.id is None:
        raise RuntimeError(out[-300:])

    # 1. the way out to MyDM in front of a firewall that blocks everything going out
    worked, out = d.sync()
    worked2, out2 = d.sync()
    ok(worked and worked2, f"{name}: syncs behind a firewall that blocks all outgoing traffic ({out2[-120:]})")
    ok(d.has_table(TABLE), f"{name}: MyDM's firewall is on")
    ok(d.opened(), f"{name}: the MyDM connection rule is in front of it")
    ok(d.report("mdm.server_access#mydm-connection-linux")[0] == "compliant",
       f"{name}: the MyDM connection reports compliant {d.report('mdm.server_access#mydm-connection-linux')}")
    ok("rc=0" not in d.sh("curl -fsS -m 5 -o /dev/null https://example.org; echo rc=$?"),
       f"{name}: other traffic out is still blocked")

    # 2. the server gone: diagnose, then relax
    server(False)
    rep = d.netcheck(False)
    ok(check(rep, "connection").get("outcome") == "failed" and not rep.get("steps"),
       f"{name}: netcheck finds the connection failing and relaxes nothing {check(rep, 'connection')}")
    ok(d.has_table(TABLE), f"{name}: the firewall is untouched by the diagnosis")
    rep = d.netcheck(True)
    fw = step(rep, "firewall")
    ok(rep.get("recovered_by") is None and fw.get("ran") and any("desktop.firewall#lockdown" in s for s in fw.get("settings", [])),
       f"{name}: --recover ran the steps and left out MyDM's firewall {[(s.get('step'), s.get('ran')) for s in rep.get('steps', [])]}")
    ok(d.has_table(TABLE) and d.opened(), f"{name}: nothing helped, so the firewall is back at once")
    relaxed = d.sh("cat /var/lib/mydm/network-relaxed.json 2>/dev/null")
    ok('"steps":[]' in relaxed.replace(" ", "") or not relaxed.strip(), f"{name}: nothing stays relaxed ({relaxed[:120]})")

    # 3. the report reaches the console
    server(True)
    worked, out = d.sync()
    ok(worked, f"{name}: syncs again once the server is back ({out[-120:]})")
    reps = items(api(f"/devices/{d.id}/network-reports"))
    ok(any(r.get("relaxed") and r["report"].get("trigger") == "person" and step(r["report"], "firewall").get("ran") for r in reps),
       f"{name}: the console has the report with the firewall step ({len(reps)} reports)")
    audit = api("/audit?limit=200")
    rows = audit.get("items", audit) if isinstance(audit, dict) else audit
    ok(any(r.get("action") == "device.network_relaxed" for r in rows), f"{name}: the relaxation is in the audit log")

    # 4. a drop that isn't MyDM's
    d.sh(f"nft add table inet lab_block; nft add chain inet lab_block out '{{ type filter hook output priority -10; }}'; "
         f"nft add rule inet lab_block out ip daddr {gateway} tcp dport {PORT} drop")
    worked, _ = d.sync()
    ok(not worked, f"{name}: a drop rule of someone else's cuts the device off")
    rep = d.netcheck(True)
    ok(check(rep, "firewall").get("outcome") in ("failed", "warning") and rep.get("recovered_by") is None,
       f"{name}: the firewall check finds it {check(rep, 'firewall')}")
    ok("lab_block" in d.sh("nft list tables"), f"{name}: --recover never touches it")
    d.sh("nft delete table inet lab_block")
    worked, out = d.sync()
    ok(worked, f"{name}: syncs once it is gone ({out[-120:]})")
    d.sync()
    ok(d.has_table(TABLE) and d.opened(), f"{name}: MyDM's firewall is back after contact")
    wsl(f"podman rm -f {d.ct} >/dev/null 2>&1; podman rmi localhost/{d.ct}:lab >/dev/null 2>&1")


def start():
    """The branch test server in its container, the PKI, and the built-in MyDM connection policy."""
    global ENV
    down()
    for f in ("root-1.json", "root-ca.json"):
        if os.path.exists(os.path.join(LAB, f)):
            os.remove(os.path.join(LAB, f))
    wsl(f"podman exec mdm-db psql -U mdm -d mdm -c 'CREATE DATABASE {DB} OWNER mdm'")
    gateway = wsl("podman network inspect podman -f '{{range .Subnets}}{{.Gateway}}{{end}}'")
    wsl(f"podman run -d --name {CT} --network host -v {VOL}:/target:ro -v {wslpath(ROOT)}:/src "
        "docker.io/library/debian:bookworm sleep infinity")
    run(CT, "apt-get update -q >/dev/null && apt-get install -y -q curl procps >/dev/null 2>&1; mkdir -p /opt/st /tmp/content; "
            "for b in mdm-api mdm-device mdm-keytool; do cp /target/debug/$b /opt/st/; done")
    kek = "kek-1:" + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    ENV = f"MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/{DB} MDM_KEK={kek} MDM_CONTENT_DIR=/tmp/content RUST_LOG=info"
    run(CT, f"{ENV} MDM_API_LISTEN={urllib.parse.urlparse(API).netloc} MDM_ADMIN_TOKENS={ADMIN} MDM_DEFAULT_FEEDS=none MDM_APP_UPDATES_TICK_SECS=0 "
            f"MDM_PUBLIC_URL=http://{gateway}:{PORT} nohup /opt/st/mdm-api > /tmp/api.log 2>&1 &")
    server(True)
    up = False
    for _ in range(60):
        up = "v1" in run(CT, f"curl -fsS {API}/api/versions")
        if up:
            break
        time.sleep(2)
    ok(up, f"branch test server up (devices use {gateway})")
    print("  ", run(CT, f"cd /src && API={API} ADMIN={ADMIN} LAB=.lab-netcheck KEYTOOL=/opt/st/mdm-keytool sh server/deploy/lab-setup.sh 2>&1 | tail -1"))
    # The MyDM connection policy is made once the roots policy exists; the server checks every minute.
    conn = None
    for _ in range(40):
        conn = next((p for p in items(api("/policies")) if p.get("name") == "MyDM connection"), None)
        if conn and conn.get("latest_version"):
            break
        time.sleep(5)
    ok(conn is not None and conn.get("latest_version"),
       f"the built-in MyDM connection policy is there {conn and conn.get('latest_version')}")
    if not (conn and conn.get("latest_version")):
        print(run(CT, "grep -i -E 'connection|server_access|roots' /tmp/api.log | tail -20"))
    return gateway


args = sys.argv[1:]
if args == ["--down"]:
    down()
    sys.exit(0)
if args == ["build"]:
    build()
    sys.exit(0)
if args == ["serve"]:
    # For the FreeBSD lab (lab-freebsd-netcheck-test.py): the server stays up; `--down` removes it.
    os.makedirs(LAB, exist_ok=True)
    if not os.path.exists(os.path.join(LAB, "admin.txt")):
        with open(os.path.join(LAB, "admin.txt"), "w") as f:
            f.write(os.urandom(32).hex())
    ADMIN = open(os.path.join(LAB, "admin.txt")).read().strip()
    try:
        start()
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        ok(False, "the server didn't start (traceback above)")
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
if any(a not in OS for a in args):
    sys.exit(__doc__)
os.makedirs(LAB, exist_ok=True)
if not os.path.exists(os.path.join(LAB, "admin.txt")):
    with open(os.path.join(LAB, "admin.txt"), "w") as f:
        f.write(os.urandom(32).hex())
ADMIN = open(os.path.join(LAB, "admin.txt")).read().strip()


try:
    gateway = start()
    for name in args or list(OS):
        try:
            device_run(name, gateway)
        except Exception as e:  # noqa: BLE001
            ok(False, f"{name}: stopped by {e!r}")
except Exception:  # noqa: BLE001
    traceback.print_exc()
    ok(False, "the run stopped (traceback above)")
finally:
    if "KEEP" not in os.environ:
        down()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
