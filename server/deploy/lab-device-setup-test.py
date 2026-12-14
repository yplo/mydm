# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: automatic setup of what a setting needs (mdm.device_setup@1, docs/contracts/v1.md §48)
on systems without nftables, with the real package managers and the real binaries.

    python server/deploy/lab-device-setup-test.py build            # in rust:1-bookworm
    python server/deploy/lab-device-setup-test.py [ubuntu rocky suse]
    python server/deploy/lab-device-setup-test.py --down

The server (mdm-api 18894, mdm-device 18895, database mdm_setup_lab) runs in one container on the
Podman machine's network. Each device is a container of its own (Ubuntu 24.04, Rocky 10, openSUSE
Tumbleweed) with its own network namespace, so the firewall it gets touches nothing else. Run
`build` through scripts/with-build-lock.ps1. Checks on each:

1. mode `report`: nothing is installed, the firewall fails as it does without the setting, and the
   server's readiness report says blocked and names the recipe; approving is refused (409);
2. mode `approve`: still nothing installed, the firewall is pending; after the approval the package
   is installed and the firewall applies in the same round; both are in the audit log;
3. the firewall dropped from the policy: its table and the package are gone;
4. mode `auto`: installed and compliant within one round;
5. unenrolling removes the package again;
6. a package that was there before is never removed.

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
API = "http://127.0.0.1:18894"
DB = "mdm_setup_lab"
CT = "mydm-setup"
VOL = "mydm-setup-target"
D = "/var/lib/setup-agent"
AGENT = f"/opt/mdm-agent --dir {D}"
OS = {
    "ubuntu": ("docker.io/library/ubuntu:24.04", "dpkg -s nftables 2>/dev/null | grep -q 'install ok installed'",
               "apt-get update -q >/dev/null; DEBIAN_FRONTEND=noninteractive apt-get install -y nftables"),
    "rocky": ("docker.io/rockylinux/rockylinux:10", "rpm -q nftables", "dnf install -y nftables"),
    "suse": ("docker.io/opensuse/tumbleweed:latest", "rpm -q nftables", "zypper --non-interactive install nftables"),
}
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


def sql(q):
    return wsl(f"podman exec mdm-db psql -U mdm -d {DB} -tAc {shlex.quote(q)}")


FIREWALL = {"type": "desktop.firewall@1", "value": {"default_inbound": "block"}}


class Device:
    def __init__(self, name, gateway):
        self.name, self.ct = name, f"{CT}-{name}"
        image, self.check, self.add = OS[name]
        wsl(f"podman rm -f {self.ct} >/dev/null 2>&1")
        # NET_ADMIN is for nft, inside the container's own network namespace.
        out = wsl(f"podman run -d --name {self.ct} --cap-add NET_ADMIN -v {VOL}:/target:ro {image} sleep infinity", 1200)
        print("  ", name, out.splitlines()[-1][:80] if out else "", flush=True)
        self.sh("cp /target/debug/mdm-agent /opt/mdm-agent")
        if name == "ubuntu":
            # The bare image has no CA certificates, which the agent's HTTPS client needs; the
            # package lists go again, as on a fresh cloud image.
            self.sh("apt-get update -q >/dev/null; DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates; "
                    "rm -rf /var/lib/apt/lists/*")
        self.gateway = gateway
        self.group = api("/device-groups", {"name": f"Setup {name}"})["id"]
        self.policy = api("/policies", {"name": f"Setup {name}"})["id"]
        self.id = None

    def sh(self, cmd, stdin=None):
        return run(self.ct, cmd, stdin=stdin)

    def has(self):
        return self.sh(f"if {self.check} >/dev/null 2>&1; then echo yes; else echo no; fi") == "yes"

    def assign(self, settings):
        v = api(f"/policies/{self.policy}/versions", {"settings": settings})
        if "http_error" in v:
            raise RuntimeError(f"publishing: {v}")
        api(f"/device-groups/{self.group}/policies",
            {"assignments": [{"policy_id": self.policy, "version": v["version"], "priority": 10}]}, "PUT")

    def mode(self, mode, firewall=True):
        self.assign(([FIREWALL] if firewall else []) + [{"type": "mdm.device_setup@1", "value": {"mode": mode}}])

    def enroll(self):
        t = api("/enrollment-tokens", {"platform": "linux", "device_group_id": self.group})["token"]
        # The token goes in a root-only file, never on the command line (AGENTS.md).
        self.sh("umask 077; cat > /root/token", stdin=t + "\n")
        out = self.sh(f"{AGENT} enroll --server http://{self.gateway}:18895 --token-file /root/token --allow-http 2>&1; rm -f /root/token")
        self.id = next((d["id"] for d in api("/devices?hide_retired=true")["items"] if d.get("device_group_id") == self.group), None)
        return out

    def sync(self):
        return self.sh(f"{AGENT} sync 2>&1")

    def state(self):
        """The firewall as the server's readiness report has it: (state, recipe_state)."""
        r = api(f"/devices/{self.id}/readiness")
        f = next((s for s in r.get("settings", []) if s["type"] == "desktop.firewall@1"), {})
        return f.get("state"), next((o.get("recipe_state") for o in f.get("outcomes", []) if o.get("recipe") == "nftables"), None)

    def table(self):
        return "chain" in self.sh("nft list table inet mydm_default 2>&1")


def line(out, kind="desktop.firewall"):
    return next((ln.strip() for ln in out.splitlines() if kind in ln), out[-200:])


def device_run(name, gateway):
    print(f"--- {name}", flush=True)
    d = Device(name, gateway)
    ok(not d.has(), f"{name}: starts without nftables")

    # 1. report
    d.mode("report")
    out = d.enroll() + "\n" + d.sync()
    ok(d.id is not None, f"{name}: enrolled")
    if d.id is None:
        raise RuntimeError(out[-300:])
    ok("Failed" in line(out) and not d.has(), f"{name}: report installs nothing, the firewall fails as before ({line(out)})")
    ok(d.state() == ("blocked", "missing"), f"{name}: readiness says blocked, recipe missing {d.state()}")
    r = api(f"/devices/{d.id}/setup", {"recipes": ["nftables"]})
    ok(r.get("http_error") == 409, f"{name}: approving is refused while the policy only reports")

    # 2. approve
    d.mode("approve")
    out = d.sync()
    ok("Pending" in line(out) and not d.has(), f"{name}: approve waits, the firewall is pending ({line(out)})")
    ok(d.state() == ("setup", "waiting_approval"), f"{name}: readiness says setup, waiting for approval {d.state()}")
    r = api(f"/devices/{d.id}/setup", {})
    ok(r.get("recipes") == ["nftables"], f"{name}: approved what waits ({r})")
    out = d.sync()
    ok(d.has() and d.table(), f"{name}: installed and the firewall table is there after one round ({line(out)})")
    ok(d.state() == ("ready", "ready"), f"{name}: readiness says ready {d.state()}")
    n = sql(f"SELECT string_agg(action, ',' ORDER BY id) FROM audit_log WHERE action LIKE 'device.setup_%' AND target LIKE '%{d.id}%'")
    ok(n == "device.setup_approved,device.setup_done", f"{name}: both are in the audit log ({n})")

    # 3. dropped
    d.mode("approve", firewall=False)
    out = d.sync()
    ok(not d.has(), f"{name}: the package is gone once no setting needs it ({line(out, 'mdm.device_setup')})")

    # 4. auto
    d.mode("auto")
    out = d.sync()
    ok(d.has() and d.table() and ("Compliant" in line(out) or "Applied" in line(out)),
       f"{name}: automatic within one round ({line(out)})")

    # 5. unenroll
    r = api(f"/devices/{d.id}/commands", {"type": "unenroll", "params": {}})
    ok("http_error" not in r, f"{name}: unenroll sent")
    d.sync()
    ok(not d.has(), f"{name}: unenrolling removes the package")

    # 6. there before
    d.sh(d.add)
    ok(d.has(), f"{name}: nftables installed by hand")
    d.enroll()
    d.sync()
    d.mode("auto", firewall=False)
    d.sync()
    ok(d.has(), f"{name}: a package that was there before stays")
    wsl(f"podman rm -f {d.ct} >/dev/null 2>&1")


args = sys.argv[1:]
if args == ["--down"]:
    down()
    sys.exit(0)
if args == ["build"]:
    build()
    sys.exit(0)
if any(a not in OS for a in args):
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
    run(CT, "apt-get update -q >/dev/null && apt-get install -y -q curl >/dev/null 2>&1; mkdir -p /opt/st /tmp/content; "
            "for b in mdm-api mdm-device mdm-keytool; do cp /target/debug/$b /opt/st/; done")
    kek = "kek-1:" + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    env = f"MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/{DB} MDM_KEK={kek} MDM_CONTENT_DIR=/tmp/content RUST_LOG=info"
    run(CT, f"{env} MDM_API_LISTEN=127.0.0.1:18894 MDM_ADMIN_TOKENS={ADMIN} MDM_DEFAULT_FEEDS=none MDM_APP_UPDATES_TICK_SECS=0 "
            f"MDM_PUBLIC_URL=http://{gateway}:18895 nohup /opt/st/mdm-api > /tmp/api.log 2>&1 &")
    run(CT, f"{env} MDM_DEVICE_LISTEN=0.0.0.0:18895 nohup /opt/st/mdm-device > /tmp/device.log 2>&1 &")
    up = False
    for _ in range(60):
        up = "v1" in run(CT, f"curl -fsS {API}/api/versions")
        if up:
            break
        time.sleep(2)
    ok(up, f"branch test server up (devices use {gateway})")
    print("  ", run(CT, f"cd /src && API={API} ADMIN={ADMIN} LAB=.lab-setup KEYTOOL=/opt/st/mdm-keytool sh server/deploy/lab-setup.sh 2>&1 | tail -1"))
    for name in args or list(OS):
        try:
            device_run(name, gateway)
        except Exception as e:  # noqa: BLE001
            ok(False, f"{name}: stopped by {e!r}")
finally:
    if "KEEP" not in os.environ:
        down()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
