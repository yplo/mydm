# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: Linux services (linux.systemd_unit@1 and the inventory section systemd_units,
docs/contracts/v1.md §52) with the real systemd and the real binaries.

    python server/deploy/lab-linux-units-test.py build            # in rust:1-bookworm
    python server/deploy/lab-linux-units-test.py [ubuntu rocky suse]
    python server/deploy/lab-linux-units-test.py --down

The server (mdm-api 18896, mdm-device 18897, database mdm_units_lab) runs in one container on the
Podman machine's network. Each device is a container that runs systemd as its first process (Ubuntu
24.04, Rocky 10, openSUSE Tumbleweed) with CUPS and an SSH server. Run `build` through
scripts/with-build-lock.ps1. Checks on each:

1. the inventory lists CUPS with its socket and path, and doesn't change over two idle rounds;
2. a program of a root service that others can change is a finding, seen in the fleet view;
3. CUPS blocked with what starts it; started again by hand it is put back; a second round changes
   nothing;
4. blocking a critical unit is refused by the server, also under its D-Bus alias;
5. an admin's own unit file is never overwritten;
6. the SSH server turned off under its other name and back on when the setting goes;
7. a service whose stop cuts the device off from the server comes back through safe apply;
8. everything is as before once the policy is empty.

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
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
LAB = os.path.join(ROOT, ".lab-units")
API = "http://127.0.0.1:18896"
PORT = 18897
DB = "mdm_units_lab"
CT = "mydm-units"
VOL = "mydm-units-target"
D = "/var/lib/units-agent"
AGENT = f"/opt/mdm-agent --dir {D}"
OS = {
    "ubuntu": ("docker.io/library/ubuntu:24.04",
               "apt-get update -q >/dev/null; DEBIAN_FRONTEND=noninteractive apt-get install -y -q "
               "systemd systemd-sysv dbus cups openssh-server iproute2 ca-certificates", "ssh.service"),
    "rocky": ("docker.io/rockylinux/rockylinux:10",
              "dnf install -y -q systemd cups openssh-server iproute ca-certificates", "sshd.service"),
    "suse": ("docker.io/opensuse/tumbleweed:latest",
             "zypper --non-interactive install -y systemd dbus-1 cups openssh-server iproute2 ca-certificates-mozilla",
             "sshd.service"),
}
CUPS = ["cups.service", "cups.socket", "cups.path"]
passed = failed = 0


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


def unit(name, **v):
    return {"type": "linux.systemd_unit@1", "id": name, "value": {"name": name, **v}}


LINK = """[Unit]
Description=Lab: the way to the server
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=-/bin/sh -c 'ip route del blackhole GW/32 2>/dev/null; true'
ExecStop=/bin/sh -c 'ip route add blackhole GW/32'
[Install]
WantedBy=multi-user.target
"""
VENDOR = """[Unit]
Description=Lab: a vendor's service
[Service]
ExecStart=/opt/vendor/run
[Install]
WantedBy=multi-user.target
"""


class Device:
    def __init__(self, name, gateway):
        self.name, self.ct = name, f"{CT}-{name}"
        image, add, self.ssh = OS[name]
        img = f"localhost/{self.ct}:lab"
        wsl(f"podman rm -f {self.ct} {self.ct}-base >/dev/null 2>&1")
        out = wsl(f"podman run --name {self.ct}-base {image} sh -c {shlex.quote(add)} 2>&1 | tail -3; "
                  f"podman commit -q {self.ct}-base {img} >/dev/null && podman rm -f {self.ct}-base >/dev/null", 1800)
        print("  ", name, out.splitlines()[-1][:90] if out else "", flush=True)
        # NET_ADMIN only for the route the test cuts, in the container's own network namespace.
        wsl(f"podman run -d --name {self.ct} --systemd=always --cap-add NET_ADMIN -v {VOL}:/target:ro {img} /sbin/init")
        for _ in range(30):
            if self.sh("systemctl is-system-running 2>&1") in ("running", "degraded"):
                break
            time.sleep(1)
        self.sh("cp /target/debug/mdm-agent /opt/mdm-agent")
        self.put("/usr/lib/systemd/system/lab-link.service", LINK.replace("GW", gateway))
        self.put("/etc/systemd/system/vendor.service", VENDOR)
        self.put("/opt/vendor/run", "#!/bin/sh\nexec sleep infinity\n")
        self.sh("chmod 777 /opt/vendor/run; systemctl daemon-reload; "
                f"systemctl enable --now lab-link vendor cups.service cups.socket cups.path {self.ssh}")
        self.gateway = gateway
        self.group = api("/device-groups", {"name": f"Units {name}"})["id"]
        self.policy = api("/policies", {"name": f"Units {name}"})["id"]
        self.id = None

    def sh(self, cmd, stdin=None):
        return run(self.ct, cmd, stdin=stdin)

    def put(self, path, text):
        self.sh(f"mkdir -p {os.path.dirname(path)}; cat > {path}", stdin=text)

    def publish(self, settings):
        return api(f"/policies/{self.policy}/versions", {"settings": settings, "confirm_warnings": True})

    def assign(self, settings):
        v = self.publish(settings)
        if "http_error" in v:
            raise RuntimeError(f"publishing: {v}")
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
        return self.sh(f"{AGENT} sync 2>&1")

    def units(self):
        """Start at boot and running or not, for what the test touches."""
        out = {}
        for u in CUPS + [self.ssh, "lab-link.service", "vendor.service"]:
            out[u] = tuple(self.sh(f"systemctl is-enabled {u} 2>/dev/null; systemctl is-active {u} 2>/dev/null").split())
        return out

    def inventory(self):
        out = self.sh(f"{AGENT} inventory systemd_units 2>/dev/null")
        return json.loads(out[out.index("{"):])

    def report(self, name):
        """(state, detail) of a setting in the device's latest report."""
        r = api(f"/devices/{self.id}/reports?limit=1")
        s = next((s for s in r[0]["settings"] if s["id"] == name), {})
        return s.get("state"), s.get("detail") or ""


def device_run(name, gateway):
    print(f"--- {name}", flush=True)
    d = Device(name, gateway)
    before = d.units()
    ok(all(before[u] == ("enabled", "active") for u in CUPS), f"{name}: CUPS runs with its socket and path {before}")

    # 1. inventory
    inv = d.inventory()
    items = inv.get("items") or inv.get("systemd_units", {}).get("items", [])
    by = {i["name"]: i for i in items}
    cups = by.get("cups.service", {})
    ok(len(items) > 20 and cups.get("startup") == "enabled" and cups.get("state") == "running"
       and {"cups.path", "cups.socket"} <= set(cups.get("triggered_by", [])),
       f"{name}: {len(items)} units, CUPS {cups}")
    ok(not [i for i in by if "@." in i or i.startswith("run-")], f"{name}: no templates or transient units")
    time.sleep(20)
    again = d.inventory()
    second = {i["name"]: i for i in (again.get("items") or again.get("systemd_units", {}).get("items", []))}
    ok(second == by, f"{name}: nothing changed while idle {[k for k in by if second.get(k) != by[k]][:5]}")
    ok(by["vendor.service"].get("findings") == ["writable_program"], f"{name}: the open program is a finding {by['vendor.service']}")
    others = [i["name"] for i in items if set(i.get("findings", [])) & {"writable_unit", "writable_program"} and i["name"] != "vendor.service"]
    ok(not others, f"{name}: no finding on the system's own units {others}")

    d.assign([unit("cups.service", startup="masked", state="stopped")])
    out = d.enroll() + "\n" + d.sync()
    ok(d.id is not None, f"{name}: enrolled")
    if d.id is None:
        raise RuntimeError(out[-300:])

    # 3. blocked with what starts it
    now = d.units()
    ok(all(now[u] == ("masked", "inactive") for u in CUPS), f"{name}: CUPS, its socket and path are blocked {now}")
    d.sync()
    f = api("/services?platform=linux&finding=writable_program")
    ok(any(i["name"] == "vendor.service" for i in f.get("items", [])), f"{name}: the finding is in the fleet view ({f.get('total')})")
    ok(d.report("cups.service")[0] == "compliant", f"{name}: a second round changes nothing {d.report('cups.service')}")
    d.sh("systemctl unmask cups.service cups.socket; systemctl start cups.service")
    ok(d.units()["cups.service"][-1] == "active", f"{name}: started by hand")
    d.sync()
    now = d.units()
    ok(all(now[u] == ("masked", "inactive") for u in CUPS), f"{name}: put back in the next round {now}")

    # 4. critical
    for u in ("dbus.service", "systemd-logind.service", "dbus-org.freedesktop.login1.service", "mydm-agent.service"):
        r = d.publish([unit(u, startup="masked", state="stopped")])
        ok(r.get("http_error") == 400, f"{name}: {u} refused ({r.get('body', r)[:120]})")

    # 5. an admin's unit file, 6. the SSH server under the other name
    other = "sshd.service" if d.ssh == "ssh.service" else d.ssh
    d.assign([unit("vendor.service", startup="masked"), unit(other, startup="disabled", state="stopped"),
              unit("telnet.socket", startup="masked")])
    d.sync()
    ok(d.report("vendor.service")[1].startswith("cannot_mask"), f"{name}: the admin's unit file stays {d.report('vendor.service')}")
    ok("vendor's service" in d.sh("cat /etc/systemd/system/vendor.service"), f"{name}: and is unchanged")
    ok(d.report("telnet.socket") == ("compliant", "absent: telnet.socket is not installed"), f"{name}: not installed is fine {d.report('telnet.socket')}")
    now = d.units()
    ok(now[d.ssh] == ("disabled", "inactive"), f"{name}: {other} turned off {now[d.ssh]} {d.report(other)}")
    ok(all(now[u] == before[u] for u in CUPS), f"{name}: CUPS is back since its setting went {now}")
    d.sync()
    ok(d.report(other)[0] == "compliant", f"{name}: {other} still found after its alias went {d.report(other)}")

    # 7. safe apply
    d.assign([{"type": "mdm.agent_config@1", "id": "default", "value": {"safe_apply_minutes": 1}},
              unit("lab-link.service", startup="disabled", state="stopped")])
    d.sync()
    now = d.units()
    ok(now[d.ssh] == before[d.ssh], f"{name}: {other} is back since its setting went {now[d.ssh]}")
    ok(now["lab-link.service"] == ("disabled", "inactive"), f"{name}: the way to the server is cut {now['lab-link.service']}")
    out = d.sync()
    ok(d.units()["lab-link.service"][-1] == "inactive", f"{name}: not undone at once ({out.splitlines()[-1][:120] if out else ''})")
    time.sleep(65)
    d.sync()  # fails, and enforces the held policy without the server
    ok(d.units()["lab-link.service"] == ("enabled", "active"), f"{name}: undone after a minute without the server {d.units()['lab-link.service']}")
    d.sync()
    ok(d.report("lab-link.service")[1].startswith("rolled_back"), f"{name}: and reported {d.report('lab-link.service')}")

    # 8. nothing left
    d.assign([])
    d.sync()
    ok(d.units() == before, f"{name}: everything is as before {d.units()}")
    wsl(f"podman rm -f {d.ct} >/dev/null 2>&1; podman rmi localhost/{d.ct}:lab >/dev/null 2>&1")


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
    run(CT, f"{env} MDM_API_LISTEN={urllib.parse.urlparse(API).netloc} MDM_ADMIN_TOKENS={ADMIN} MDM_DEFAULT_FEEDS=none MDM_APP_UPDATES_TICK_SECS=0 "
            f"MDM_PUBLIC_URL=http://{gateway}:{PORT} nohup /opt/st/mdm-api > /tmp/api.log 2>&1 &")
    run(CT, f"{env} MDM_DEVICE_LISTEN=0.0.0.0:{PORT} nohup /opt/st/mdm-device > /tmp/device.log 2>&1 &")
    up = False
    for _ in range(60):
        up = "v1" in run(CT, f"curl -fsS {API}/api/versions")
        if up:
            break
        time.sleep(2)
    ok(up, f"branch test server up (devices use {gateway})")
    print("  ", run(CT, f"cd /src && API={API} ADMIN={ADMIN} LAB=.lab-units KEYTOOL=/opt/st/mdm-keytool sh server/deploy/lab-setup.sh 2>&1 | tail -1"))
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
