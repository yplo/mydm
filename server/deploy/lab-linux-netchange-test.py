# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: a new network ends the agent's retry wait on Linux (agent/mdm-agent/src/network.rs,
docs/design/messaging-and-push-mqtt.md "Retry early"), with the real agent running as a service.

    python server/deploy/lab-linux-netchange-test.py build            # in rust:1-bookworm
    python server/deploy/lab-linux-netchange-test.py [ubuntu rocky]
    python server/deploy/lab-linux-netchange-test.py --down

The server (mdm-api 18978, mdm-device 18979, database mdm_netchange_lab) runs in one container on
the Podman machine's network; each device is a container that runs systemd as its first process
with NET_ADMIN in its own network namespace, so its link can go down and up. Run `build` through
scripts/with-build-lock.ps1; the API port reaches this PC only through a tunnel (with-tunnel.py),
since WSL forwards no new ports. Checks on each:

1. the agent runs as a systemd service and syncs;
2. with the link down, rounds fail and the wait between them grows (60 s, 120 s, 240 s, ...);
3. an address that doesn't change the way to the server (one more on the loopback device) is
   not passed on: no round before the wait is over;
4. with the link up again, the agent logs "the network changed" and syncs within seconds,
   long before the wait it was in would have ended.

Not covered: moving the MQTT connection (no broker in this lab).
Prints PASS / FAIL lines and a total; removes its containers and database at the end.
"""
import base64
import json
import os
import re
import shlex
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
LAB = os.path.join(ROOT, ".lab-netchange")
API = "http://127.0.0.1:18978"
PORT = 18979
DB = "mdm_netchange_lab"
CT = "mydm-netchange"
VOL = "mydm-target-netchange"
D = "/var/lib/netchange-agent"
AGENT = f"/opt/mdm-agent --dir {D}"
LOG = "/tmp/agent.log"
OS = {
    "ubuntu": ("docker.io/library/ubuntu:24.04",
               "apt-get update -q >/dev/null; DEBIAN_FRONTEND=noninteractive apt-get install -y -q "
               "systemd systemd-sysv dbus iproute2 ca-certificates"),
    "rocky": ("docker.io/rockylinux/rockylinux:10",
              "dnf install -y -q systemd iproute ca-certificates"),
}
UNIT = f"""[Unit]
Description=MyDM agent (network change lab)
[Service]
Environment=MDM_LOG=info
ExecStart={AGENT} run
StandardOutput=append:{LOG}
StandardError=append:{LOG}
[Install]
WantedBy=multi-user.target
"""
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


def at(line):
    """The time of an agent log line (tracing's RFC 3339 stamp, ANSI colours taken out)."""
    m = re.search(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?)Z", re.sub(r"\x1b\[[0-9;]*m", "", line))
    return datetime.fromisoformat(m.group(1)[:26]).replace(tzinfo=timezone.utc).timestamp() if m else None


class Device:
    def __init__(self, name, gateway):
        self.name, self.ct = name, f"{CT}-{name}"
        image, add = OS[name]
        img = f"localhost/{self.ct}:lab"
        wsl(f"podman rm -f {self.ct} {self.ct}-base >/dev/null 2>&1")
        out = wsl(f"podman run --name {self.ct}-base {image} sh -c {shlex.quote(add)} 2>&1 | tail -3; "
                  f"podman commit -q {self.ct}-base {img} >/dev/null && podman rm -f {self.ct}-base >/dev/null", 1800)
        print("  ", name, out.splitlines()[-1][:90] if out else "", flush=True)
        # NET_ADMIN only for the container's own network namespace: its link goes down and up.
        wsl(f"podman run -d --name {self.ct} --systemd=always --cap-add NET_ADMIN -v {VOL}:/target:ro {img} /sbin/init")
        for _ in range(30):
            if self.sh("systemctl is-system-running 2>&1") in ("running", "degraded"):
                break
            time.sleep(1)
        self.sh("cp /target/debug/mdm-agent /opt/mdm-agent")
        self.gateway = gateway
        self.group = api("/device-groups", {"name": f"Netchange {name}"})["id"]
        self.id = None

    def sh(self, cmd, stdin=None):
        return run(self.ct, cmd, stdin=stdin)

    def enroll(self):
        t = api("/enrollment-tokens", {"platform": "linux", "device_group_id": self.group})["token"]
        # The token goes in a root-only file, never on the command line (AGENTS.md).
        self.sh("umask 077; cat > /root/token", stdin=t + "\n")
        out = self.sh(f"{AGENT} enroll --server http://{self.gateway}:{PORT} --token-file /root/token --allow-http 2>&1; rm -f /root/token")
        self.id = next((d["id"] for d in api("/devices?hide_retired=true")["items"] if d.get("device_group_id") == self.group), None)
        return out

    def log(self):
        return self.sh(f"cat {LOG} 2>/dev/null").splitlines()

    def times(self, what):
        """Times of the log lines that say `what`."""
        return [t for t in (at(line) for line in self.log() if what in line) if t]

    def wait_for(self, what, after, seconds):
        """The first time after `after` the log says `what`, waiting up to `seconds`."""
        end = time.time() + seconds
        while time.time() < end:
            found = [t for t in self.times(what) if t > after]
            if found:
                return found[0]
            time.sleep(2)
        return None

    def now(self):
        return float(self.sh("date +%s.%N"))


def device_run(name, gateway):
    print(f"--- {name}", flush=True)
    d = Device(name, gateway)
    out = d.enroll()
    ok(d.id is not None, f"{name}: enrolled")
    if d.id is None:
        raise RuntimeError(out[-300:])

    # 1. the agent as a service
    d.sh(f"cat > /etc/systemd/system/netchange-agent.service; systemctl daemon-reload; systemctl start netchange-agent",
         stdin=UNIT)
    start = d.now()
    ok(d.wait_for("sync done", start - 1, 120), f"{name}: the agent runs as a service and syncs")

    # 2. the link goes down: rounds fail and the waits grow
    route = d.sh("ip route show default").strip()
    dev = re.search(r"dev (\S+)", route).group(1)
    cut = d.now()
    d.sh(f"ip link set {dev} down")
    # The next round would come with the poll interval: start the service again, so its first
    # round fails at once.
    d.sh("systemctl restart netchange-agent")
    first = d.wait_for("sync failed", cut, 900)
    ok(first is not None, f"{name}: with {dev} down the service's round fails")
    if first is None:
        raise RuntimeError("no failed round: " + " | ".join(d.log()[-5:]))
    third = None
    for _ in range(3):
        fails = [t for t in d.times("sync failed") if t >= first]
        if len(fails) >= 3:
            third = fails[2]
            break
        d.wait_for("sync failed", fails[-1], 400)
    fails = [t for t in d.times("sync failed") if t >= first]
    gaps = [round(b - a) for a, b in zip(fails, fails[1:])]
    ok(len(fails) >= 3 and gaps[-1] > gaps[0], f"{name}: the waits between failed rounds grow ({gaps} s)")

    # 3. a change that isn't a new way to the server
    d.sh("ip addr add 192.0.2.77/32 dev lo")
    noise = d.now()
    time.sleep(40)
    early = [t for t in d.times("sync failed") if t > noise] + [t for t in d.times("the network changed") if t > noise]
    ok(not early, f"{name}: an address that doesn't change the way to the server ends no wait ({len(early)} lines)")
    d.sh("ip addr del 192.0.2.77/32 dev lo")

    # 4. the link comes back: the agent tries at once
    last = max(d.times("sync failed"))
    expected_gap = 2 * gaps[-1] if gaps else 240
    back = d.now()
    d.sh(f"ip link set {dev} up; ip route replace {route}")
    changed = d.wait_for("the network changed", back, 60)
    ok(changed is not None, f"{name}: the agent logs that the network changed"
       + (f", {changed - back:.0f} s after the link came up" if changed else ""))
    synced = d.wait_for("sync done", back, 90)
    took = (synced - back) if synced else None
    timer = last + 0.8 * expected_gap - back
    ok(synced is not None and took < 45 and took < timer,
       f"{name}: it syncs {took if took is None else round(took)} s after the link came up, "
       f"where its wait would have ended in about {round(timer)} s")
    d.sh("systemctl stop netchange-agent")
    wsl(f"podman rm -f {d.ct} >/dev/null 2>&1; podman rmi localhost/{d.ct}:lab >/dev/null 2>&1")


def start():
    """The branch test server in its container, with the PKI."""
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
    run(CT, f"{ENV} MDM_DEVICE_LISTEN=0.0.0.0:{PORT} nohup /opt/st/mdm-device >> /tmp/device.log 2>&1 &")
    up = False
    for _ in range(60):
        up = "v1" in run(CT, f"curl -fsS {API}/api/versions")
        if up:
            break
        time.sleep(2)
    ok(up, f"branch test server up (devices use {gateway})")
    print("  ", run(CT, f"cd /src && API={API} ADMIN={ADMIN} LAB=.lab-netchange KEYTOOL=/opt/st/mdm-keytool sh server/deploy/lab-setup.sh 2>&1 | tail -1"))
    return gateway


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
