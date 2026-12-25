# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: firmware updates on Linux (linux.firmware_updates@1, docs/contracts/v1.md §67) with
real fwupd and its emulated test device, never real hardware.

    python server/deploy/lab-fwupd-test.py build            # in rust:1-bookworm
    python server/deploy/lab-fwupd-test.py [ubuntu rocky suse]
    python server/deploy/lab-fwupd-test.py --down

The server (mdm-api 18886, mdm-device 18887, mdm-staging, database mdm_fwupd_lab) runs in one
container on the Podman machine's network; each device is a container of its own with the
distribution's fwupd. `TestDevices=true` gives it a webcam at version 1.2.2. Staging reads the real
list of the Linux Vendor Firmware Service (2 MB) and fetches the real signed firmware 1.2.4 for that
webcam (fakedevice124.cab, 42 KB). Run `build` through scripts/with-build-lock.ps1. Checks on each:
reported and found; approved, fetched, installed; the device's sources off; going back; a failed
write; a pending restart; everything taken back.

Not covered, because only a real PC shows it: a UEFI update applied at a restart, and the TPM unlock
of an encrypted drive after it.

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
LAB = os.path.join(ROOT, ".lab-fwupd")
API = "http://127.0.0.1:18886"
DB = "mdm_fwupd_lab"
CT = "mydm-fwupd"
VOL = "mydm-fwupd-target"
D = "/var/lib/fwupd-agent"
AGENT = f"/opt/mdm-agent --dir {D}"
CABS = "/usr/share/installed-tests/fwupd"
PART = "b585990a-003e-5270-89d5-3705a17f9a43"
COMPONENT = "org.fwupd.fakedevice.firmware"
OS = {
    "ubuntu": ("docker.io/library/ubuntu:24.04", "export DEBIAN_FRONTEND=noninteractive; apt-get update -q; "
               "apt-get install -y --no-install-recommends fwupd fwupd-tests dbus polkitd ca-certificates"),
    "rocky": ("docker.io/rockylinux/rockylinux:10", "dnf install -y epel-release; dnf install -y fwupd dbus-daemon polkit; "
              "dnf install -y fwupd-tests || dnf install -y --enablerepo=crb,devel fwupd-tests"),
    "suse": ("docker.io/opensuse/tumbleweed:latest", "zypper --non-interactive install --no-recommends fwupd fwupd-tests "
             "dbus-1 dbus-1-daemon polkit"),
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
              f"sh -c 'cargo build --locked -p mdm-api -p mdm-device -p mdm-staging -p mdm-keytool -p mdm-agent --bins 2>&1 | tail -5'",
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


def until(check, seconds=240):
    end = time.time() + seconds
    while True:
        v = check()
        if v or time.time() > end:
            return v
        time.sleep(5)


class Device:
    def __init__(self, name, gateway):
        self.name, self.ct = name, f"{CT}-{name}"
        image, packages = OS[name]
        wsl(f"podman rm -f {self.ct} >/dev/null 2>&1")
        wsl(f"podman run -d --name {self.ct} -v {VOL}:/target:ro {image} sleep infinity", 1200)
        self.sh(f"cp /target/debug/mdm-agent /opt/mdm-agent; ({packages}) >/tmp/packages.log 2>&1")
        self.sh("mkdir -p /run/dbus; dbus-uuidgen --ensure; dbus-daemon --system --fork")
        self.gateway = gateway
        self.group = api("/device-groups", {"name": f"Firmware {name}"})["id"]
        self.id = None

    def sh(self, cmd, stdin=None):
        return run(self.ct, cmd, stdin=stdin)

    def fwupd(self, test=""):
        """Start fwupd again with its emulated device, which is then back at version 1.2.2."""
        self.sh("pkill -x fwupd; sleep 1; printf '[fwupd]\\nTestDevices=true\\n" + test + "' > /etc/fwupd/fwupd.conf; "
                "chmod 640 /etc/fwupd/fwupd.conf; D=$(find /usr/libexec /usr/lib -name fwupd -type f | head -1); "
                "nohup $D > /tmp/fwupd.log 2>&1 & sleep 6")

    def part(self):
        t = self.sh("fwupdmgr get-devices --json 2>/dev/null")
        try:
            return next((d for d in json.loads(t)["Devices"] if d.get("Plugin") == "test"), {})
        except (ValueError, KeyError):
            return {}

    def sources(self):
        t = self.sh("fwupdmgr get-remotes --json 2>/dev/null")
        # Folders on the device itself bring nothing in, so the agent leaves them on.
        return sorted(r["Id"] for r in json.loads(t)["Remotes"]
                      if str(r.get("Enabled")).lower() == "true" and r.get("Kind", "download") == "download")

    def enroll(self):
        t = api("/enrollment-tokens", {"platform": "linux", "device_group_id": self.group})["token"]
        # The token goes in a root-only file, never on the command line (AGENTS.md).
        self.sh("umask 077; cat > /root/token", stdin=t + "\n")
        out = self.sh(f"{AGENT} enroll --server http://{self.gateway}:18887 --token-file /root/token --allow-http 2>&1; rm -f /root/token")
        self.id = next((d["id"] for d in api("/devices?hide_retired=true")["items"] if d.get("device_group_id") == self.group), None)
        return out

    def sync(self):
        return self.sh(f"{AGENT} sync 2>&1")

    def approve(self, release, action="install", **more):
        return api("/firmware/approve", {"release_id": release, "group_id": self.group, "action": action, **more})

    def revoke(self, approval):
        return api(f"/update-approvals/{approval['id']}", method="DELETE")

    def carries(self, release, action):
        """Whether the group's Drivers policy has the release with its file."""
        rows = sql("SELECT v.envelope->>'payload' FROM group_policy_assignments a JOIN policy_versions v "
                   f"ON v.policy_id = a.policy_id AND v.version = a.version WHERE a.group_id = '{self.group}'")
        for row in rows.split():
            try:
                policy = json.loads(base64.urlsafe_b64decode(row + "=" * (-len(row) % 4)))
            except ValueError:
                continue
            for x in policy.get("settings", []):
                if x["type"].startswith("linux.firmware_updates"):
                    if any(f["release_id"] == release and f["action"] == action and f.get("sha256") for f in x["value"]["firmware"]):
                        return True
        return False


def line(out, kind="linux.firmware_updates"):
    return next((ln.strip() for ln in out.splitlines() if kind in ln), out[-300:])


def release(version):
    r = api("/firmware")
    return next((f for f in r.get("firmware", []) if f["release"]["component_id"] == COMPONENT
                 and f["release"]["version"] == version), None), r


def add_older(d):
    """The older release for going back. The LVFS lists only the newest, so its row is written by
    hand, with the file of the distribution's own fwupd-tests package."""
    wsl(f"podman cp {d.ct}:{CABS}/fakedevice123.cab /tmp/mydm-fakedevice123.cab && "
        f"podman cp /tmp/mydm-fakedevice123.cab {CT}:/tmp/123.cab; rm -f /tmp/mydm-fakedevice123.cab")
    up = json.loads(run(CT, f"curl -sS -X POST -H 'Authorization: Bearer {ADMIN}' -H 'Content-Type: application/octet-stream' "
                            f"--data-binary @/tmp/123.cab {API}/api/v1/content"))
    sql("INSERT INTO firmware_releases (tenant_id, release_id, component_id, name, guids, version, version_format, cab_digest, "
        f"size, source, file_sha256) SELECT id, 'lab-123', '{COMPONENT}', 'FakeDevice', ARRAY['{PART}'], '1.2.3', 'triplet', "
        f"'{up['sha256']}', {up['size']}, 'upload', '{up['sha256']}' FROM tenants LIMIT 1 ON CONFLICT DO NOTHING")


def device_run(name, gateway):
    print(f"--- {name}", flush=True)
    d = Device(name, gateway)
    d.fwupd()
    ok(d.part().get("Version") == "1.2.2", f"{name}: fwupd {d.sh('fwupdmgr --version 2>/dev/null | grep -m1 fwupd')[-12:]} has its emulated device")
    before = d.sources()

    # 1. reported, and found in the maker's signed list
    out = d.enroll() + "\n" + d.sync()
    ok(d.id is not None, f"{name}: enrolled")
    if d.id is None:
        raise RuntimeError(out[-300:])
    until(lambda: release("1.2.4")[0])
    found, all_ = release("1.2.4")
    ok(found is not None, f"{name}: staging read the real LVFS list and found 1.2.4 ({all_.get('catalog')})")
    if not found:
        raise RuntimeError("no release")
    ok(found["devices_needing"] >= 1 and d.part().get("Version") == "1.2.2", f"{name}: it is an update here, and nothing is installed unasked")
    new = found["release"]["release_id"]
    c = all_["catalog"]
    # The list is the cached file that is a Zstandard stream; its signature lies beside it.
    files = run(CT, "for f in /tmp/feed-cache/*; do [ \"$(head -c4 $f | od -An -tx1 | tr -d ' ')\" = 28b52ffd ] && "
                    "echo $(sha256sum < $f | cut -c1-64), $(stat -c %s $f) bytes; done; true")
    print(f"   list: https://cdn.fwupd.org/downloads/firmware.xml.zst, read {c.get('checked_at')}, signed by {c.get('signer')}; "
          f"sha256 {files}", flush=True)
    print(f"   firmware: {found['release'].get('url')}, sha256 {found['release'].get('cab_digest')}", flush=True)

    # 2. approved and installed
    a = d.approve(new)
    ok("id" in a, f"{name}: approved {a if 'id' not in a else ''}")
    ok(until(lambda: d.carries(new, "install")), f"{name}: its file was fetched and the group's policy carries it")
    out = d.sync()
    ok(d.part().get("Version") == "1.2.4", f"{name}: installed ({line(out)})")
    ok(d.sources() == [], f"{name}: the device's own sources are off {d.sources()}")

    # 3. going back
    add_older(d)
    r = d.approve("lab-123", "downgrade", from_versions=["1.2.4"])
    ok(r.get("http_error") == 409, f"{name}: approving the way back beside the update is refused")
    d.revoke(a)
    b = d.approve("lab-123", "downgrade", from_versions=["1.2.4"])
    until(lambda: d.carries("lab-123", "downgrade"))
    out = d.sync()
    ok(d.part().get("Version") == "1.2.3", f"{name}: went back ({line(out)})")
    d.sync()
    ok(d.part().get("Version") == "1.2.3", f"{name}: and stays there")
    d.revoke(b)

    # 4. a failed write is told, and not tried again by itself
    d.fwupd("[test]\\nWriteSupported=false\\n")
    d.approve(new)
    until(lambda: d.carries(new, "install"))
    out = d.sync()
    ok("Failed" in line(out) and "supported mode" in line(out), f"{name}: a failed write gives fwupd's reason ({line(out)})")
    d.fwupd()
    out = d.sync()
    ok(d.part().get("Version") == "1.2.2" and "Failed" in line(out), f"{name}: not tried again by itself")

    # 5. approved again: one more attempt, with a device that needs a restart
    d.fwupd("[test]\\nNeedsReboot=true\\n")
    c = d.approve(new)
    time.sleep(15)
    out = d.sync()
    ok("Pending" in line(out) and "restart" in line(out), f"{name}: approved again, waits for a restart ({line(out)})")

    # 6. taken back
    d.fwupd()
    d.revoke(c)
    until(lambda: not d.carries(new, "install"))
    d.sync()
    ok(d.sources() == before, f"{name}: the device's own sources are back {d.sources()}")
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
    run(CT, "apt-get update -q >/dev/null && apt-get install -y -q curl ca-certificates >/dev/null 2>&1; mkdir -p /opt/st /tmp/feed-cache /tmp/content; "
            "for b in mdm-api mdm-device mdm-staging mdm-keytool; do cp /target/debug/$b /opt/st/; done")
    kek = "kek-1:" + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    env = f"MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/{DB} MDM_KEK={kek} MDM_CONTENT_DIR=/tmp/content RUST_LOG=info"
    run(CT, f"{env} MDM_API_LISTEN=127.0.0.1:18886 MDM_ADMIN_TOKENS={ADMIN} MDM_DEFAULT_FEEDS=none MDM_APP_UPDATES_TICK_SECS=10 "
            f"MDM_PUBLIC_URL=http://{gateway}:18887 nohup /opt/st/mdm-api > /tmp/api.log 2>&1 &")
    run(CT, f"{env} MDM_DEVICE_LISTEN=0.0.0.0:18887 nohup /opt/st/mdm-device > /tmp/device.log 2>&1 &")
    run(CT, f"{env} MDM_STAGING_MIGRATE=1 MDM_STAGING_TICK_SECS=10 MDM_FEED_CACHE_DIR=/tmp/feed-cache "
            "nohup sh -c 'sleep 20; exec /opt/st/mdm-staging' > /tmp/staging.log 2>&1 &")
    up = False
    for _ in range(60):
        up = "v1" in run(CT, f"curl -fsS {API}/api/versions")
        if up:
            break
        time.sleep(2)
    ok(up, f"branch test server up (devices use {gateway})")
    print("  ", run(CT, f"cd /src && API={API} ADMIN={ADMIN} LAB=.lab-fwupd KEYTOOL=/opt/st/mdm-keytool sh server/deploy/lab-setup.sh 2>&1 | tail -1"))
    for name in args or list(OS):
        try:
            device_run(name, gateway)
        except Exception as e:  # noqa: BLE001
            ok(False, f"{name}: stopped by {e!r}")
finally:
    if failed:
        print(run(CT, "grep -i 'firmware\\|error' /tmp/staging.log /tmp/api.log | tail -15"), flush=True)
    if "KEEP" not in os.environ:
        down()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
