# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the agent storage job and log controls (mdm.agent_storage@1,
docs/design/storage-limits-and-logging-controls.md "Agent storage job") on Linux, end to end with
the real binaries.

    python server/deploy/lab-agent-storage-test.py build   # server and agent in rust:1-bookworm
    python server/deploy/lab-agent-storage-test.py         # the run
    python server/deploy/lab-agent-storage-test.py --down

`build` compiles mdm-api, mdm-device, mdm-keytool and mdm-agent (debug) in
docker.io/library/rust:1-bookworm, target in the podman volume mydm-storage-target, 4 jobs at nice 10.
The run starts a debian:bookworm container (podman, host network) with a branch test server
(mdm-api 127.0.0.1:18896, mdm-device :18897, database mdm_storage_lab) and the agent under
libfaketime, so the hourly check and the end of the debug period come by moving the agent's clock.
Checks:

1. a log in the agent's log folder older than `log_retention_days` is deleted, a fresh one and a
   file that isn't a log stay;
2. with a 1 MB budget the installer of the installed lab app (3 MB) is deleted, the app stays
   compliant and the installer is not downloaded again in later rounds;
3. `debug_until` an hour ahead gives debug lines from the agent; once the clock passes it, they stop;
4. the agent's report reaches the server: `GET /api/v1/storage/devices` lists the device with its
   budget and what it holds;
5. the app removed by hand is reported pending, its installer comes back and it is installed again.

Prints PASS / FAIL lines and a total; removes the container and database at the end.
"""
import datetime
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
LAB = os.path.join(ROOT, ".lab-storage")
API = "http://127.0.0.1:18896"
DEVICE = "http://127.0.0.1:18897"
DB = "mdm_storage_lab"
CT = "mydm-storage"
VOL = "mydm-storage-target"
FT = "/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1"
SOCK = "/run/storage-agent.sock"
D = "/var/lib/storage-agent"
LOGS = "/var/log/mydm"
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def wsl(cmd, timeout=900):
    r = subprocess.run(["wsl", "-d", "podman-machine-default", "-u", "root", "-e", "sh", "-c", cmd],
                       capture_output=True, text=True, timeout=timeout)
    return (r.stdout + r.stderr).strip()


def ct(cmd, timeout=900):
    return wsl(f"podman exec {CT} sh -c {shlex.quote(cmd)}", timeout)


def wslpath(p):
    p = os.path.abspath(p).replace("\\", "/")
    return "/mnt/" + p[0].lower() + p[2:]


def build():
    cmd = (f"nice -n 10 podman run --rm -e CARGO_BUILD_JOBS=4 -e CARGO_TARGET_DIR=/target "
           f"-v {wslpath(ROOT)}:/src -v mydm-cargo:/usr/local/cargo/registry -v {VOL}:/target "
           f"-w /src/server docker.io/library/rust:1-bookworm "
           f"sh -c 'cargo build --locked -p mdm-api -p mdm-device -p mdm-keytool -p mdm-agent --bins 2>&1 | tail -5'")
    print(wsl(cmd, timeout=7200))


def down():
    wsl(f"podman rm -f {CT} >/dev/null 2>&1; podman exec mdm-db psql -U mdm -d mdm -c 'DROP DATABASE IF EXISTS {DB} WITH (FORCE)'")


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


CLIENT = r"""import socket,sys
s=socket.socket(socket.AF_UNIX);s.connect('%s');s.sendall(sys.argv[1].encode()+b'\n')
b=b''
while not b.endswith(b'\n'):
  c=s.recv(65536)
  if not c: break
  b+=c
print(b.decode().strip())""" % SOCK

# A lab package of about 3 MB (random bytes don't compress), made with dpkg-deb in the container.
MKDEB = r"""set -e
d=/tmp/deb; rm -rf $d; mkdir -p $d/DEBIAN $d/usr/share/mydm-storage-app
printf 'Package: mydm-storage-app\nVersion: 1.0.0\nArchitecture: all\nMaintainer: lab <lab@example.org>\nDescription: storage lab app\n' > $d/DEBIAN/control
head -c 3000000 /dev/urandom > $d/usr/share/mydm-storage-app/blob
echo 1.0.0 > $d/usr/share/mydm-storage-app/version
dpkg-deb --build -Zgzip $d /tmp/mydm-storage-app_1.0.0_all.deb >/dev/null"""


def sock(req):
    out = ct("python3 /opt/st/call.py " + "'" + json.dumps(dict(req, v=1)) + "'")
    try:
        return json.loads(out.splitlines()[-1])
    except (ValueError, IndexError):
        return {"result": "client", "message": out[-300:]}


def clock(offset):
    ct(f"echo '{offset}' > /tmp/ft")


def wait(what, f, seconds=180, every=5):
    end = time.time() + seconds
    while time.time() < end:
        r = f()
        if r:
            return r
        time.sleep(every)
    print("  (timed out waiting for " + what + ")", flush=True)
    return None


def installed():
    return ct("cat /usr/share/mydm-storage-app/version 2>/dev/null || true").strip()


def setting(kind, sid=None):
    s = (sock({"op": "status", "brief": True}).get("status") or {})
    for x in s.get("settings", []):
        if x.get("type", "").startswith(kind) and (sid is None or x.get("id") == sid):
            return x
    return None


def sync():
    time.sleep(11)  # sync_now is limited to one every 10 s
    sock({"op": "sync_now"})


def cached():
    return ct(f"ls {D}/content 2>/dev/null | wc -l").strip()


def debug_lines():
    return int(ct("grep -c ' DEBUG ' /tmp/agent.log || true").strip() or 0)


if len(sys.argv) > 1 and sys.argv[1] == "--down":
    down()
    sys.exit(0)
if len(sys.argv) > 1 and sys.argv[1] == "build":
    build()
    sys.exit(0)
os.makedirs(LAB, exist_ok=True)
if not os.path.exists(os.path.join(LAB, "admin.txt")):
    open(os.path.join(LAB, "admin.txt"), "w").write(os.urandom(32).hex())
ADMIN = open(os.path.join(LAB, "admin.txt")).read().strip()
open(os.path.join(LAB, "call.py"), "w", newline="\n").write(CLIENT)
open(os.path.join(LAB, "mkdeb.sh"), "w", newline="\n").write(MKDEB)
try:
    down()
    wsl(f"podman exec mdm-db psql -U mdm -d mdm -c 'CREATE DATABASE {DB} OWNER mdm'")
    wsl(f"podman run -d --name {CT} --network host -v {VOL}:/target:ro -v {wslpath(ROOT)}:/src "
        f"docker.io/library/debian:bookworm sleep infinity")
    ct("apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q curl python3 faketime >/dev/null 2>&1; "
       "mkdir -p /opt/st && for b in mdm-api mdm-device mdm-keytool mdm-agent; do cp /target/debug/$b /opt/st/; done && "
       "cp /src/.lab-storage/call.py /opt/st/ && sh /src/.lab-storage/mkdeb.sh", timeout=1200)
    ok("libfaketime" in ct(f"ls {FT}") and "mydm-storage-app" in ct("ls /tmp/*.deb"), "container ready (libfaketime, 3 MB lab package)")
    kek = "kek-1:" + __import__("base64").urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    env = f"MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/{DB} MDM_KEK={kek} MDM_CONTENT_DIR=/tmp/content RUST_LOG=info"
    ct(f"mkdir -p /tmp/content && {env} MDM_API_LISTEN=127.0.0.1:18896 MDM_ADMIN_TOKENS={ADMIN} MDM_APP_UPDATES_TICK_SECS=0 "
       f"MDM_PUBLIC_URL={DEVICE} nohup /opt/st/mdm-api > /tmp/api.log 2>&1 &")
    ct(f"{env} MDM_DEVICE_LISTEN=127.0.0.1:18897 nohup /opt/st/mdm-device > /tmp/device.log 2>&1 &")
    ok(bool(wait("the API", lambda: "v1" in ct(f"curl -fsS {API}/api/versions"), seconds=120)), "branch test server up")
    print("  " + ct(f"cd /src && API={API} ADMIN={ADMIN} LAB=.lab-storage KEYTOOL=/opt/st/mdm-keytool sh server/deploy/lab-setup.sh 2>&1 | tail -1"))
    sha = json.loads(ct(f"curl -fsS -H 'Authorization: Bearer {ADMIN}' -H 'Content-Type: application/octet-stream' "
                        f"--data-binary @/tmp/mydm-storage-app_1.0.0_all.deb {API}/api/v1/content"))["sha256"]
    GID = api("/device-groups", {"name": "Storage lab"})["id"]
    PID = api("/policies", {"name": "Storage"})["id"]

    # Logs the agent finds in its log folder: one past retention, one fresh, one not a log.
    ct(f"mkdir -p {LOGS} && echo old > {LOGS}/install-old.log && touch -d '200 days ago' {LOGS}/install-old.log && "
       f"echo new > {LOGS}/install-new.log && echo keep > {LOGS}/notes.txt && touch -d '200 days ago' {LOGS}/notes.txt")

    debug_until = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    storage = {"type": "mdm.agent_storage@1", "value": {
        "log_level": "info", "debug_until": debug_until, "log_retention_days": 90, "fixed_mb": 1, "min_free_mb": 0}}
    app = {"type": "desktop.applications@1", "id": "storage-app", "value": {
        "name": "Storage lab app", "action": "install", "format": "deb", "package_name": "mydm-storage-app",
        "version": "1.0.0", "uninstall_on_removal": True, "mdm": {"sha256": sha}}}
    ui = {"type": "mdm.agent_ui@1", "value": {"show_settings": "full"}}
    v = api(f"/policies/{PID}/versions", {"settings": [app, storage, ui]})
    ok("http_error" not in (v or {}), f"policy with mdm.agent_storage@1 published ({str(v)[:100]})")
    api(f"/device-groups/{GID}/policies", {"assignments": [{"policy_id": PID, "version": v.get("version"), "priority": 10}]}, "PUT")

    t = api("/enrollment-tokens", {"platform": "linux", "device_group_id": GID})
    print("  " + ct(f"/opt/st/mdm-agent --dir {D} enroll --server {DEVICE} --token {t['token']} --allow-http > /tmp/enroll.log 2>&1; tail -1 /tmp/enroll.log"))
    clock("+0")
    ct(f"cd /tmp && LD_PRELOAD={FT} FAKETIME_TIMESTAMP_FILE=/tmp/ft FAKETIME_NO_CACHE=1 DONT_FAKE_MONOTONIC=1 "
       f"NO_COLOR=1 MDM_AGENT_SOCKET={SOCK} nohup /opt/st/mdm-agent --dir {D} run > /tmp/agent.log 2>&1 &")
    dev = ct(f"sed -n 's/.*\"device_id\": *\"\\([^\"]*\\)\".*/\\1/p' {D}/state.json | head -1")
    ok(len(dev) == 36, f"enrolled ({dev})")

    # ---- 1 and 2: first round installs, then the check prunes ----
    ok(wait("the install", lambda: installed() == "1.0.0") is not None, "lab app installed from the content store")
    ok(wait("the storage check", lambda: "storage budget" in ct("cat /tmp/enroll.log /tmp/agent.log")) is not None,
       "the storage check pruned (warning in the log; enrolling already runs the first round)")
    ok(ct(f"test -e {LOGS}/install-old.log && echo yes || echo no") == "no", "the log past its retention is deleted")
    ok(ct(f"ls {LOGS}") .split() == ["install-new.log", "notes.txt"], f"the fresh log and the other file stay ({ct(f'ls {LOGS}')})")
    ok(cached() == "0", f"the installer of the installed app is deleted (content cache: {cached()} files)")
    ok(sha in ct(f"cat {D}/storage.json"), "the eviction is written down (storage.json)")
    a = setting("desktop.applications", "storage-app")
    ok(a is not None and a.get("state") in ("compliant", "applied"), f"the app stays compliant ({a})")
    s = setting("mdm.agent_storage")
    ok(s is not None and s.get("state") == "compliant", f"mdm.agent_storage@1 reported compliant ({s})")

    # ---- 3a: debug period ----
    ok(debug_lines() > 0, f"debug lines while debug_until is ahead ({debug_lines()})")

    sync()
    sync()
    a = setting("desktop.applications", "storage-app")
    ok(cached() == "0" and a is not None and a.get("state") in ("compliant", "applied"),
       f"two rounds later the installer is not downloaded again ({cached()} files, {a and a.get('state')})")

    # ---- 3b and 4: past the debug period; the next inventory carries the report ----
    clock("+7h")
    sync()
    time.sleep(20)
    before = debug_lines()
    sync()
    sync()
    after = debug_lines()
    ok(after == before, f"no debug lines once debug_until has passed ({before} -> {after})")
    sync()
    rows = wait("the device's storage on the server", lambda: (lambda r: r if r and r.get("reporting") == 1 else None)(
        api("/storage/devices")), seconds=120)
    item = ((rows or {}).get("items") or [{}])[0]
    ok(rows is not None and rows.get("devices") == 1 and item.get("device_id") == dev,
       f"GET /storage/devices lists the device ({str(rows)[:300]})")
    ok(item.get("limit_bytes") == 1 << 20 and item.get("own_bytes", 0) > 0 and item.get("checked_at"),
       f"with its budget and what it holds (limit {item.get('limit_bytes')}, holds {item.get('own_bytes')})")

    # ---- 5: the app removed by hand comes back ----
    ct("dpkg -r mydm-storage-app >/dev/null 2>&1")
    ok(installed() == "", "lab app removed by hand")
    for _ in range(4):
        sync()
        if installed() == "1.0.0":
            break
    ok(wait("the reinstall", lambda: installed() == "1.0.0", seconds=120) is not None,
       "the installer is downloaded again and the app reinstalled")
    a = setting("desktop.applications", "storage-app")
    ok(a is not None and a.get("state") in ("compliant", "applied"), f"the app is compliant again ({a})")
finally:
    try:
        print("--- agent log tail ---\n" + ct("grep -v ' DEBUG ' /tmp/agent.log | tail -n 8"))
    except Exception:
        pass
    down()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
