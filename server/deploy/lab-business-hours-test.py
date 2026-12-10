# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: business hours and activity holds (mdm.update_schedule@1,
docs/design/business-hours-and-activity-aware-updates.md) on Linux, end to end with the real binaries.

    python server/deploy/lab-business-hours-test.py <dir with Linux mdm-api, mdm-device, mdm-keytool, mdm-agent>
    python server/deploy/lab-business-hours-test.py --up <dir>   # only the branch test server (emulator run)
    python server/deploy/lab-business-hours-test.py --down

Starts an ubuntu:24.04 container (podman, host network) that runs a branch test server
(mdm-api 127.0.0.1:18894, mdm-device :18895, database mdm_quiet_lab) and the agent under
libfaketime, so the deadline can be reached by moving the agent's clock. `shutdown` in the
container is a script that only writes down how it was called. Checks:

1. a first install is never held, even in business hours (lab app 1.0.0 from the content store);
2. in business hours the upgrade to 1.1.0 is held and reported pending with the reason; a pending
   restart (/run/reboot-required) and a `reboot` command with `when: allowed` wait too;
3. three hours later (past `max_deferral_hours` 2) the upgrade installs and the restart starts;
4. without business hours, a user-activity report over the local socket (`activity`, idle 5 s) holds
   the upgrade to 1.2.0, and an idle report lets it through; Status.activity_wanted is set.

Prints PASS / FAIL lines and a total; removes the container and database at the end.
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
LAB = os.path.join(ROOT, ".lab-quiet")
API = "http://127.0.0.1:18894"
DB = "mdm_quiet_lab"
CT = "mydm-quiet"
FT = "/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1"
SOCK = "/run/quiet-agent.sock"
D = "/var/lib/quiet-agent"
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def wsl(cmd, timeout=900):
    r = subprocess.run(["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--", "sh", "-c", cmd],
                       capture_output=True, text=True, timeout=timeout)
    return (r.stdout + r.stderr).strip()


def ct(cmd, timeout=900):
    return wsl(f"podman exec {CT} sh -c {json.dumps(cmd)}", timeout)


def wslpath(p):
    p = os.path.abspath(p).replace("\\", "/")
    return "/mnt/" + p[0].lower() + p[2:]


def down():
    wsl(f"podman rm -f {CT} >/dev/null 2>&1; podman exec mdm-db psql -U mdm -d mdm -c 'DROP DATABASE IF EXISTS {DB} WITH (FORCE)'")


def api(path, body=None, method=None):
    admin = open(os.path.join(LAB, "admin.txt")).read().strip()
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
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

SHUTDOWN = "#!/bin/sh\necho \"$@\" >> /tmp/shutdown.log\n"

# A tiny package in three versions, made with dpkg-deb in the container.
MKDEB = r"""set -e
for v in 1.0.0 1.1.0 1.2.0; do
  d=/tmp/deb-$v; rm -rf $d; mkdir -p $d/DEBIAN $d/usr/share/mydm-quiet-app
  printf 'Package: mydm-quiet-app\nVersion: %s\nArchitecture: all\nMaintainer: lab <lab@example.org>\nDescription: business hours lab app\n' $v > $d/DEBIAN/control
  echo $v > $d/usr/share/mydm-quiet-app/version
  dpkg-deb --build -Zgzip $d /tmp/mydm-quiet-app_${v}_all.deb >/dev/null
done"""


def sock(req):
    out = ct("python3 /opt/qh/call.py " + "'" + json.dumps(dict(req, v=1)) + "'")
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
    return ct("cat /usr/share/mydm-quiet-app/version 2>/dev/null || true").strip()


def setting(kind, sid=None):
    s = (sock({"op": "status", "brief": True}).get("status") or {})
    for x in s.get("settings", []):
        if x.get("type", "").startswith(kind) and (sid is None or x.get("id") == sid):
            return x
    return None


def sync():
    time.sleep(11)  # sync_now is limited to one every 10 s
    sock({"op": "sync_now"})


def upload(v):
    out = ct(f"curl -fsS -H 'Authorization: Bearer {ADMIN}' -H 'Content-Type: application/octet-stream' "
             f"--data-binary @/tmp/mydm-quiet-app_{v}_all.deb {API}/api/v1/content")
    return json.loads(out)["sha256"]


def app(v, sha):
    return {"type": "desktop.applications@1", "id": "quiet-app", "value": {
        "name": "Business hours lab app", "action": "install", "format": "deb", "package_name": "mydm-quiet-app",
        "version": v, "uninstall_on_removal": True, "mdm": {"sha256": sha}}}


def publish(settings):
    # The local status shows plugin details only with show_settings "full".
    ui = {"type": "mdm.agent_ui@1", "value": {"show_settings": "full"}}
    v = api(f"/policies/{PID}/versions", {"settings": settings + [ui]})
    ok("http_error" not in (v or {}), f"policy version published ({str(v)[:100]})")
    api(f"/device-groups/{GID}/policies", {"assignments": [{"policy_id": PID, "version": v.get("version"), "priority": 10}]}, "PUT")


ALL_DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
BUSINESS = {"business_hours": [{"days": ALL_DAYS, "start": "00:00", "end": "00:00"}], "max_deferral_hours": 2,
         "restart": "when_allowed", "restart_warning_minutes": 1}

if len(sys.argv) > 1 and sys.argv[1] == "--down":
    down()
    sys.exit(0)
server_only = sys.argv[1] == "--up"
bins = os.path.abspath(sys.argv[-1])
os.makedirs(LAB, exist_ok=True)
if not os.path.exists(os.path.join(LAB, "admin.txt")):
    open(os.path.join(LAB, "admin.txt"), "w").write(os.urandom(32).hex())
ADMIN = open(os.path.join(LAB, "admin.txt")).read().strip()
open(os.path.join(LAB, "call.py"), "w", newline="\n").write(CLIENT)
open(os.path.join(LAB, "shutdown"), "w", newline="\n").write(SHUTDOWN)
open(os.path.join(LAB, "mkdeb.sh"), "w", newline="\n").write(MKDEB)
try:
    down()
    wsl(f"podman exec mdm-db psql -U mdm -d mdm -c 'CREATE DATABASE {DB} OWNER mdm'")
    wsl(f"podman run -d --name {CT} --network host -v {wslpath(bins)}:/opt/bin:ro -v {wslpath(ROOT)}:/src "
        f"docker.io/library/ubuntu:24.04 sleep infinity")
    ct("apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q curl python3 faketime >/dev/null 2>&1; "
       "mkdir -p /opt/qh && cp /opt/bin/* /opt/qh/ && chmod +x /opt/qh/* && cp /src/.lab-quiet/call.py /opt/qh/ && "
       "cp /src/.lab-quiet/shutdown /usr/sbin/shutdown && chmod +x /usr/sbin/shutdown && sh /src/.lab-quiet/mkdeb.sh", timeout=1200)
    ok("libfaketime" in ct(f"ls {FT}") and "1.2.0" in ct("ls /tmp/*.deb"), "container ready (libfaketime, three package versions)")
    kek = "kek-1:" + __import__("base64").urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    env = f"MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:{os.environ.get('MYDM_DB_PORT', '5432')}/{DB} MDM_KEK={kek} MDM_CONTENT_DIR=/tmp/content RUST_LOG=info"
    ct(f"mkdir -p /tmp/content && {env} MDM_API_LISTEN=127.0.0.1:18894 MDM_ADMIN_TOKENS={ADMIN} MDM_APP_UPDATES_TICK_SECS=0 "
       f"MDM_PUBLIC_URL=http://127.0.0.1:18895 nohup /opt/qh/mdm-api > /tmp/api.log 2>&1 &")
    ct(f"{env} MDM_DEVICE_LISTEN=127.0.0.1:18895 nohup /opt/qh/mdm-device > /tmp/device.log 2>&1 &")
    ok(bool(wait("the API", lambda: "v1" in ct(f"curl -fsS {API}/api/versions"), seconds=120)), "branch test server up")
    print("  " + ct(f"cd /src && API={API} ADMIN={ADMIN} LAB=.lab-quiet KEYTOOL=/opt/qh/mdm-keytool sh server/deploy/lab-setup.sh 2>&1 | tail -1"))
    if server_only:
        print(f"up: API {API}, device http://127.0.0.1:18895 (emulator: http://10.0.2.2:18895), token in {LAB}/admin.txt")
        sys.exit(0)
    sha = {v: upload(v) for v in ("1.0.0", "1.1.0", "1.2.0")}
    GID = api("/device-groups", {"name": "Business hours lab"})["id"]
    PID = api("/policies", {"name": "Business hours"})["id"]

    # ---- 1. A first install is never held ----
    publish([app("1.0.0", sha["1.0.0"]), {"type": "mdm.update_schedule@1", "value": BUSINESS}])
    t = api("/enrollment-tokens", {"platform": "linux", "device_group_id": GID})
    print("  " + ct(f"/opt/qh/mdm-agent --dir {D} enroll --server http://127.0.0.1:18895 --token {t['token']} --allow-http 2>&1 | tail -1"))
    clock("+0")
    ct(f"cd /tmp && LD_PRELOAD={FT} FAKETIME_TIMESTAMP_FILE=/tmp/ft FAKETIME_NO_CACHE=1 DONT_FAKE_MONOTONIC=1 "
       f"MDM_AGENT_SOCKET={SOCK} nohup /opt/qh/mdm-agent --dir {D} run > /tmp/agent.log 2>&1 &")
    dev = ct(f"sed -n 's/.*\"device_id\": *\"\\([^\"]*\\)\".*/\\1/p' {D}/state.json | head -1")
    ok(len(dev) == 36, f"enrolled ({dev})")
    ok(wait("the first install", lambda: installed() == "1.0.0") is not None, "first install of 1.0.0 goes ahead in business hours")
    us = wait("the schedule's report", lambda: setting("mdm.update_schedule"))
    ok(us is not None and us.get("state") == "compliant", f"mdm.update_schedule@1 reported compliant ({us})")

    # ---- 2. In business hours: upgrade, pending restart and a restart command wait ----
    ct("touch /run/reboot-required")
    publish([app("1.1.0", sha["1.1.0"]), {"type": "mdm.update_schedule@1", "value": BUSINESS}])
    sync()
    held = wait("the hold", lambda: (lambda s: s if s and "held: business hours" in (s.get("detail") or "") else None)(
        setting("desktop.applications", "quiet-app")), seconds=120)
    ok(held is not None and held.get("state") == "pending", f"upgrade to 1.1.0 held and pending ({held})")
    ok(installed() == "1.0.0", "1.0.0 still installed")
    us = setting("mdm.update_schedule")
    ok(us is not None and "holding back" in (us.get("detail") or ""), f"the schedule says what it holds ({(us or {}).get('detail')})")
    c = api(f"/devices/{dev}/commands", {"type": "reboot", "params": {"when": "allowed"}})
    sync()
    done = wait("the reboot ack", lambda: next((x for x in (api(f"/devices/{dev}/commands") or [])
                                                if x.get("id") == c.get("id") and x.get("status") not in ("pending", "sent")), None), seconds=120)
    ok(done is not None and done.get("status") in ("done", "completed", "succeeded") and "waits" in (done.get("result_detail") or ""),
       f"reboot when allowed acknowledged, waiting ({(done or {}).get('status')}: {(done or {}).get('result_detail')})")
    ok(ct("cat /tmp/shutdown.log 2>/dev/null || true") == "", "no restart in business hours")

    # ---- 3. Past the deferral limit everything goes ahead ----
    clock("+3h")
    sync()
    ok(wait("the deadline install", lambda: installed() == "1.1.0") is not None, "three hours later the deadline installs 1.1.0")
    sd = wait("the restart", lambda: ct("cat /tmp/shutdown.log 2>/dev/null || true"), seconds=90)
    ok(bool(sd) and "-r +1" in sd, f"the restart starts with a one-minute warning ({sd})")
    ok(ct(f"grep -c started_boot {D}/restart.json 2>/dev/null || true").strip() not in ("", "0"), "the started restart is written down")

    # ---- 4. Activity holds, without business hours ----
    busy = {"max_deferral_hours": 2, "hold_while": {"user_active_minutes": 10}}
    publish([app("1.1.0", sha["1.1.0"]), {"type": "mdm.update_schedule@1", "value": busy}])
    sync()
    st = wait("activity_wanted", lambda: (sock({"op": "status", "brief": True}).get("status") or {}).get("activity_wanted"), seconds=90)
    ok(st is True, "Status.activity_wanted set for the tray")
    r = sock({"op": "activity", "activity": {"idle_secs": 5, "fullscreen": False, "call": False}})
    ok(r.get("v") == 1 and "error" not in r, f"activity report accepted ({r})")
    publish([app("1.2.0", sha["1.2.0"]), {"type": "mdm.update_schedule@1", "value": busy}])
    sync()
    held = wait("the activity hold", lambda: (lambda s: s if s and "in use" in (s.get("detail") or "") else None)(
        setting("desktop.applications", "quiet-app")), seconds=120)
    ok(held is not None and installed() == "1.1.0", f"upgrade to 1.2.0 held while the user is active ({(held or {}).get('detail')})")
    sock({"op": "activity", "activity": {"idle_secs": 3600}})
    sync()
    ok(wait("the idle install", lambda: installed() == "1.2.0") is not None, "an idle user lets 1.2.0 install")
    app_state = setting("desktop.applications", "quiet-app")
    ok(app_state is not None and app_state.get("state") in ("compliant", "applied"), f"the app is compliant again ({app_state})")
finally:
    if server_only and failed == 0:
        os._exit(0)
    try:
        print("--- agent log tail ---\n" + ct("tail -n 8 /tmp/agent.log"))
    except Exception:
        pass
    down()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
