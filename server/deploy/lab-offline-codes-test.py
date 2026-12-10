# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: offline codes with a wrong device clock (docs/contracts/v1.md §27,
docs/OFFLINE-CODES.md) on Linux, end to end with the real binaries.

    python server/deploy/lab-offline-codes-test.py <dir with Linux mdm-api, mdm-device, mdm-keytool, mdm-agent>
    python server/deploy/lab-offline-codes-test.py --up <dir>   # only the branch test server (emulator run)
    python server/deploy/lab-offline-codes-test.py --down

Starts an ubuntu:24.04 container (podman, host network) that runs a branch test server
(mdm-api 127.0.0.1:18870, mdm-device :18871, database mdm_offcodes_lab) and the agent. The agent
runs under libfaketime, so its date and time can be set years off and moved while it runs without
touching any real clock; its monotonic clock stays real, as on a device. Two rounds:

1. challenge codes: wrong break-glass codes lock the prompt; moving the clock back ten years and
   restarting the agent leave it locked; a minute later it opens; a challenge made with the clock ten
   years back is answered with the clock ten years ahead, and the device unenrolls and is retired;
2. break-glass: a fresh enrollment escrows a code, an admin views it with a second factor
   (lab-vault-view.py), and it unenrolls the device with the clock ten years ahead.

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
LAB = os.path.join(ROOT, ".lab-offcodes")
API = "http://127.0.0.1:18870"
DB = "mdm_offcodes_lab"
CT = "mydm-offcodes"
FT = "/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1"
SOCK = "/run/offcodes-signin.sock"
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
    """A shell command in the test container."""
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


CLIENT = r"""import socket,sys,json
s=socket.socket(socket.AF_UNIX);s.connect('%s');s.sendall(sys.argv[1].encode()+b'\n')
b=b''
while not b.endswith(b'\n'):
  c=s.recv(65536)
  if not c: break
  b+=c
print(b.decode().strip())""" % SOCK


def sock(req):
    out = ct("python3 /opt/oc/call.py " + "'" + json.dumps(dict(req, v=1)) + "'")
    try:
        return json.loads(out.splitlines()[-1])
    except (ValueError, IndexError):
        return {"result": "client", "message": out[-300:]}


def clock(offset):
    """The agent's date and time: '+0', '+3650d', '-3650d' (libfaketime, read on every call)."""
    ct(f"echo '{offset}' > /tmp/ft")


def start_agent(d):
    ct(f"cd /tmp && LD_PRELOAD={FT} FAKETIME_TIMESTAMP_FILE=/tmp/ft FAKETIME_NO_CACHE=1 DONT_FAKE_MONOTONIC=1 "
       f"MDM_SIGNIN_SOCKET={SOCK} MDM_AGENT_SOCKET=/run/offcodes-agent.sock "
       f"nohup /opt/oc/mdm-agent --dir {d} run > /tmp/agent-{os.path.basename(d)}.log 2>&1 &")


def stop_agent():
    ct("pkill -f '/opt/oc/mdm-agent' ; sleep 1")


def wait(what, f, seconds=180, every=5):
    end = time.time() + seconds
    while time.time() < end:
        r = f()
        if r:
            return r
        time.sleep(every)
    print("  (timed out waiting for " + what + ")", flush=True)
    return None


def enroll(gid, name):
    t = api("/enrollment-tokens", {"platform": "linux", "device_group_id": gid})
    d = f"/var/lib/oc-{name}"
    print("  " + ct(f"/opt/oc/mdm-agent --dir {d} enroll --server http://127.0.0.1:18871 --token {t['token']} --allow-http 2>&1 | tail -1"))
    clock("+0")
    start_agent(d)
    dev = ct(f"sed -n 's/.*\"device_id\": *\"\\([^\"]*\\)\".*/\\1/p' {d}/state.json | head -1")
    return d, dev


def armed(dev):
    c = api(f"/devices/{dev}/credentials")
    vs = [v for v in (c or {}).get("versions", []) if v.get("account") == "breakglass:unenroll" and v.get("status") == "applied"]
    return vs or None


def retired(dev):
    d = api(f"/devices/{dev}")
    return d if d and d.get("status") == "retired" else None


if len(sys.argv) > 1 and sys.argv[1] == "--down":
    down()
    sys.exit(0)
server_only = sys.argv[1] == "--up"
bins = os.path.abspath(sys.argv[-1])
os.makedirs(LAB, exist_ok=True)
for f, gen in (("admin.txt", lambda: os.urandom(32).hex()),):
    if not os.path.exists(os.path.join(LAB, f)):
        open(os.path.join(LAB, f), "w").write(gen())
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
open(os.path.join(LAB, "call.py"), "w", newline="\n").write(CLIENT)
try:
    down()
    wsl(f"podman exec mdm-db psql -U mdm -d mdm -c 'CREATE DATABASE {DB} OWNER mdm'")
    wsl(f"podman run -d --name {CT} --network host -v {wslpath(bins)}:/opt/bin:ro -v {wslpath(ROOT)}:/src "
        f"docker.io/library/ubuntu:24.04 sleep infinity")
    ct("apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q curl python3 faketime >/dev/null 2>&1; "
       "mkdir -p /opt/oc && cp /opt/bin/* /opt/oc/ && chmod +x /opt/oc/* && cp /src/.lab-offcodes/call.py /opt/oc/", timeout=1200)
    ok("libfaketime" in ct(f"ls {FT}"), "libfaketime in the container")
    kek = "kek-1:" + __import__("base64").urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    env = (f"MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:{os.environ.get('MYDM_DB_PORT', '5432')}/{DB} MDM_KEK={kek} MDM_CONTENT_DIR=/tmp/content "
           f"RUST_LOG=info")
    ct(f"mkdir -p /tmp/content && {env} MDM_API_LISTEN=127.0.0.1:18870 MDM_ADMIN_TOKENS={admin} MDM_APP_UPDATES_TICK_SECS=0 "
       f"MDM_PUBLIC_URL=http://127.0.0.1:18871 nohup /opt/oc/mdm-api > /tmp/api.log 2>&1 &")
    ct(f"{env} MDM_DEVICE_LISTEN=127.0.0.1:18871 nohup /opt/oc/mdm-device > /tmp/device.log 2>&1 &")
    up = wait("the API", lambda: "v1" in ct("curl -fsS http://127.0.0.1:18870/api/versions"), seconds=120)
    ok(bool(up), "branch test server up")
    print("  " + ct(f"cd /src && API={API} ADMIN={admin} LAB=.lab-offcodes KEYTOOL=/opt/oc/mdm-keytool sh server/deploy/lab-setup.sh 2>&1 | tail -1"))

    if server_only:
        # A fresh database: a viewer account remembered from an earlier run is gone.
        if os.path.exists(os.path.join(LAB, "vault-user.json")):
            os.remove(os.path.join(LAB, "vault-user.json"))
        print(f"up: API {API}, device http://127.0.0.1:18871 (emulator: http://10.0.2.2:18871), token in {LAB}/admin.txt")
        sys.exit(0)
    g = api("/device-groups", {"name": "Offline codes lab"})
    gid = g["id"]
    p = api("/policies", {"name": "Offline codes"})
    v = api(f"/policies/{p['id']}/versions", {"settings": [{"type": "mdm.offline_codes@1", "value": {
        "actions": ["unenroll"], "breakglass": ["unenroll"], "after_view_grace_hours": 1}}]})
    ok("http_error" not in (v or {}), f"policy with mdm.offline_codes@1 published ({str(v)[:120]})")
    api(f"/device-groups/{gid}/policies", {"assignments": [{"policy_id": p["id"], "version": 1, "priority": 10}]}, "PUT")

    # ---- Round 1: lockout and a challenge code across clock jumps ----
    d1, dev1 = enroll(gid, "one")
    ok(len(dev1) == 36, f"enrolled ({dev1})")
    ok(wait("the break-glass escrow", lambda: armed(dev1)) is not None, "break-glass code escrowed in the vault")
    clock("+3650d")
    c = sock({"op": "unlock_challenge", "action": "unenroll"})
    ok(c.get("result") == "challenge" and c.get("breakglass_actions") == ["unenroll"] and c.get("offline_actions") == ["unenroll"],
       f"offline unenroll offered with the clock ten years ahead ({c.get('result')}, {c.get('offline_actions')}, {c.get('breakglass_actions')})")
    k = sock({"op": "unlock_challenge", "action": "exit_kiosk"})
    ok(k.get("result") == "not_enabled", "no kiosk exit on a device without a kiosk")
    last = None
    for _ in range(5):
        last = sock({"op": "breakglass", "action": "unenroll", "code": "AAAAA-AAAAA-AAAAA-AAAAA"})
    ok(last.get("result") in ("wrong_code", "locked"), "wrong break-glass codes refused")
    l1 = sock({"op": "unlock_challenge", "action": "unenroll"})
    ok(l1.get("result") == "locked" and 0 < (l1.get("retry_after_secs") or 0) <= 60, f"locked after five wrong codes ({l1.get('retry_after_secs')} s)")
    clock("-3650d")
    l2 = sock({"op": "unlock_challenge", "action": "unenroll"})
    ok(l2.get("result") == "locked", "moving the clock ten years back doesn't end the lockout")
    stop_agent()
    start_agent(d1)
    time.sleep(3)
    l3 = sock({"op": "unlock_challenge", "action": "unenroll"})
    ok(l3.get("result") == "locked", f"a restart doesn't end the lockout ({l3.get('retry_after_secs')} s left)")
    opened = wait("the lockout to end", lambda: (lambda r: r if r.get("result") == "challenge" else None)(
        sock({"op": "unlock_challenge", "action": "unenroll"})), seconds=150, every=10)
    ok(opened is not None, "the prompt opens again after the lockout, counted without the clock")
    ch = opened["challenge"] if opened else ""
    clock("+7300d")
    code = api(f"/devices/{dev1}/unlock-codes", {"action": "unenroll", "challenge": ch})
    r = sock({"op": "unlock", "action": "unenroll", "challenge": ch, "code": code.get("code", "")})
    ok(r.get("result") == "unlocked", "a challenge made ten years back is answered twenty years ahead: unenrolling")
    ok(wait("the retirement", lambda: retired(dev1), seconds=90) is not None, "the server retired the device from its last report")
    ok(ct(f"test -f {d1}/state.json && echo yes || echo no").endswith("no"), "the device forgot its enrollment")
    audit = json.dumps(api("/audit?limit=200"))
    ok("device.event.offline_unlock.unenroll" in audit and "device.event.offline_unlock.failed" in audit,
       "the unenroll and the wrong codes are in the audit log")
    stop_agent()

    # ---- Round 2: break-glass code ----
    d2, dev2 = enroll(gid, "two")
    ok(wait("the break-glass escrow", lambda: armed(dev2)) is not None, "second device: break-glass code escrowed")
    if os.path.exists(os.path.join(LAB, "vault-user.json")):
        os.remove(os.path.join(LAB, "vault-user.json"))
    view = subprocess.run([sys.executable, os.path.join(HERE, "lab-vault-view.py"), dev2, "breakglass:unenroll"],
                          capture_output=True, text=True, env=dict(os.environ, API=API + "/api/v1", MDM_LAB_DIR=LAB))
    bg = view.stdout.strip().splitlines()[-1] if view.stdout.strip() else ""
    ok(len(bg) == 20, f"an Owner viewed the code with a second factor ({len(bg)} characters){'' if bg else ' ' + view.stderr[-200:]}")
    clock("+3650d")
    shown = "-".join(bg[i:i + 5] for i in range(0, 20, 5)).lower()
    r = sock({"op": "breakglass", "action": "unenroll", "code": shown})
    ok(r.get("result") == "unlocked", "the break-glass code unenrolls with the clock ten years ahead")
    ok(wait("the retirement", lambda: retired(dev2), seconds=90) is not None, "second device retired")
    audit = json.dumps(api("/audit?limit=300"))
    ok("device.event.offline_unlock.breakglass_used" in audit and "credential.view" in audit,
       "the view and the use are in the audit log")
    ok(bg not in audit, "the code itself is not in the audit log")
finally:
    if server_only and failed == 0:
        os._exit(0)
    try:
        print("--- agent log tail ---\n" + ct("tail -n 5 /tmp/agent-*.log"))
    except Exception:
        pass
    down()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
