#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: remote scripts (docs/SCRIPTS.md, contract §32) on a Linux lab VM, end to end.

    python server/deploy/lab-linux-scripts-test.py --vmx <path to the VM's .vmx> [--keep-vm]

Needs Linux binaries in .lab-scripts/bin (sh server/deploy/lab-scripts-build.sh inside
rust:1-bookworm, see that file) and the lab SSH key (.lab/vm_ed25519 of the main checkout, or
--key). Starts a branch test server in an ubuntu:24.04 container (podman, host network; admin API
0.0.0.0:18890, device API :18891, database mdm_scripts_lab), starts the VM, and runs a second agent
copy there (binary /usr/local/bin/mdm-scripts-lab-agent, state /var/lib/mdm-scripts, systemd unit
mdm-scripts-lab) over an SSH reverse tunnel, so neither the shared lab server nor the VM's own
agent is touched. Checks:

1. on demand as root: exit code, stdout and stderr, arguments, environment, free command, group run;
2. the time limit stops the whole process tree; long output is cut;
3. on demand as the signed-in user (the tunnel's SSH session);
4. policy: `once` runs once, `login` runs for a new SSH session, `schedule` runs at its time,
   `startup` runs after a reboot with the server out of reach and reports when it is back.

Prints PASS / FAIL lines and a total; removes the agent copy, the container and the database at the
end and stops the VM (unless --keep-vm).
"""
import argparse
import base64
import datetime
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
LAB = os.path.join(ROOT, ".lab-scripts")
API = "http://127.0.0.1:18890"
DEV_PORT = 18891
DB = "mdm_scripts_lab"
CT = "mydm-scripts-lab"
VMRUN = r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe"
# In /usr/local/bin (SELinux type bin_t), so on Rocky the service runs unconfined like the packaged
# /usr/bin/mydm-agent; from /usr/local/lib it would be confined and could neither connect nor start scripts.
A = "/usr/local/bin/mdm-scripts-lab-agent"
D = "/var/lib/mdm-scripts"
UNIT = "mdm-scripts-lab"

p = argparse.ArgumentParser()
p.add_argument("--vmx", required=True)
p.add_argument("--key", default=None)
p.add_argument("--keep-vm", action="store_true")
a = p.parse_args()
# Windows OpenSSH refuses a key other users can read: use a copy only this user can read, e.g.
#   copy ..\mydm\.lab\vm_ed25519 .lab-scripts\ && icacls .lab-scripts\vm_ed25519 /inheritance:r /grant:r %USERNAME%:R
KEY = a.key or next(k for k in (os.path.join(LAB, "vm_ed25519"), os.path.join(ROOT, ".lab", "vm_ed25519"),
                                os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519")) if os.path.exists(k))
passed = failed = 0
tunnel = None
ip = None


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


SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
       "-o", "UserKnownHostsFile=NUL", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR"]


def vm(cmd, timeout=300):
    r = subprocess.run(SSH + [f"lab@{ip}", cmd], capture_output=True, text=True, timeout=timeout)
    return (r.stdout + r.stderr).strip()


def open_tunnel():
    global tunnel
    tunnel = subprocess.Popen(SSH + ["-N", "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=15",
                                     "-R", f"{DEV_PORT}:127.0.0.1:{DEV_PORT}", f"lab@{ip}"])
    time.sleep(3)


def close_tunnel():
    global tunnel
    if tunnel:
        tunnel.terminate()
        try:
            tunnel.wait(10)
        except subprocess.TimeoutExpired:
            tunnel.kill()
        tunnel = None


def api(path, body=None, method=None):
    admin = open(os.path.join(LAB, "admin.txt")).read().strip()
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        return {"http_error": e.code, "body": e.read().decode(errors="replace")[:300]}


def wait(what, f, seconds=180, every=5):
    end = time.time() + seconds
    while time.time() < end:
        r = f()
        if r:
            return r
        time.sleep(every)
    print("  (timed out waiting for " + what + ")", flush=True)
    return None


FINAL = {"succeeded", "failed", "timed_out", "skipped", "expired", "rejected", "unsupported", "cancelled"}


def sync():
    vm(f"sudo {A} --dir {D} sync >/dev/null 2>&1", timeout=180)


def run_done(run_id, seconds=240):
    def f():
        sync()
        r = api(f"/scripts/runs/{run_id}")
        return r if r and r.get("run", {}).get("state") in FINAL else None
    return wait(f"run {run_id}", f, seconds, every=8) or api(f"/scripts/runs/{run_id}")


def script(name, body, interpreter="sh", **kw):
    r = api("/scripts", dict({"name": name, "platform": "linux", "interpreter": interpreter, "body": body}, **kw))
    if "http_error" in r:
        print("  create failed: " + json.dumps(r))
        return None
    return r["script"]["id"]


def run_now(sid, **kw):
    r = api(f"/scripts/{sid}/run", dict({"device_id": dev}, **kw))
    if "http_error" in r or not r.get("runs"):
        print("  run failed: " + json.dumps(r)[:300])
        return None
    return r["runs"][0]["run_id"]


def policy_runs(sid, trigger):
    r = api(f"/scripts/runs?device_id={dev}&script_id={sid}")
    return [x for x in (r or {}).get("items", []) if x.get("trigger") == trigger and x.get("state") in FINAL]


def down():
    wsl(f"podman rm -f {CT} >/dev/null 2>&1; podman exec mdm-db psql -U mdm -d mdm -c 'DROP DATABASE IF EXISTS {DB} WITH (FORCE)'")


dev = None
started_vm = False
os.makedirs(LAB, exist_ok=True)
if not os.path.exists(os.path.join(LAB, "admin.txt")):
    open(os.path.join(LAB, "admin.txt"), "w").write(os.urandom(32).hex())
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
try:
    # ---- Branch test server ----
    down()
    wsl(f"podman exec mdm-db psql -U mdm -d mdm -c 'CREATE DATABASE {DB} OWNER mdm'")
    wsl(f"podman run -d --name {CT} --network host -v {wslpath(os.path.join(LAB, 'bin'))}:/opt/bin:ro -v {wslpath(ROOT)}:/src "
        f"docker.io/library/ubuntu:24.04 sleep infinity")
    ct("apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q curl python3 >/dev/null 2>&1; "
       "mkdir -p /opt/sc && cp /opt/bin/* /opt/sc/ && chmod +x /opt/sc/*", timeout=1200)
    kek = "kek-1:" + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    env = f"MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:{os.environ.get('MYDM_DB_PORT', '5432')}/{DB} MDM_KEK={kek} MDM_CONTENT_DIR=/tmp/content RUST_LOG=info"
    ct(f"mkdir -p /tmp/content && {env} MDM_API_LISTEN=0.0.0.0:18890 MDM_ADMIN_TOKENS={admin} MDM_APP_UPDATES_TICK_SECS=0 "
       f"MDM_PUBLIC_URL=http://127.0.0.1:{DEV_PORT} nohup /opt/sc/mdm-api > /tmp/api.log 2>&1 &")
    ct(f"{env} MDM_DEVICE_LISTEN=0.0.0.0:{DEV_PORT} nohup /opt/sc/mdm-device > /tmp/device.log 2>&1 &")
    up = wait("the API", lambda: "v1" in ct("curl -fsS http://127.0.0.1:18890/api/versions"), seconds=120)
    ok(bool(up), "branch test server up")
    print("  " + ct(f"cd /src && API={API} ADMIN={admin} LAB=.lab-scripts KEYTOOL=/opt/sc/mdm-keytool sh server/deploy/lab-setup.sh 2>&1 | tail -1"))
    ok(isinstance(api("/scripts"), dict) and "items" in api("/scripts"), "admin API reachable from Windows")

    # ---- VM and the agent copy ----
    running = subprocess.run([VMRUN, "list"], capture_output=True, text=True).stdout
    if a.vmx.lower() not in running.lower():
        subprocess.run([VMRUN, "-T", "ws", "start", a.vmx, "nogui"], check=True)
        started_vm = True
    ip = subprocess.run([VMRUN, "-T", "ws", "getGuestIPAddress", a.vmx, "-wait"], capture_output=True, text=True,
                        timeout=600).stdout.strip()
    ok(wait("SSH", lambda: vm("echo up") == "up", 300, 10) is not None, f"VM up at {ip}: {vm('. /etc/os-release; echo $PRETTY_NAME')}")
    open_tunnel()
    subprocess.run(["scp", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=NUL",
                    "-o", "LogLevel=ERROR", os.path.join(LAB, "bin", "mdm-agent"), f"lab@{ip}:/tmp/mdm-scripts-agent"], check=True)
    unit = (f"[Unit]\nDescription=MyDM scripts lab agent\nAfter=network.target\n[Service]\n"
            f"Environment=MDM_AGENT_SOCKET=/run/{UNIT}.sock MDM_SIGNIN_SOCKET=/run/{UNIT}-signin.sock RUST_LOG=info\n"
            f"ExecStart={A} --dir {D} run\nRestart=always\nRestartSec=5\n[Install]\nWantedBy=multi-user.target\n")
    vm(f"sudo systemctl disable --now {UNIT} 2>/dev/null; sudo rm -rf {D}; sudo install -D -m 0755 /tmp/mdm-scripts-agent {A}; (command -v restorecon >/dev/null && sudo restorecon {A}); "
       f"printf '%b' {json.dumps(unit)} | sudo tee /etc/systemd/system/{UNIT}.service >/dev/null; sudo systemctl daemon-reload")
    g = api("/device-groups", {"name": "Scripts lab"})
    gid = g["id"]
    t = api("/enrollment-tokens", {"platform": "linux", "device_group_id": gid})
    print("  " + vm(f"sudo MDM_AGENT_SOCKET=/run/{UNIT}.sock {A} --dir {D} enroll --server http://127.0.0.1:{DEV_PORT} "
                    f"--token {t['token']} --allow-http 2>&1 | tail -1"))
    vm(f"sudo systemctl enable --now {UNIT}")
    dev = vm(f"sudo sed -n 's/.*\"device_id\": *\"\\([^\"]*\\)\".*/\\1/p' {D}/state.json | head -1")
    ok(len(dev) == 36, f"enrolled ({dev})")
    sync()
    caps = json.dumps(api(f"/devices/{dev}/inventory"))
    ok('"scripts"' in caps, "the agent reports the scripts capability")

    # ---- 1. On demand as root ----
    s1 = script("Lab exit code", "id -u\necho hello\necho oops >&2\nexit 3\n")
    r = run_done(run_now(s1))
    run = r.get("run", {})
    ok(run.get("state") == "failed" and run.get("exit_code") == 3, f"exit code 3 reported as failed ({run.get('state')}, {run.get('exit_code')}, {run.get('detail')})")
    ok(r.get("stdout") == "0\nhello\n" and (r.get("stderr") or "").strip() == "oops", f"stdout and stderr as root ({r.get('stdout')!r}, {r.get('stderr')!r})")
    s2 = script("Lab args", 'echo "$1|$2|$MYDM_TRIGGER|$MYDM_RUN_ID"\n', "bash")
    rid = run_now(s2, args=["a b", "c;d"])
    r = run_done(rid)
    ok(r.get("stdout", "").strip() == f"a b|c;d|manual|{rid}", f"arguments passed as they are, environment set ({r.get('stdout')!r})")
    c = api(f"/devices/{dev}/run-command", {"interpreter": "sh", "body": "uname -s\n"})
    r = run_done(c["runs"][0]["run_id"]) if c.get("runs") else {}
    ok((r.get("stdout") or "").strip() == "Linux", f"free command ({(r.get('stdout') or json.dumps(c))[:120]!r})")
    gr = api(f"/scripts/{s1}/run", {"group_id": gid})
    ok(len(gr.get("runs", [])) == 1 and gr.get("job_id"), f"group run queued one device ({json.dumps(gr)[:160]})")
    r = run_done(gr["runs"][0]["run_id"]) if gr.get("runs") else {}
    ok(r.get("run", {}).get("exit_code") == 3, "group run finished on the device")

    # ---- 2. Time limit and output cut ----
    s3 = script("Lab timeout", "sleep 300 &\necho started\nsleep 301\n", timeout_secs=10)
    r = run_done(run_now(s3))
    ok(r.get("run", {}).get("state") == "timed_out", f"stopped at the time limit ({r.get('run', {}).get('state')}, {r.get('run', {}).get('detail')})")
    left = vm("pgrep -f 'sleep 30[01]' | wc -l")
    ok(left.strip() == "0", f"the whole process tree is gone ({left.strip()} left)")
    s4 = script("Lab output", "print('x' * 200000)\nprint('the end')\n", "python3", output_limit_bytes=1024)
    r = run_done(run_now(s4))
    run = r.get("run", {})
    out = r.get("stdout") or ""
    ok(run.get("stdout_truncated") and (run.get("stdout_bytes") or 0) >= 200000 and out.rstrip().endswith("the end") and len(out) < 8000,
       f"long output cut, start and end kept ({len(out)} characters kept of {run.get('stdout_bytes')})")

    # ---- 3. As the signed-in user ----
    s5 = script("Lab user", 'id -un\necho "$HOME"\n', run_as="user")
    r = run_done(run_now(s5))
    ok((r.get("stdout") or "").split() == ["lab", "/home/lab"] and r.get("run", {}).get("user_name") == "lab",
       f"runs as the signed-in user ({r.get('stdout')!r}, {r.get('run', {}).get('user_name')})")

    # ---- 4. Policy triggers ----
    s6 = script("Lab once and startup", "echo \"$MYDM_TRIGGER $(cat /proc/sys/kernel/random/boot_id)\"\n")
    s7 = script("Lab login", "echo \"login $(id -un)\"\n", run_as="user")
    s8 = script("Lab schedule", "echo scheduled\n")
    now = vm("date +%H:%M")
    at = (datetime.datetime.strptime(now, "%H:%M") + datetime.timedelta(minutes=2)).strftime("%H:%M")
    days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
    settings = [
        {"type": "mdm.script@1", "id": s6, "value": {"script": {"id": s6, "version": 1, "name": "x", "sha256": "0" * 64, "size": 1, "interpreter": "sh"},
                                                    "triggers": ["once", "startup"], "report": "all"}},
        {"type": "mdm.script@1", "id": s7, "value": {"script": {"id": s7, "version": 1, "name": "x", "sha256": "0" * 64, "size": 1, "interpreter": "sh"},
                                                    "triggers": ["login"], "run_as": "user", "report": "all"}},
        {"type": "mdm.script@1", "id": s8, "value": {"script": {"id": s8, "version": 1, "name": "x", "sha256": "0" * 64, "size": 1, "interpreter": "sh"},
                                                    "triggers": ["schedule"], "schedule": {"days": days, "at": [at]}, "report": "all"}},
    ]
    pol = api("/policies", {"name": "Scripts lab"})
    v = api(f"/policies/{pol['id']}/versions", {"settings": settings})
    ok("http_error" not in (v or {}), f"policy with three scripts published ({json.dumps(v)[:160]})")
    api(f"/device-groups/{gid}/policies", {"assignments": [{"policy_id": pol["id"], "version": 1, "priority": 10}]}, "PUT")
    once = wait("the once run", lambda: (sync(), policy_runs(s6, "once"))[1], 180, 10)
    ok(bool(once) and len(once) == 1 and once[0]["state"] == "succeeded", f"`once` ran ({len(once or [])} runs)")
    time.sleep(20)  # the session watch's first look
    vm("sleep 25", timeout=60)  # a new SSH session = a new sign-in
    login = wait("the login run", lambda: (sync(), policy_runs(s7, "login"))[1], 120, 10)
    lo = api(f"/scripts/runs/{login[0]['run_id']}") if login else {}
    ok(bool(login) and login[0].get("state") == "succeeded" and (lo.get("stdout") or "").strip() == "login lab",
       f"`login` ran as the user for the new session ({len(login or [])} runs, {(lo.get('stdout') or (login or [{}])[0].get('detail') or '').strip()!r})")
    sched = wait("the scheduled run", lambda: (sync(), policy_runs(s8, "schedule"))[1], 300, 15)
    ok(bool(sched) and len(sched) == 1 and sched[0].get("state") == "succeeded", f"`schedule` ran at {at} ({len(sched or [])} runs)")
    sync()
    ok(len(policy_runs(s6, "once")) == 1 and not policy_runs(s6, "startup"), "`once` didn't run again and `startup` waited for a reboot")

    # Reboot with the server out of reach: the startup script runs offline and reports later.
    close_tunnel()
    boot_before = vm("cat /proc/sys/kernel/random/boot_id")
    vm("sudo systemctl reboot", timeout=30)
    time.sleep(20)
    ok(wait("SSH after the reboot", lambda: vm("cat /proc/sys/kernel/random/boot_id") not in ("", boot_before) and "ssh" not in vm("echo x"),
            300, 10) is not None, "VM rebooted")
    time.sleep(45)
    offline = vm(f"sudo grep -c startup {D}/scripts/book.json || true")
    ok(offline.strip() not in ("", "0"), f"startup run recorded on the device while the server was out of reach ({offline.strip()})")
    open_tunnel()
    st = wait("the startup run", lambda: (sync(), policy_runs(s6, "startup"))[1], 180, 10)
    boot_now = vm("cat /proc/sys/kernel/random/boot_id")
    r = api(f"/scripts/runs/{st[0]['run_id']}") if st else {}
    ok(bool(st) and boot_now in (r.get("stdout") or ""), f"`startup` ran after the reboot and reported once the server was back ({(r.get('stdout') or '').strip()})")
    audit = json.dumps(api("/audit?limit=500"))
    ok("script.run_requested" in audit and "script.run_finished" in audit and "script.output_viewed" in audit, "runs and output views are audited")
    ok("hello" not in audit, "output is not in the audit log")
finally:
    try:
        if ip:
            print("--- agent log tail ---\n" + vm(f"sudo journalctl -u {UNIT} -n 8 --no-pager"))
            vm(f"sudo systemctl disable --now {UNIT}; sudo rm -f /etc/systemd/system/{UNIT}.service; sudo systemctl daemon-reload; "
               f"sudo rm -rf {D} {A} /tmp/mdm-scripts-agent /var/tmp/mydm-runs")
    except Exception as e:
        print(f"cleanup on the VM failed: {e}")
    close_tunnel()
    down()
    if started_vm and not a.keep_vm:
        subprocess.run([VMRUN, "-T", "ws", "stop", a.vmx, "soft"])
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
