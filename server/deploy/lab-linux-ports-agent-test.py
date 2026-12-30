#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the agent closing listening ports on a Linux VM, and unenrolling while they are closed
(docs/design/listening-ports.md), against the branch test server of `lab.sh up ports`.

    python server/deploy/lab-linux-ports-agent-test.py <vm ip> <mdm-agent for Linux> <out folder>

The caller claims the VM, takes a snapshot and goes back to it. A second agent copy runs as a unit of
its own through an SSH reverse tunnel. Steps: training closes nothing; the group's setting closes
everything but SSH and one port; unenrolled while closed, no rule may be left and the VM's own rules
must be as before. Should SSH be closed by mistake, a unit on the VM removes the rules after six
minutes without a command from here.
"""
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
KEY = os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519")
API, PORT = "http://127.0.0.1:25640/api/v1", 25641
ip, agent, OUT = sys.argv[1:4]
admin = open(os.path.join(ROOT, ".lab-ports", "admin.txt")).read().strip()
os.environ["PATH"] = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Git", "usr", "bin") + os.pathsep + os.environ["PATH"]
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR", "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=4", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
DIR, BIN = "/var/lib/mdm-ports", "/opt/mdm-ports/mdm-agent"
passed = failed = 0


def ok(good, what):
    global passed, failed
    passed, failed = passed + bool(good), failed + (not good)
    print("ok  " if good else "FAIL", what, flush=True)
    return bool(good)


def vm(cmd, timeout=120, check=True):
    r = subprocess.run(["ssh", *OPTS, f"lab@{ip}", "sudo touch /run/ports-alive; " + cmd], capture_output=True,
                       stdin=subprocess.DEVNULL, timeout=timeout)
    out = (r.stdout + r.stderr).decode("utf-8", "replace").strip()
    if check and r.returncode:
        raise RuntimeError(f"on the VM: {cmd[:80]}: {out[-400:]}")
    return out


def api(method, path, body=None):
    req = urllib.request.Request(API + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + admin, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{method} {path}: {e.code} {e.read().decode('utf-8', 'replace')[:300]}") from None


def up(port):
    try:
        socket.create_connection((ip, port), 3).close()
        return True
    except OSError:
        return False


def ping():
    return "ttl=" in subprocess.run(["ping", "-n", "1", "-w", "2000", ip], capture_output=True, text=True).stdout.lower()


def login():
    try:
        return bool(vm("hostname", 60))
    except (RuntimeError, subprocess.TimeoutExpired):
        return False


def until(secs, cond):
    end = time.time() + secs
    while time.time() < end:
        try:
            if cond():
                return True
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            pass
        time.sleep(5)
    return False


def section():
    return ((api("GET", f"/devices/{dev}/inventory").get("sections") or {}).get("listening_ports") or {}).get("data") or {}


def rules():
    """The VM's nftables rules without counters."""
    return re.sub(r"packets \d+ bytes \d+", "", vm("sudo nft list ruleset"))


dev, t = None, None
os.makedirs(OUT, exist_ok=True)
try:
    print("    ", vm(". /etc/os-release; echo \"$PRETTY_NAME, kernel $(uname -r), $(nft --version)\"; systemctl list-units --all --plain --no-legend '*mydm*' '*mdm*' | cut -c1-80"), flush=True)
    before = rules()
    if "mydm_ports" in before:
        raise RuntimeError("the VM already has MyDM's table")
    for p in (9100, 9200):
        vm(f"sudo systemd-run --quiet --unit=lab-{p} python3 -m http.server {p} --directory /tmp")
    vm("sudo systemd-run --quiet --unit=lab-guard sh -c 'while sleep 5; do a=$(($(date +%s) - $(stat -c %Y /run/ports-alive))); "
       "if [ $a -gt 360 ]; then systemctl stop mdm-ports-lab; nft delete table inet mydm_ports; touch /run/guard-opened; exit; fi; done'")
    ok(until(30, lambda: up(9100) and up(9200) and ping()), "before: every port answers, and ping")
    t = subprocess.Popen(["ssh", *OPTS, "-o", "ExitOnForwardFailure=yes", "-N", "-R", f"{PORT}:127.0.0.1:{PORT}", f"lab@{ip}"], stdin=subprocess.DEVNULL)
    subprocess.run(["scp", "-q", *OPTS, agent, f"lab@{ip}:/tmp/mdm-agent-ports"], check=True, timeout=600)
    vm(f"sudo install -D -m 0755 /tmp/mdm-agent-ports {BIN}; rm /tmp/mdm-agent-ports")

    run = int(time.time())
    api("PATCH", "/settings", {"values": {"agent.poll_interval_secs": 60, "devices.poll_secs": 60}})
    group = api("POST", "/device-groups", {"name": f"ports-linux-{run}"})["id"]
    pol = api("POST", "/policies", {"name": f"ports-linux-{run}"})["id"]
    v = api("POST", f"/policies/{pol}/versions", {"settings": [{"type": "desktop.port_exceptions@1", "value": {"rules": [
        {"name": "Remote access", "protocol": "tcp", "ports": ["22"], "service": "ssh.service"},
        {"name": "Web", "protocol": "tcp", "ports": ["9100"]}]}}]})["version"]
    api("PUT", f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": v, "priority": 10}]})
    token = api("POST", "/enrollment-tokens", {"platform": "linux", "device_group_id": group})["token"]
    print("    ", vm(f"sudo {BIN} --dir {DIR} enroll --server http://127.0.0.1:{PORT} --token {token} --allow-http 2>&1")[-120:], flush=True)
    dev = next(d["id"] for d in api("GET", f"/devices?device_group_id={group}")["items"])
    vm(f"sudo systemd-run --quiet --unit=mdm-ports-lab --setenv=RUST_LOG=info --setenv=MDM_AGENT_SOCKET=/run/mdm-ports/agent.sock -p RuntimeDirectory=mdm-ports {BIN} --dir {DIR} run")
    ok(until(200, lambda: section().get("mode") == "train" and any(p["port"] == 9200 for p in section()["ports"])), "training: the server lists the device's ports")
    ok(up(9100) and up(9200) and ping(), "training: nothing is closed")

    began = time.time()
    api("PATCH", f"/settings/groups/{group}", {"values": {"ports.hardening": "enforce"}})
    ok(until(300, lambda: not up(9200) and not ping()), "closing: the port without an exception and ping stop answering")
    print(f"     closed {time.time() - began:.0f} s after the setting changed", flush=True)
    ok(login(), "closed: a new SSH sign-in works, by its exception")
    ok(up(9100), "closed: the port with an exception answers")
    ok(until(200, lambda: section().get("mode") == "enforce" and not section().get("problem")), "closed: the device reports it, without a problem")
    ok("mydm_ports" in vm("sudo nft list tables"), "closed: by MyDM's own table")
    ok(t.poll() is None, "closed: the connection made before goes on")

    api("POST", f"/devices/{dev}/commands", {"type": "unenroll", "params": {"keep_agent": True}})
    ok(until(300, lambda: up(9200) and ping()), "unenrolled while closed: everything answers again")
    ok(until(60, lambda: vm(f"sudo test -e {DIR}/state.json && echo there || echo gone") == "gone"), "the enrollment is forgotten")
    after = rules()
    open(os.path.join(OUT, "linux-rules-before.txt"), "w").write(before)
    open(os.path.join(OUT, "linux-rules-after.txt"), "w").write(after)
    ok("mydm_ports" not in after and after == before, "unenrolled: no rule left, the VM's own rules as before")
    left = vm(f"sudo ls {DIR}").split()
    ok(not [f for f in left if "ports" in f], f"unenrolled: no port records or rules file left ({' '.join(left) or 'nothing'})")
    ok(api("GET", f"/devices/{dev}")["status"] == "retired", "the server retired it")
    ok(vm("test -e /run/guard-opened && echo yes || echo no") == "no", "the VM never had to open its ports by itself")
except Exception as e:  # noqa: BLE001
    ok(False, f"stopped: {type(e).__name__} {e}")
    until(500, login)
finally:
    try:
        open(os.path.join(OUT, "linux-agent.log"), "w", encoding="utf-8").write(vm("sudo journalctl -u mdm-ports-lab --no-pager -n 300; sudo nft list ruleset", check=False))
    except Exception as e:  # noqa: BLE001
        print("     no log:", e)
    if t:
        t.terminate()
    print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
