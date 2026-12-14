# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: container hosts with k3s and the GitLab Runner chart on a Linux VM
(docs/design/container-hosts-and-build-runners.md), against the branch test server of
`lab.sh up k3s`.

    python server/deploy/lab-linux-k3s-test.py <vm ip> <linux agent binary> <k3s program>

Runs a second agent copy (this branch's build) with its own state directory, through an SSH
reverse tunnel to 127.0.0.1:19881, one `sync` at a time. The policy is made from the templates
linux-k3s-host and linux-k3s-gitlab-runner, with the k3s program uploaded to the content store.
Steps: k3s is installed from the content store and its node gets ready; the runner app waits for
its token secret and installs nothing; with a stand-in secret (not a token: it registers nowhere)
the chart is installed in its own namespace with its pod limit, the agent never prints the value;
dropping the app uninstalls the chart and its namespace; dropping k3s stops and removes it.
The VM needs internet for k3s's images and the chart. Take a snapshot first and revert it
afterwards: the cluster's data stays on the disk (remove_data off). Prints PASS / FAIL lines and a
total.
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-k3s")
API = "http://127.0.0.1:19880"
DIR = "/var/lib/mdm-k3s"
BIN = "/opt/mdm-k3s/mdm-agent"
K = "sudo /usr/local/bin/k3s kubectl"
# A stand-in for the runner's token: a test value that registers nowhere.
STAND_IN = "lab-stand-in-not-a-token"

ip, agent, k3s_file = sys.argv[1], sys.argv[2], sys.argv[3]
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "-o", "LogLevel=ERROR",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", f"lab@{ip}"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what, flush=True)
    else:
        failed += 1
        print("FAIL:", what, flush=True)


def vm(cmd, timeout=900, stdin=None):
    r = subprocess.run(SSH + [cmd], capture_output=True, timeout=timeout, input=stdin.encode() if stdin else None)
    out = r.stdout.decode(errors="replace").strip() or r.stderr.decode(errors="replace").strip()
    return out


def api(path, body=None, method=None, raw=None, ctype="application/json"):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if data is not None else "GET"),
                                 data=data, headers={"Authorization": f"Bearer {admin}", "Content-Type": ctype})
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.loads(r.read() or b"null")


A = f"sudo {BIN} --dir {DIR}"
log = ""


def sync():
    global log
    out = vm(f"{A} sync > /tmp/k3s-sync.log 2>&1; echo rc=$?; cat /tmp/k3s-sync.log")
    log += out + "\n"
    return out


def line(out, sid):
    return next((ln for ln in out.splitlines() if f"[{sid}]" in ln), "")


def until(sid, want, tries=20, wait=30):
    """Syncs until the setting's line holds `want`; returns the last line."""
    ln = ""
    for _ in range(tries):
        ln = line(sync(), sid)
        if want in ln:
            return ln
        time.sleep(wait)
    return ln


def template(tid):
    return api(f"/policy-templates/{tid}")["settings"]


def assign(group, pol, settings):
    r = api(f"/policies/{pol}/versions", {"settings": settings})
    api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": r["version"], "priority": 10}]}, "PUT")


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "19881:127.0.0.1:19881", f"lab@{ip}"])
time.sleep(3)
try:
    subprocess.run(["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR",
                    "-o", "UserKnownHostsFile=/dev/null", agent, f"lab@{ip}:/tmp/mdm-agent-k3s"], check=True)
    vm(f"sudo mkdir -p /opt/mdm-k3s && sudo install -m 0755 /tmp/mdm-agent-k3s {BIN} && rm -f /tmp/mdm-agent-k3s")
    ok("No such file" in vm("ls /usr/local/bin/k3s 2>&1"), "no k3s on the VM before the run")
    raw = open(k3s_file, "rb").read()
    up = api("/content", raw=raw, ctype="application/octet-stream")
    group = next((g for g in api("/device-groups") if g["name"] == "k3s lab"), None) \
        or api("/device-groups", {"name": "k3s lab"})
    token = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group["id"]})["token"]
    # The token goes in a root-only file, never on the command line (AGENTS.md).
    vm("sudo sh -c 'umask 077; cat > /root/k3s-token'", stdin=token + "\n")
    print("  ", vm(f"{A} enroll --server http://127.0.0.1:19881 --token-file /root/k3s-token --allow-http 2>&1 | tail -2; "
                   "sudo rm -f /root/k3s-token"), flush=True)
    pol = next((p for p in api("/policies") if p["name"] == "k3s lab"), None) or api("/policies", {"name": "k3s lab"})

    host = template("linux-k3s-host")
    for s in host:
        if s["type"] == "linux.k3s@1":
            s["value"]["version"] = "v1.37.3+k3s1"
            s["value"]["mdm"] = {"sha256": up["sha256"], "size": len(raw), "name": "k3s"}
    runner = template("linux-k3s-gitlab-runner")

    # 1. k3s from the content store, started; the node gets ready.
    assign(group["id"], pol["id"], host)
    ln = until("k3s", "Compliant", tries=24)
    print("  ", ln, flush=True)
    ok("Compliant" in ln, "k3s is installed from the content store and running")
    ok(vm("/usr/local/bin/k3s --version | head -1").startswith("k3s version v1.37.3+k3s1"), "the program is the uploaded release")
    nodes = ""
    for _ in range(20):
        nodes = vm(f"{K} get nodes --no-headers 2>&1")
        if " Ready " in nodes:
            break
        time.sleep(15)
    ok(" Ready " in nodes, f"the node is ready ({nodes})")
    ok("traefik" not in vm(f"{K} -n kube-system get deploy --no-headers 2>&1"), "Traefik is left out, as the template says")
    ok(vm("sysctl -n vm.max_map_count") == "262144", "the container host's kernel limits are set")

    # 2. The runner waits for its token secret and installs nothing.
    assign(group["id"], pol["id"], host + runner)
    ln = until("gitlab-runner", "gitlab-runner-token", tries=6, wait=15)
    print("  ", ln, flush=True)
    ok("Pending" in ln and "gitlab-runner-token" in ln, "the runner waits for its token secret")
    ok("gitlab-runner" in vm(f"{K} get namespace gitlab-runner --no-headers 2>&1"), "its namespace is made")
    ok("NotFound" in vm(f"{K} -n kube-system get helmchart gitlab-runner 2>&1"), "no chart before the secret is there")

    # 3. A stand-in secret, put there by hand from stdin as the guide says: the chart is installed.
    vm(f"{K} -n gitlab-runner create secret generic gitlab-runner-token "
       "--from-file=runner-registration-token=/dev/stdin --from-literal=runner-token=unused", stdin=STAND_IN)
    ln = until("gitlab-runner", "not running yet", tries=20, wait=30)
    print("  ", ln, flush=True)
    chart = vm(f"{K} -n kube-system get helmchart gitlab-runner -o jsonpath='{{.spec.chart}} {{.spec.version}}' 2>&1")
    ok(chart == "gitlab-runner 0.95.2", f"the chart is handed to k3s ({chart})")
    deploy = vm(f"{K} -n gitlab-runner get deploy --no-headers 2>&1")
    ok(deploy.startswith("gitlab-runner"), f"the runner is deployed in its namespace ({deploy})")
    ok("pods" in vm(f"{K} -n gitlab-runner get resourcequota -o jsonpath='{{.items[*].spec.hard}}' 2>&1"),
       "the pod limit is set as a quota")
    ok("not running yet" in ln or "Compliant" in ln, f"the agent reports how far it is ({ln})")
    ok(STAND_IN not in log and STAND_IN not in vm(f"sudo grep -r {STAND_IN} {DIR} /var/log/mydm 2>/dev/null | head -1"),
       "the secret's value is in no output and no state file of the agent")

    # 4. The app goes: chart and namespace go with it.
    assign(group["id"], pol["id"], host)
    sync()
    gone = ""
    for _ in range(12):
        gone = vm(f"{K} get namespace gitlab-runner 2>&1")
        if "NotFound" in gone:
            break
        time.sleep(10)
    ok("NotFound" in gone, "dropping the app removes its namespace and secret")
    ok("NotFound" in vm(f"{K} -n kube-system get helmchart gitlab-runner 2>&1"), "and its chart")

    # 5. k3s goes: stopped and removed, data kept.
    assign(group["id"], pol["id"], [s for s in host if s["type"] != "linux.k3s@1"])
    sync()
    ok(vm("systemctl is-active k3s.service") != "active", "dropping k3s stops it")
    ok("No such file" in vm("ls /usr/local/bin/k3s 2>&1"), "and removes the program")
    ok("server" in vm("sudo ls /var/lib/rancher/k3s"), "the cluster's data stays (remove_data off)")
finally:
    try:
        tunnel.terminate()
        tunnel.wait()
        print(vm("grep -iE 'k3s|error|panick' /tmp/k3s-sync.log | tail -8"), flush=True)
        vm(f"sudo rm -rf {DIR} /opt/mdm-k3s /tmp/k3s-sync.log")
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    print(f"{passed} passed, {failed} failed")
