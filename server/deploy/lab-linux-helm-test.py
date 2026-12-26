# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: updating Helm apps and keeping their settings on a Linux VM
(docs/design/helm-and-container-updates.md, "Helm apps"), against the branch test server of
`lab.sh up helm` (staging on, since it downloads the charts and Helm).

    python server/deploy/lab-linux-helm-test.py <vm ip> <linux agent binary>

Runs a second agent copy (this branch's build) with its own state directory through an SSH reverse
tunnel to 127.0.0.1:22141, one `sync` at a time.

1. k3s and Helm 3 as somebody would install them, and the GitLab Runner chart one version behind
   the newest, with settings of its own. A stand-in for GitLab on the VM answers the runner, which
   gets no jobs; its token is a made-up value that registers nowhere.
2. Track the chart, approve the newest version, Manage, and the rollout: the update waits for a
   pod with the job label, then goes in with Helm 4 from the content store. Every setting is the
   same afterwards.
3. A small chart of our own: a version that never gets ready comes back, a template error is told
   without the secret it quotes, nothing is tried twice by itself, Try again works, the agent or
   the VM stopping in the middle ends with the old version, a k3s HelmChart is left alone.

The VM needs internet. Take a snapshot first and revert it afterwards. Prints PASS / FAIL lines and
a total.
"""
import gzip
import io
import json
import os
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-helm")
API = "http://127.0.0.1:22140"
DIR = "/var/lib/mdm-helm"
BIN = "/opt/mdm-helm/mdm-agent"
K = "sudo /usr/local/bin/k3s kubectl"
H = "sudo /opt/helm3/helm --kubeconfig /etc/rancher/k3s/k3s.yaml"
HELM3 = "v3.22.2"
# A test value that registers nowhere.
STAND_IN = "lab-stand-in-not-a-token"
NOTE = "lab-note-kept-secret"

ip, agent = sys.argv[1], sys.argv[2]
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
passed = failed = 0
log = ""


def ok(cond, what, show=""):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what, "" if cond else f"({str(show)[:700]})", flush=True)


def vm(cmd, timeout=900, stdin=None):
    r = subprocess.run(["ssh", *OPTS, f"lab@{ip}", cmd], capture_output=True, timeout=timeout,
                       input=stdin.encode() if stdin is not None else None)
    return r.stdout.decode(errors="replace").strip() or r.stderr.decode(errors="replace").strip()


def api(path, body=None, method=None, raw=None):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if data is not None else "GET"), data=data,
                                 headers={"Authorization": f"Bearer {admin}",
                                          "Content-Type": "application/octet-stream" if raw is not None else "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=600) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return {"status": e.code, "error": e.read().decode(errors="replace")[:500]}


def tunnel():
    p = subprocess.Popen(["ssh", *OPTS, "-o", "ExitOnForwardFailure=yes", "-N", "-R", "22141:127.0.0.1:22141", f"lab@{ip}"])
    time.sleep(3)
    return p


def sync():
    global log
    out = vm(f"sudo {BIN} --dir {DIR} sync > /tmp/helm-sync.log 2>&1; echo rc=$?; cat /tmp/helm-sync.log")
    log += out + "\n"
    return out


def line(out, sid):
    return next((ln for ln in out.splitlines() if f"[{sid}]" in ln), "")


def until(sid, want, tries=30, wait=15):
    ln = ""
    for _ in range(tries):
        ln = line(sync(), sid)
        if want in ln:
            return ln
        time.sleep(wait)
    return ln


def poll(what, f, tries=40, wait=15):
    v = None
    for _ in range(tries):
        v = f()
        if v:
            return v
        time.sleep(wait)
    print("   waited in vain for", what, flush=True)
    return v


def helm(cmd):
    try:
        return json.loads(vm(f"{H} {cmd} -o json"))
    except ValueError:
        return None


def deployed(ns, name):
    return next((r for r in reversed(helm(f"-n {ns} history {name}") or []) if r["status"] == "deployed"), {})


def chart(version, deployment, extra=""):
    """A chart of our own: one program that shows its settings in its environment."""
    files = {
        "Chart.yaml": f"apiVersion: v2\nname: labapp\nversion: {version}\nappVersion: \"{version}\"\n",
        "values.yaml": f"note: none\nsize: 1\nadded: default-of-{version}\n",
        "templates/app.yaml": extra + deployment,
    }
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        for name, text in files.items():
            i = tarfile.TarInfo(f"labapp/{name}")
            i.size = len(text)
            t.addfile(i, io.BytesIO(text.encode()))
    return gzip.compress(raw.getvalue(), mtime=0)


def app(image, command):
    return f"""apiVersion: apps/v1
kind: Deployment
metadata: {{name: {{{{ .Release.Name }}}}}}
spec:
  replicas: {{{{ .Values.size }}}}
  selector: {{matchLabels: {{app: {{{{ .Release.Name }}}}}}}}
  template:
    metadata: {{labels: {{app: {{{{ .Release.Name }}}}}}}}
    spec:
      terminationGracePeriodSeconds: 1
      containers:
        - name: app
          image: {image}
          command: {command}
          readinessProbe: {{exec: {{command: [test, -f, /tmp/ready]}}, periodSeconds: 2}}
          env:
            - {{name: NOTE, value: {{{{ .Values.note | quote }}}}}}
            - {{name: ADDED, value: {{{{ .Values.added | default "missing" | quote }}}}}}
"""


BUSYBOX = "docker.io/library/busybox:1.37"
GOOD = app(BUSYBOX, '[sh, -c, "touch /tmp/ready; exec sleep 100000"]')
NEVER = app(BUSYBOX, '[sh, -c, "exec sleep 100000"]')


def setting(c, version, **more):
    up = api("/content", raw=c)
    return {"type": "linux.helm_release@1", "id": "labapp", "platforms": ["linux"], "value": {
        "cluster": "k3s", "namespace": "lab", "name": "labapp", "chart": "labapp", "version": version, "timeout_minutes": 2,
        "mdm": {"sha256": up["sha256"], "size": len(c)}, **more}}


def assign(pol, settings=None, version=None):
    if settings is not None:
        version = api(f"/policies/{pol['id']}/versions", {"settings": settings}).get("version")
    r = api(f"/device-groups/{group['id']}/policies", {"assignments": [{"policy_id": pol["id"], "version": version, "priority": 10}]}, "PUT")
    if "error" in (r or {}):
        print("   assign:", r, flush=True)


# Answers a runner as GitLab does one that has no jobs.
STUB = r'''
from http.server import BaseHTTPRequestHandler, HTTPServer
class G(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        verify = self.path.endswith("/runners/verify")
        b = b'{"id":1,"token":"TOKEN","token_expires_at":null}' if verify else b""
        self.send_response(200 if verify else 204)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    do_PUT = do_GET = do_POST
    def log_message(self, *a): pass
HTTPServer(("0.0.0.0", 18080), G).serve_forever()
'''.replace("TOKEN", STAND_IN)

t = tunnel()
try:
    # 1. What somebody installed by hand.
    vm("curl -fsSL https://get.k3s.io | sudo sh -s - --disable traefik >/dev/null 2>&1")
    poll("the node", lambda: " Ready " in vm(f"{K} get nodes --no-headers 2>&1"))
    vm(f"mkdir -p /tmp/h3 && cd /tmp/h3 && curl -fsSLO https://get.helm.sh/helm-{HELM3}-linux-amd64.tar.gz && "
       f"curl -fsSL https://get.helm.sh/helm-{HELM3}-linux-amd64.tar.gz.sha256sum | sha256sum -c - && "
       "tar xzf helm-*.tar.gz && sudo install -D -m 0755 linux-amd64/helm /opt/helm3/helm; cd; rm -rf /tmp/h3")
    vm("sudo tee /opt/gitlab-stub.py >/dev/null", stdin=STUB)
    vm("sudo systemd-run --unit gitlab-stub --property Restart=always /usr/bin/python3 /opt/gitlab-stub.py")
    vm(f"{H} repo add gitlab https://charts.gitlab.io")
    newest = [v["version"] for v in json.loads(vm(f"{H} search repo gitlab/gitlab-runner --versions -o json"))][:2]
    new, old = newest
    # Settings that differ from the chart's, one of them a whole block of text.
    values = {
        "gitlabUrl": f"http://{ip}:18080/", "runnerToken": STAND_IN, "concurrent": 7, "checkInterval": 11, "rbac": {"create": True},
        "serviceAccount": {"create": True}, "podAnnotations": {"lab/kept": "yes"},
        "runners": {"config": '[[runners]]\n  environment = ["LAB=kept"]\n  [runners.kubernetes]\n    namespace = "ci"\n    image = "alpine"\n'},
    }
    vm("cat > /tmp/v.json", stdin=json.dumps(values))
    print("  ", vm(f"{H} -n ci upgrade --install runner gitlab/gitlab-runner --version {old} --create-namespace -f /tmp/v.json --wait --timeout 8m 2>&1 | tail -3; rm -f /tmp/v.json"), flush=True)
    ok(deployed("ci", "runner").get("chart") == f"gitlab-runner-{old}", f"the runner chart {old} runs, installed by hand with Helm 3", helm("-n ci history runner"))
    before = helm("-n ci get values runner")
    ok(before == values, "with its settings", "values differ")

    # 2. The device reports it; the server finds the new version and puts it on the device.
    subprocess.run(["scp", "-q", *OPTS, agent, f"lab@{ip}:/tmp/mdm-agent-helm"], check=True)
    vm(f"sudo install -D -m 0755 /tmp/mdm-agent-helm {BIN} && rm -f /tmp/mdm-agent-helm")
    # A group and a policy of this run's own: the lab server keeps its database between runs, and an
    # earlier run's policy already manages the app.
    run = time.strftime("%Y%m%d-%H%M%S")
    group = api("/device-groups", {"name": f"helm lab {run}"})
    token = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group["id"]})["token"]
    # The token goes in a root-only file, never on the command line (AGENTS.md).
    vm("sudo sh -c 'umask 077; cat > /root/helm-token'", stdin=token + "\n")
    print("  ", vm(f"sudo {BIN} --dir {DIR} enroll --server http://127.0.0.1:22141 --token-file /root/helm-token --allow-http 2>&1 | tail -2; "
                   "sudo rm -f /root/helm-token"), flush=True)
    sync()
    me = max((d for d in api("/devices")["items"] if d["status"] != "retired" and d.get("device_group_id") == group["id"]), key=lambda d: d["id"])["id"]
    apps = lambda: api(f"/devices/{me}/helm-apps")  # noqa: E731
    runner = lambda: next((a for a in apps()["items"] if a["name"] == "runner"), {})  # noqa: E731
    ok(apps()["can_manage"] and runner().get("version") == old, "the device reports the app and that it can update it", apps())
    o = runner()["official"]
    feed = next((f for f in api("/app-feeds") if f["kind"] == "helm"), None) or api("/app-feeds", {"name": "GitLab charts", "kind": "helm", "url": o["repository"]})
    src = next((s for s in api("/app-updates/sources") if s["feed_kind"] == "helm"), None) or api(
        "/app-updates/sources", {"feed_id": feed["id"], "package_id": o["chart"], "quarantine_days": 0, "min_watch_hours": 1})
    ok(src.get("approval") == "manual", "a tracked chart is approved by hand unless the admin says otherwise", src)
    u = poll("staging's first look", lambda: next((s for s in runner()["sources"] if s.get("newest_version")), None))
    ok(u and u["newest_version"] == new and u["update_available"] and u["copy"] == "official", f"update to {new} available, from the official copy", u)
    ready = poll("the download", lambda: next((v for v in api(f"/app-updates/sources/{src['id']}")["versions"] if v["version"] == new and v.get("sha256")), None))
    ok(ready, "staging downloaded and checked the chart", api(f"/app-updates/sources/{src['id']}"))

    pol = api("/policies", {"name": f"helm lab {run}"})
    body = {"cluster": "k3s", "namespace": "ci", "name": "runner", "source_id": src["id"],
            "policy_id": pol["id"], "wait_for_pods": "job.runner.gitlab.com/pod"}
    m = api(f"/devices/{me}/helm-apps/manage", body)
    # A setting isn't published before staging has Helm: the server says so instead.
    ok(m.get("chart_version") == old or "hasn't downloaded Helm" in m.get("error", ""), "Manage waits for MyDM's Helm", m)
    # Only while Helm isn't there: once Manage has published, asking again gets 409.
    if "chart_version" not in m:
        m = poll("staging's Helm", lambda: (lambda r: r if "chart_version" in r else None)(api(f"/devices/{me}/helm-apps/manage", body)))
    m = m or {}
    ok(m.get("chart_version") == old, "Manage starts with the version that runs", m)
    assign(pol, version=m.get("version"))
    ln = until("helm-ci-runner", "Compliant", tries=4)
    ok("Compliant" in ln and len(helm("-n ci history runner")) == 1, "and changes nothing on the device", ln)

    # A job runs. (The label is the one GitLab Runner gives its job pods.)
    vm(f"{K} -n ci run job-1 --image {BUSYBOX} --labels job.runner.gitlab.com/pod=lab --command -- sleep 100000")
    vm(f"{K} -n ci wait --for=condition=Ready pod/job-1 --timeout=180s")
    r = api(f"/app-updates/sources/{src['id']}/versions/{new}/urgent", {"reason": "lab"})
    ok("error" not in r, "the newest version is approved and rolled out", r)
    ln = until("helm-ci-runner", "running jobs", tries=20)
    ok("waiting for 1 running jobs" in ln, "the update waits for a running job", ln)
    vm(f"{K} -n ci delete pod job-1 --now")
    ln = until("helm-ci-runner", "is being updated", tries=4, wait=5)
    ok("is being updated" in ln, "then it starts", ln)
    ln = until("helm-ci-runner", "Compliant", tries=40)
    ok("Compliant" in ln and deployed("ci", "runner").get("chart") == f"gitlab-runner-{new}", f"the runner chart {new} runs", ln)
    ok(helm("-n ci get values runner") == before, "every setting is as it was", "values differ")
    cm = vm(f"{K} -n ci get configmap -o yaml")
    ok("LAB=kept" in cm and "concurrent = 7" in cm, "also where the runner reads them", "not in its configuration")
    ok(vm("sudo /usr/local/bin/mydm-helm version --short").startswith("v4."), "Helm 4 from the content store did it", vm("ls -l /usr/local/bin/mydm-helm"))
    sync()
    ok(len(helm("-n ci history runner")) == 2, "once", helm("-n ci history runner"))

    # 3. Our own chart.
    old_c = chart("1.0.0", GOOD)
    subprocess.run(["ssh", *OPTS, f"lab@{ip}", "cat > /tmp/labapp.tgz"], input=old_c, check=True)
    # From a file: sudo writes every command line into the journal, which the leak check reads.
    vm("cat > /tmp/lv.json", stdin=json.dumps({"note": NOTE, "size": 2}))
    vm(f"{H} -n lab install labapp /tmp/labapp.tgz --create-namespace -f /tmp/lv.json --wait --timeout 3m; rm -f /tmp/labapp.tgz /tmp/lv.json")
    keep = {"note": NOTE, "size": 2}
    ok(helm("-n lab get values labapp") == keep, "a second app is there", helm("-n lab history labapp"))
    pol2 = next((p for p in api("/policies") if p["name"] == "helm lab 2"), None) or api("/policies", {"name": "helm lab 2"})

    bad = chart("1.1.0", NEVER)
    assign(pol2, [setting(bad, "1.1.0")])
    until("labapp", "is being updated", tries=4, wait=5)
    ln = until("labapp", "runs as before", tries=30)
    ok("Failed" in ln and "runs as before" in ln, "a version that never gets ready is told", ln)
    ok(deployed("lab", "labapp").get("chart") == "labapp-1.0.0" and helm("-n lab get values labapp") == keep, "and the old one runs with its settings", helm("-n lab history labapp"))
    n = len(helm("-n lab history labapp"))
    sync()
    ok(len(helm("-n lab history labapp")) == n, "it isn't tried again by itself", helm("-n lab history labapp"))
    assign(pol2, [setting(bad, "1.1.0", attempt=1)])
    ln = until("labapp", "is being updated", tries=3, wait=5)
    ok("is being updated" in ln, "Try again tries again", ln)

    # The power goes in the middle of it: the VM's own reset, as hard as it gets.
    vm("sudo sh -c 'sync; echo 1 > /proc/sys/kernel/sysrq; (sleep 1; echo b > /proc/sysrq-trigger) >/dev/null 2>&1 &'")
    t.terminate()
    time.sleep(40)
    poll("the VM", lambda: "up" in vm("uptime", timeout=30), tries=20, wait=10)
    vm("sudo systemd-run --unit gitlab-stub --property Restart=always /usr/bin/python3 /opt/gitlab-stub.py")
    t = tunnel()
    state = helm("-n lab history labapp") or poll("the cluster", lambda: helm("-n lab history labapp"))
    ok(state and state[-1]["status"].startswith("pending-"), "the power cut left the update half done", state)
    ln = until("labapp", "interrupted", tries=10)
    ok("interrupted" in ln, "the agent takes it back", ln)
    ln = until("labapp", "runs as before", tries=20)
    ok(deployed("lab", "labapp").get("chart") == "labapp-1.0.0" and helm("-n lab get values labapp") == keep, "and the old version runs with its settings", ln)

    quoting = chart("1.2.0", GOOD, extra='{{ fail (printf "note %s is not allowed" .Values.note) }}\n')
    assign(pol2, [setting(quoting, "1.2.0")])
    ln = until("labapp", "runs as before", tries=12)
    ok("is not allowed" in ln and NOTE not in ln, "a chart's error is told without the setting it quotes", ln.replace(NOTE, "<THE SECRET>"))

    good = chart("1.3.0", GOOD)
    assign(pol2, [setting(good, "1.3.0")])
    ln = until("labapp", "Compliant", tries=20)
    ok("Compliant" in ln and deployed("lab", "labapp").get("chart") == "labapp-1.3.0", "a good version then goes in", ln)
    env = vm(f"{K} -n lab get deploy labapp -o jsonpath='{{.spec.replicas}} {{.spec.template.spec.containers[0].env[*].value}}'")
    ok(env == f"2 {NOTE} default-of-1.3.0", "with the person's settings and the new chart's own defaults", env.replace(NOTE, "<NOTE>"))

    # An app of k3s' own Helm controller.
    vm(f"{K} apply -f -", stdin="apiVersion: helm.cattle.io/v1\nkind: HelmChart\nmetadata: {name: labapp, namespace: kube-system}\n"
                                "spec: {targetNamespace: lab, chart: labapp, repo: http://127.0.0.1:1/}\n")
    assign(pol2, [setting(chart("1.4.0", GOOD), "1.4.0")])
    ln = until("labapp", "HelmChart", tries=3, wait=5)
    ok("HelmChart" in ln and deployed("lab", "labapp").get("chart") == "labapp-1.3.0", "an app k3s manages is left alone", ln)
    # The HelmChart object stays until after the last check: removing it can make k3s' own Helm
    # controller uninstall the release, which would be k3s' doing, not MyDM's.

    # Nothing secret anywhere, and dropping the settings leaves the apps.
    # The values go in through a file: on a command line sudo would put them in the journal itself.
    vm("umask 077; cat > /tmp/helm-pat", stdin=f"{STAND_IN}\n{NOTE}\n")
    found = vm(f"sudo grep -rlF -f /tmp/helm-pat {DIR} /run/mydm-helm /var/log/mydm 2>/dev/null; sudo journalctl --no-pager | grep -cF -f /tmp/helm-pat")
    who = vm("sudo journalctl --no-pager -o json | grep -F -f /tmp/helm-pat | python3 -c \"import sys, json; "
             "print(sorted({json.loads(l).get('SYSLOG_IDENTIFIER', '?') for l in sys.stdin}))\"; rm -f /tmp/helm-pat")
    ok(found == "0" and STAND_IN not in log and NOTE not in log, "no setting in the agent's files, output or the journal", f"{found}, from {who}")
    inv = json.dumps(api(f"/devices/{me}/inventory"))
    ok(STAND_IN not in inv and NOTE not in inv, "nor on the server")
    api(f"/device-groups/{group['id']}/policies", {"assignments": []}, "PUT")
    sync()
    rel = vm(f"{K} get secrets -A -l owner=helm --no-headers -o custom-columns=NS:.metadata.namespace,NAME:.metadata.name,STATUS:.metadata.labels.status 2>&1")
    lab_app, ci_app = deployed("lab", "labapp").get("chart"), deployed("ci", "runner").get("chart")
    ok(lab_app == "labapp-1.3.0" and ci_app == f"gitlab-runner-{new}", "dropping the settings leaves both apps running",
       f"labapp: {lab_app}, runner: {ci_app}; releases: {rel}")
    ok("No such file" in vm("ls /usr/local/bin/mydm-helm 2>&1"), "and takes MyDM's Helm away")
    vm(f"{K} -n kube-system patch helmchart labapp --type=merge -p '{{\"metadata\":{{\"finalizers\":[]}}}}'; {K} -n kube-system delete helmchart labapp --wait=false")
finally:
    try:
        t.terminate()
        print(vm("tail -8 /tmp/helm-sync.log").replace(STAND_IN, "<TOKEN>").replace(NOTE, "<NOTE>"), flush=True)
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
