# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the container inventory (docs/design/device-inventory-and-change-history.md "Container
engines") against real container runtimes and Kubernetes distributions on an Ubuntu 24.04 VM.

    python server/deploy/lab-linux-containers-test.py <vm ip> <linux agent binary> [stage ...]

Needs no server: each stage installs a runtime or a cluster from its publisher, starts something on
it, reads what `mdm-agent inventory containers` prints as root, and removes it again. Stages:
docker, kind, minikube, containerd, podman, incus, lxc, nspawn, apptainer, k3s, k0s, microk8s, rke2,
kubeadm (with CRI-O). The VM needs internet, 8 GB of memory and 20 GB of free disk. Take a snapshot
first and revert it afterwards. Prints PASS / FAIL lines and a total; what each stage reported is
kept in .lab-containers/<stage>.json.
"""
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
OUT = os.path.join(ROOT, ".lab-containers")
BIN = "/opt/mdm-containers/mdm-agent"
# Put in a container's environment everywhere: it must never be in the inventory. Not a secret.
MARK = "lab-value-that-must-stay-here"
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]

ip, agent, only = sys.argv[1], sys.argv[2], sys.argv[3:]
passed = failed = 0


def ok(cond, what, seen=None):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
    print("PASS:" if cond else "FAIL:", what, "" if cond or seen is None else json.dumps(seen)[:1500], flush=True)


def vm(script, timeout=1500):
    """A script as root in the VM; bytes, so Windows adds no carriage returns."""
    r = subprocess.run(["ssh", *OPTS, f"lab@{ip}", "sudo bash -s"], capture_output=True, timeout=timeout,
                       input=("export DEBIAN_FRONTEND=noninteractive HOME=/root\n" + script + "\n").encode())
    out = r.stdout.decode(errors="replace").strip()
    if r.returncode != 0:
        print(f"  (exit {r.returncode}) {out[-600:]}\n  {r.stderr.decode(errors='replace').strip()[-900:]}", flush=True)
    return out


def inventory(stage):
    r = subprocess.run(["ssh", *OPTS, f"lab@{ip}", f"sudo {BIN} inventory containers"], capture_output=True, timeout=600)
    text = r.stdout.decode(errors="replace")
    os.makedirs(OUT, exist_ok=True)
    open(os.path.join(OUT, stage + ".json"), "w", encoding="utf-8").write(text)
    try:
        v = json.loads(text[text.index("{"):])
    except ValueError:
        print("  no JSON:", text[:300], r.stderr.decode(errors="replace")[-600:], flush=True)
        return {}
    v = v.get("containers") if isinstance(v.get("containers"), dict) else v
    ok(MARK not in text, f"{stage}: no environment value in the inventory")
    return v


def find(rows, **want):
    return next((r for r in rows or [] if all(r.get(k) == v for k, v in want.items())), None)


def wait(cond, tries=40, pause=15):
    """Run a shell test until it succeeds."""
    for _ in range(tries):
        if subprocess.run(["ssh", *OPTS, f"lab@{ip}", "sudo bash -s"], input=cond.encode(), capture_output=True).returncode == 0:
            return True
        time.sleep(pause)
    return False


# A deployment, a cron job and a pod whose image can't be pulled.
MANIFEST = f"""
apiVersion: v1
kind: Namespace
metadata: {{name: lab}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {{name: web, namespace: lab}}
spec:
  replicas: 2
  selector: {{matchLabels: {{app: web}}}}
  template:
    metadata: {{labels: {{app: web}}}}
    spec:
      tolerations: [{{operator: Exists}}]
      containers:
      - name: web
        image: docker.io/library/busybox:1.37
        command: ["sleep", "100000"]
        env: [{{name: LAB, value: {MARK}}}]
        ports: [{{containerPort: 8080}}]
---
apiVersion: batch/v1
kind: CronJob
metadata: {{name: nightly, namespace: lab}}
spec:
  schedule: "0 3 1 1 *"
  jobTemplate:
    spec:
      template:
        spec:
          restartPolicy: Never
          containers: [{{name: job, image: "docker.io/library/busybox:1.37", command: ["true"]}}]
---
apiVersion: v1
kind: Pod
metadata: {{name: broken, namespace: lab}}
spec:
  tolerations: [{{operator: Exists}}]
  containers: [{{name: c, image: "registry.invalid/none:1"}}]
"""


def cluster(stage, kubectl, key, distribution, engine=None, helm=True):
    """Workloads (and a Helm release) on a cluster, then everything the inventory says about it."""
    if not wait(f"{kubectl} get nodes --no-headers | grep -qw Ready"):
        print("  cluster not ready:", vm(f"{kubectl} get nodes 2>&1; {kubectl} describe nodes 2>&1 | grep -A8 Conditions; {kubectl} -n kube-system get pods -o wide 2>&1; journalctl -u kubelet --no-pager 2>/dev/null | tail -20; tail -20 /var/lib/rancher/rke2/agent/logs/kubelet.log 2>/dev/null")[-4000:], flush=True)
    vm(f"{kubectl} apply -f - <<'EOF'\n{MANIFEST}\nEOF\n{kubectl} -n lab rollout status deployment web --timeout=600s")
    if helm:
        vm(f"""command -v helm >/dev/null || curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash >/dev/null
            rm -rf /tmp/labchart && helm create /tmp/labchart >/dev/null
            (umask 077; {kubectl} config view --raw --minify > /root/lab.kubeconfig)
            helm --kubeconfig /root/lab.kubeconfig install shop /tmp/labchart -n lab --set replicaCount=0 --set podAnnotations.lab={MARK} >/dev/null
            helm --kubeconfig /root/lab.kubeconfig upgrade shop /tmp/labchart -n lab --set replicaCount=0 --set podAnnotations.lab={MARK} >/dev/null
            rm -f /root/lab.kubeconfig""")
    wait(f"{kubectl} -n lab get pod broken -o jsonpath='{{.status.containerStatuses[0].state.waiting.reason}}' | grep -q Pull", 20, 6)
    v = inventory(stage)
    c = find(v.get("clusters"), key=key)
    ok(c and c["distribution"] == distribution and c.get("running") and c.get("answered") and c.get("role") == "server"
       and str(c.get("version", "")).startswith("v1."), f"{stage}: cluster {distribution} {c and c.get('version')}", v.get("clusters"))
    n = [n for n in v.get("nodes", []) if n["cluster"] == key]
    ok(n and n[0].get("state") == "ready" and n[0].get("version") and n[0].get("runtime"), f"{stage}: node ready", n)
    w = find(v.get("workloads"), cluster=key, namespace="lab", kind="Deployment", name="web")
    ok(w and w["state"] == "running" and w["ready"] == 2 and w["ports"] == ["8080/tcp"] and "busybox" in w["images"][0],
       f"{stage}: deployment", w)
    w = find(v.get("workloads"), cluster=key, namespace="lab", kind="CronJob", name="nightly")
    ok(w and w["state"] == "scheduled", f"{stage}: cron job", w)
    pods = [p for p in v.get("pods", []) if p["namespace"] == "lab" and p.get("cluster") == key]
    ok(sum(p.get("workload") == "Deployment/web" and p["state"] == "running" for p in pods) == 2, f"{stage}: pods of the deployment", pods)
    b = find(pods, name="broken")
    ok(b and b["state"] == "pending" and "Pull" in b.get("reason", ""), f"{stage}: waiting pod with its reason", b)
    if helm:
        a = find(v.get("apps"), cluster=key, namespace="lab", name="shop")
        ok(a and a.get("chart") == "labchart" and a.get("version") == "0.1.0" and a["status"] == "deployed", f"{stage}: Helm app", v.get("apps"))
    if engine:
        e = find(v.get("engines"), key=engine)
        ok(e and e.get("running") and e.get("answered") is not False and e.get("version"), f"{stage}: engine {engine} {e and e.get('version')}", v.get("engines"))
        k = [k for k in v.get("containers", []) if k["engine"] == engine and k.get("namespace") == "lab"]
        ok(len(k) == 2 and all(x["state"] == "running" and "busybox" in x["image"] and x["name"].endswith("/web") for x in k), f"{stage}: containers of the pods", k)
        ok(any(any("busybox" in t for t in i.get("tags", [])) and i.get("size_bytes") for i in v.get("images", []) if i["engine"] == engine), f"{stage}: images",
           v.get("images", [])[:5])
    return v


def apt(*packages):
    vm("apt-get update -qq >/dev/null; apt-get install -y -qq " + " ".join(packages) + " >/dev/null")


def docker_on():
    vm("command -v docker >/dev/null || { apt-get update -qq >/dev/null; apt-get install -y -qq docker.io >/dev/null; }; systemctl start docker")


def docker():
    docker_on()
    vm(f"docker run -d --name labweb -e LAB={MARK} -p 127.0.0.1:18080:80 busybox:1.37 sleep 100000 >/dev/null")
    v = inventory("docker")
    e = find(v.get("engines"), key="docker")
    ok(e and e["running"] and "runc" in e.get("oci_runtimes", []), "docker: engine with its low-level runtimes", v.get("engines"))
    c = find(v.get("containers"), engine="docker", name="labweb")
    ok(c and c["state"] == "running" and c["ports"] == ["127.0.0.1:18080->80/tcp"], "docker: container", c)
    ok(not find(v.get("engines"), key="containerd"), "docker: its own containerd isn't listed twice", v.get("engines"))
    vm("docker rm -f labweb >/dev/null; systemctl stop docker.socket docker")
    v = inventory("docker-stopped")
    ok((find(v.get("engines"), key="docker") or {}).get("running") is False, "docker: stopped", v.get("engines"))
    ok(vm("systemctl is-active docker; true") != "active", "docker: the agent didn't start it")


def kind():
    docker_on()
    vm("""curl -fsSLo /usr/local/bin/kind https://kind.sigs.k8s.io/dl/latest/kind-linux-amd64 && chmod +x /usr/local/bin/kind
          printf 'kind: Cluster\\napiVersion: kind.x-k8s.io/v1alpha4\\nnodes: [{role: control-plane}, {role: worker}]\\n' > /tmp/kind.yaml
          kind create cluster --name dev --config /tmp/kind.yaml --wait 300s 2>/dev/null""")
    v = inventory("kind")
    c = find(v.get("clusters"), distribution="kind")
    ok(c and c["name"] == "dev" and c["running"] and c["engine"] == "docker" and str(c.get("version", "")).startswith("v1."), "kind: cluster", v.get("clusters"))
    ok(len(v.get("clusters", [])) == 1, "kind: its kubelets aren't taken for the host's own", v.get("clusters"))
    ok(sorted(n["roles"][0] for n in v.get("nodes", [])) == ["control-plane", "worker"], "kind: nodes", v.get("nodes"))
    vm("kind delete cluster --name dev 2>/dev/null")


def minikube():
    docker_on()
    vm("""curl -fsSLo /usr/local/bin/minikube https://github.com/kubernetes/minikube/releases/latest/download/minikube-linux-amd64 && chmod +x /usr/local/bin/minikube
          usermod -aG docker lab
          sudo -iu lab minikube start -p labmk --driver=docker --nodes=2 --memory=2200 --cpus=2 >/dev/null""")
    v = inventory("minikube")
    c = find(v.get("clusters"), distribution="minikube")
    ok(c and c["name"] == "labmk" and c["running"] and c.get("user") == "lab" and str(c.get("version", "")).startswith("v1."), "minikube: cluster", v.get("clusters"))
    ok(len(v.get("clusters", [])) == 1, "minikube: listed once", v.get("clusters"))
    ok(sorted(n["roles"][0] for n in v.get("nodes", [])) == ["control-plane", "worker"], "minikube: nodes", v.get("nodes"))
    vm("sudo -iu lab minikube delete -p labmk >/dev/null")


def containerd():
    vm("apt-get purge -y -qq docker.io containerd >/dev/null; apt-get autoremove -y -qq >/dev/null; rm -rf /var/lib/docker /var/lib/containerd")
    apt("containerd")
    vm(f"""systemctl start containerd
          ctr images pull docker.io/library/busybox:1.37 >/dev/null
          ctr run -d --env LAB={MARK} docker.io/library/busybox:1.37 labctr sleep 100000""")
    v = inventory("containerd-ctr")
    e = find(v.get("engines"), key="containerd")
    ok(e and e["running"] and e.get("version") and any("runc" in r for r in e.get("oci_runtimes", [])), "containerd (ctr): engine", v.get("engines"))
    ok((find(v.get("containers"), name="labctr") or {}).get("state") == "running", "containerd (ctr): container", v.get("containers"))
    ok(any(i.get("tags") == ["docker.io/library/busybox:1.37"] and i.get("size_bytes") for i in v.get("images", [])), "containerd (ctr): image", v.get("images"))
    vm("""u=$(curl -fsSL https://api.github.com/repos/containerd/nerdctl/releases/latest | grep -o 'https://[^"]*nerdctl-full-[^"]*linux-amd64.tar.gz' | head -1)
          curl -fsSL "$u" | tar -xz -C /usr/local bin/nerdctl libexec/cni""")
    vm(f"nerdctl run -d --name labnerd -e LAB={MARK} -p 127.0.0.1:18081:80 busybox:1.37 sleep 100000 >/dev/null")
    v = inventory("containerd-nerdctl")
    c = find(v.get("containers"), name="labnerd")
    ok(c and c["state"] == "running" and c["ports"] == ["127.0.0.1:18081->80/tcp"], "containerd (nerdctl): container", v.get("containers"))
    ok(any(i.get("tags") and i.get("size_bytes") for i in v.get("images", [])), "containerd (nerdctl): image", v.get("images"))
    vm("nerdctl rm -f labnerd labctr >/dev/null 2>&1; systemctl stop containerd; rm -f /usr/local/bin/nerdctl")
    v = inventory("containerd-stopped")
    ok((find(v.get("engines"), key="containerd") or {}).get("running") is False, "containerd: stopped", v.get("engines"))


def podman():
    apt("podman")
    vm(f"podman run -d --name labpod -e LAB={MARK} docker.io/library/busybox:1.37 sleep 100000 >/dev/null")
    v = inventory("podman")
    # Podman has no service to run, so it says nothing about running.
    ok((find(v.get("engines"), key="podman") or {}).get("version") and find(v.get("containers"), name="labpod", state="running"), "podman: engine and container", v)
    vm("podman rm -f labpod >/dev/null")


def incus():
    apt("incus")
    vm(f"incus admin init --minimal && incus launch images:alpine/edge labsys -c environment.LAB={MARK} >/dev/null")
    v = inventory("incus")
    e = find(v.get("engines"), key="incus")
    ok(e and e["running"] and e.get("version") and e.get("storage_driver"), "incus: engine", v.get("engines"))
    c = find(v.get("containers"), engine="incus", name="labsys")
    ok(c and c["state"] == "running" and c.get("image"), "incus: container", v.get("containers"))
    ok(any(i["engine"] == "incus" and i.get("tags") for i in v.get("images", [])), "incus: image", v.get("images"))
    vm("incus delete -f labsys; systemctl stop incus.socket incus; systemctl start incus.socket")
    v = inventory("incus-stopped")
    ok((find(v.get("engines"), key="incus") or {}).get("running") is False, "incus: stopped", v.get("engines"))
    ok(vm("systemctl is-active incus.service; true") != "active", "incus: the agent didn't wake it through its socket")
    vm("apt-get purge -y -qq incus >/dev/null")


def lxc():
    apt("lxc", "lxc-templates", "busybox-static")
    vm("lxc-create -n lablxc -t busybox >/dev/null && lxc-start -n lablxc")
    v = inventory("lxc")
    ok(find(v.get("engines"), key="lxc") and find(v.get("containers"), engine="lxc", name="lablxc", state="running"), "lxc: container", v)
    vm("lxc-stop -k -n lablxc; lxc-destroy -n lablxc >/dev/null")


def nspawn():
    apt("systemd-container", "busybox-static")
    vm("""d=/var/lib/machines/labns; mkdir -p $d/bin $d/etc $d/usr; cp /bin/busybox $d/bin/; ln -sf busybox $d/bin/sleep; touch $d/etc/os-release
          systemd-run --unit=labns systemd-nspawn -D $d /bin/sleep 100000 2>/dev/null; sleep 3""")
    v = inventory("nspawn")
    ok(find(v.get("containers"), engine="nspawn", name="labns", state="running"), "nspawn: machine", v)
    vm("systemctl stop labns")
    v = inventory("nspawn-stopped")
    ok(find(v.get("containers"), engine="nspawn", name="labns", state="stopped"), "nspawn: stopped machine", v.get("containers"))
    vm("rm -rf /var/lib/machines/labns")


def apptainer():
    vm("""u=$(curl -fsSL https://api.github.com/repos/apptainer/apptainer/releases/latest | grep -o 'https://[^"]*/apptainer_[^"]*_amd64.deb' | head -1)
          apt-get update -qq >/dev/null
          # GitHub's API may be rate limited, and the release may need newer libraries: then the project's PPA.
          { [ -n "$u" ] && curl -fsSLo /tmp/apptainer.deb "$u" && apt-get install -y -qq /tmp/apptainer.deb >/dev/null; } ||
          { add-apt-repository -y ppa:apptainer/ppa >/dev/null && apt-get install -y -qq apptainer >/dev/null; }
          apptainer --version""")
    v = inventory("apptainer")
    e = find(v.get("engines"), key="apptainer")
    ok(e and e.get("version") and not find(v.get("engines"), key="singularity"), "apptainer: version, listed once", v.get("engines"))


def k3s():
    vm("curl -fsSL https://get.k3s.io | sh - >/dev/null 2>&1")
    v = cluster("k3s", "/usr/local/bin/k3s kubectl", "k3s", "k3s", "containerd:k3s")
    ok(find(v.get("apps"), name="traefik"), "k3s: an app it installs itself", v.get("apps"))
    # It runs, but its API doesn't answer.
    vm("iptables -I INPUT -i lo -p tcp --dport 6443 -j DROP; iptables -I INPUT -i lo -p tcp --dport 6444 -j DROP")
    v = inventory("k3s-deaf")
    c = find(v.get("clusters"), key="k3s")
    ok(c and c["running"] and c["answered"] is False, "k3s: runs but doesn't answer", v.get("clusters"))
    vm("iptables -D INPUT -i lo -p tcp --dport 6443 -j DROP; iptables -D INPUT -i lo -p tcp --dport 6444 -j DROP; /usr/local/bin/k3s-killall.sh >/dev/null 2>&1; systemctl stop k3s")
    v = inventory("k3s-stopped")
    ok((find(v.get("clusters"), key="k3s") or {}).get("running") is False, "k3s: stopped", v.get("clusters"))
    vm("/usr/local/bin/k3s-uninstall.sh >/dev/null 2>&1")


def k0s():
    vm("curl -fsSL https://get.k0s.sh | sh >/dev/null 2>&1; K=$(command -v k0s); $K install controller --single && $K start")
    cluster("k0s", "$(command -v k0s || echo /usr/local/bin/k0s) kubectl", "k0s", "k0s", "containerd:k0s")
    vm("K=$(command -v k0s); $K stop; sleep 5; $K reset >/dev/null 2>&1; rm -f $K; true")


def microk8s():
    vm("snap install microk8s --classic >/dev/null 2>&1; microk8s status --wait-ready --timeout 600 >/dev/null")
    cluster("microk8s", "/snap/bin/microk8s kubectl", "microk8s", "microk8s", "containerd:microk8s")
    # A running microk8s may refuse to go; stop it first and check it is gone, or the next cluster sees its pods.
    vm("microk8s stop >/dev/null 2>&1; snap remove --purge microk8s >/dev/null 2>&1 || { sleep 30; snap remove --purge microk8s; }")
    ok(not vm("snap list microk8s 2>/dev/null"), "microk8s: removed again")


def rke2():
    vm("curl -fsSL https://get.rke2.io | sh - >/dev/null 2>&1; systemctl enable --now rke2-server >/dev/null 2>&1")
    cluster("rke2", "/var/lib/rancher/rke2/bin/kubectl --kubeconfig=/etc/rancher/rke2/rke2.yaml", "rke2", "rke2", "containerd:rke2")
    vm("/usr/local/bin/rke2-uninstall.sh >/dev/null 2>&1")


def kubeadm():
    vm("""v=$(curl -fsSL https://dl.k8s.io/release/stable.txt | cut -d. -f1,2)
          # The CRI-O project's packages may be one minor version behind.
          c=$v; curl -fsSLo /dev/null https://download.opensuse.org/repositories/isv:/cri-o:/stable:/$v/deb/Release.key || c=v1.$(( ${v#v1.} - 1 ))
          mkdir -p /etc/apt/keyrings
          curl -fsSL https://pkgs.k8s.io/core:/stable:/$c/deb/Release.key | gpg --dearmor --yes -o /etc/apt/keyrings/k8s.gpg
          echo "deb [signed-by=/etc/apt/keyrings/k8s.gpg] https://pkgs.k8s.io/core:/stable:/$c/deb/ /" > /etc/apt/sources.list.d/k8s.list
          curl -fsSL https://download.opensuse.org/repositories/isv:/cri-o:/stable:/$c/deb/Release.key | gpg --dearmor --yes -o /etc/apt/keyrings/crio.gpg
          echo "deb [signed-by=/etc/apt/keyrings/crio.gpg] https://download.opensuse.org/repositories/isv:/cri-o:/stable:/$c/deb/ /" > /etc/apt/sources.list.d/crio.list
          apt-get update -qq >/dev/null; apt-get install -y -qq cri-o kubelet kubeadm kubectl cri-tools >/dev/null
          swapoff -a; modprobe br_netfilter; sysctl -qw net.ipv4.ip_forward=1
          f=$(ls /etc/cni/net.d/*bridge*.disabled 2>/dev/null | head -1); [ -n "$f" ] && mv "$f" "${f%.disabled}"
          systemctl start crio
          kubeadm init --cri-socket unix:///var/run/crio/crio.sock --pod-network-cidr 10.85.0.0/16 >/dev/null""")
    cluster("kubeadm", "kubectl --kubeconfig=/etc/kubernetes/admin.conf", "kubernetes", "kubeadm", "crio")
    vm("kubeadm reset -f >/dev/null 2>&1; systemctl stop crio")
    v = inventory("crio-stopped")
    ok((find(v.get("engines"), key="crio") or {}).get("running") is False, "crio: stopped", v.get("engines"))


STAGES = [docker, kind, minikube, containerd, podman, incus, lxc, nspawn, apptainer, k3s, k0s, microk8s, rke2, kubeadm]
# Right after boot sshd may close the first copies; try again, the last time over the old protocol.
for attempt in range(6):
    legacy = ["-O"] if attempt == 5 else []
    if subprocess.run(["scp", "-q", *legacy, *OPTS, agent, f"lab@{ip}:/tmp/mdm-agent-containers"]).returncode == 0:
        break
    time.sleep(10)
else:
    sys.exit("could not copy the agent to the VM")
# Ubuntu's own updates would hold the package lock.
vm("systemctl stop apt-daily.timer apt-daily-upgrade.timer unattended-upgrades; systemctl mask unattended-upgrades 2>/dev/null\n"
   "echo 'DPkg::Lock::Timeout \"600\";' > /etc/apt/apt.conf.d/90lab-lock")
vm(f"install -D -m 0755 /tmp/mdm-agent-containers {BIN}; apt-get install -y -qq curl gnupg iptables >/dev/null")
for stage in STAGES:
    if only and stage.__name__ not in only:
        continue
    print(f"--- {stage.__name__}", flush=True)
    try:
        stage()
    except Exception as e:  # noqa: BLE001 - one stage must not stop the others
        ok(False, f"{stage.__name__}: {type(e).__name__}: {str(e)[:300]}")
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
