# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: updating containers to approved images on a Linux VM
(docs/design/helm-and-container-updates.md, "Containers"; contract §80), against the branch test
server of `lab.sh up ctrupdate` (staging on, since it downloads the images).

    python server/deploy/lab-linux-container-update-test.py <vm ip> <linux agent binary>

Runs a second agent copy (this branch's build) with its own state directory through an SSH reverse
tunnel to 127.0.0.1:26841, one `sync` at a time.

1. Docker, Docker Compose and Podman as somebody would install them, and nginx one minor version
   behind in four containers: a plain `docker run` one with an environment value of its own, a
   Compose service that names a fixed version, a Podman one, and one whose own command refuses any
   other nginx version (it stands in for an image that doesn't come up).
2. Track nginx, Manage each container, approve the newest `1.x-alpine`: the plain one is replaced
   with its name, port, volume, network, restart rule and environment kept; the Compose file gets
   the new tag (Change the tag in the Compose file); the picky one comes back as it was and isn't
   tried again by itself.
3. The power goes while the Podman container is being replaced: the next round puts the old one back;
   Try again then updates it.
4. No environment value in the agent's files, its output, the journal or on the server.

The VM needs internet. Take a snapshot first and revert it afterwards. Prints PASS / FAIL lines and
a total.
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
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-ctrupdate")
API = "http://127.0.0.1:26840"
DIR = "/var/lib/mdm-ctr"
BIN = "/opt/mdm-ctr/mdm-agent"
OLD = "1.27-alpine"
IMAGE = f"nginx:{OLD}"
# A made-up value that must never leave the container.
SECRET = "lab-container-secret-kept"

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


def api(path, body=None, method=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if data is not None else "GET"), data=data,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=600) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return {"status": e.code, "error": e.read().decode(errors="replace")[:500]}


def tunnel():
    p = subprocess.Popen(["ssh", *OPTS, "-o", "ExitOnForwardFailure=yes", "-N", "-R", "26841:127.0.0.1:26841", f"lab@{ip}"])
    time.sleep(3)
    return p


def sync():
    global log
    out = vm(f"sudo {BIN} --dir {DIR} sync > /tmp/ctr-sync.log 2>&1; echo rc=$?; cat /tmp/ctr-sync.log")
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


def gone(name, cli="docker"):
    """No container of that name (inspect prints `[]` and its error goes to stderr)."""
    return name not in vm(f"sudo {cli} ps -a --format '{{{{.Names}}}}'").split()


def docker(fmt, name, cli="docker"):
    return vm(f"sudo {cli} inspect -f '{fmt}' {name} 2>&1")


COMPOSE = f"""services:
  shop:
    image: {IMAGE}
    ports: ["18082:80"]
    restart: unless-stopped
"""

t = tunnel()
try:
    # 1. What somebody set up by hand.
    vm("sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null; "
       "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io docker-compose-v2 podman >/dev/null 2>&1", timeout=1800)
    ok("Server" in vm("sudo docker version 2>&1") and "podman version" in vm("sudo podman --version"), "Docker and Podman are there",
       vm("sudo docker version 2>&1 | tail -3"))
    # From a file: sudo writes every command line into the journal, which the leak check reads.
    vm("umask 077; cat > /tmp/web.env", stdin=f"LAB_NOTE={SECRET}\n")
    vm(f"sudo docker network create labnet >/dev/null; sudo docker volume create labdata >/dev/null; "
       f"sudo docker run -d --name web --restart unless-stopped -p 18081:80 -v labdata:/usr/share/nginx/html/data "
       f"--network labnet --network-alias site --env-file /tmp/web.env {IMAGE} >/dev/null; rm -f /tmp/web.env")
    vm("sudo mkdir -p /opt/labshop && sudo tee /opt/labshop/compose.yaml >/dev/null", stdin=COMPOSE)
    vm("cd /opt/labshop && sudo docker compose up -d >/dev/null 2>&1")
    picky = "sh -c 'nginx -v 2>&1 | grep -q 1.27 && exec nginx -g \"daemon off;\"'"
    vm(f"sudo docker run -d --name picky --restart unless-stopped {IMAGE} {picky} >/dev/null")
    vm(f"sudo podman run -d --name pweb --restart always -p 18083:80 docker.io/library/{IMAGE} >/dev/null")
    names = vm("sudo docker ps --format '{{.Names}}' | sort; sudo podman ps --format '{{.Names}}'")
    ok(all(n in names for n in ("web", "labshop-shop-1", "picky", "pweb")), "four containers run nginx " + OLD, names)
    old_id = docker("{{.Image}}", "web")

    subprocess.run(["scp", "-q", *OPTS, agent, f"lab@{ip}:/tmp/mdm-agent-ctr"], check=True)
    vm(f"sudo install -D -m 0755 /tmp/mdm-agent-ctr {BIN} && rm -f /tmp/mdm-agent-ctr")
    run = time.strftime("%Y%m%d-%H%M%S")
    group = api("/device-groups", {"name": f"container lab {run}"})
    token = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group["id"]})["token"]
    # The token goes in a root-only file, never on the command line (AGENTS.md).
    vm("sudo sh -c 'umask 077; cat > /root/ctr-token'", stdin=token + "\n")
    print("  ", vm(f"sudo {BIN} --dir {DIR} enroll --server http://127.0.0.1:26841 --token-file /root/ctr-token --allow-http 2>&1 | tail -2; "
                   "sudo rm -f /root/ctr-token"), flush=True)
    sync()
    me = max((d for d in api("/devices")["items"] if d["status"] != "retired" and d.get("device_group_id") == group["id"]), key=lambda d: d["id"])["id"]
    images = lambda: api(f"/devices/{me}/container-images")  # noqa: E731
    one = lambda n: next((c for c in images()["items"] if c["name"] == n), {})  # noqa: E731
    ok(images().get("can_manage") and one("web").get("manageable"), "the device lists its containers and can update them", images())

    # 2. Track, Manage, approve.
    w = one("web")
    if not w.get("sources"):
        feeds = api("/app-feeds")
        feed = next((f for f in feeds if f["kind"] == "oci" and "docker.io" in f["url"]), None) or \
            api("/app-feeds", {"name": "Registry: docker.io", "kind": "oci", "url": "https://docker.io"})
        api("/app-updates/sources", {"feed_id": feed["id"], "package_id": w["track"]["repository"],
                                     "prefs": {"follow": w["track"]["follow"]}, "quarantine_days": 0, "min_watch_hours": 1})
    src = poll("staging's first look", lambda: next((s for s in one("web")["sources"] if s.get("newest_version")), None))
    ok(src and src["follows"] == "1.x-alpine" and src["update_available"], "a newer 1.x-alpine is available", src)
    new = src["newest_version"]
    pol = api("/policies", {"name": f"container lab {run}"})
    m = api(f"/devices/{me}/container-images/manage", {"engine": "docker", "name": "web", "source_id": src["source_id"],
                                                         "policy_id": pol["id"], "health_seconds": 20})
    ok(m.get("platform") == "linux/amd64", "Manage puts web into the policy and asks for linux/amd64", m)
    again = api(f"/devices/{me}/container-images/manage", {"engine": "docker", "name": "web", "source_id": src["source_id"], "policy_id": pol["id"]})
    ok(again.get("status") == 409, "once", again)
    for name, more in (("labshop-shop-1", {"edit_compose": True}), ("picky", {})):
        m = api(f"/devices/{me}/container-images/manage", {"engine": "docker", "name": name, "source_id": src["source_id"],
                                                             "policy_id": pol["id"], "health_seconds": 20, **more})
    ok(m.get("version"), "and the other two", m)
    api(f"/device-groups/{group['id']}/policies", {"assignments": [{"policy_id": pol["id"], "version": m["version"], "priority": 10}]}, "PUT")
    ln = line(sync(), "container-docker-web")
    ok("Pending" in ln or "Compliant" in ln, "nothing changes before a version is approved", ln)
    ok(docker("{{.Image}}", "web") == old_id, "web still runs the old image")

    ready = poll("the download", lambda: next((v for v in api(f"/app-updates/sources/{src['source_id']}")["versions"]
                                               if v["version"] == new and v.get("sha256")), None))
    ok(ready, "staging downloaded the image for linux/amd64", api(f"/app-updates/sources/{src['source_id']}"))
    r = api(f"/app-updates/sources/{src['source_id']}/versions/{new}/urgent", {"reason": "lab"})
    ok("error" not in (r or {}), f"{new} is approved and rolled out", r)

    ln = until("container-docker-web", "Compliant", tries=20)
    ok("Compliant" in ln and docker("{{.Config.Image}}", "web").endswith(new), f"web runs nginx:{new}", ln)
    ok(docker("{{.State.Running}} {{.HostConfig.RestartPolicy.Name}} {{json .HostConfig.PortBindings}}", "web")
       == 'true unless-stopped {"80/tcp":[{"HostIp":"","HostPort":"18081"}]}', "with its port and restart rule",
       docker("{{.State.Running}} {{.HostConfig.RestartPolicy.Name}} {{json .HostConfig.PortBindings}}", "web"))
    ok("labdata" in docker("{{json .Mounts}}", "web") and "site" in docker("{{json .NetworkSettings.Networks.labnet.Aliases}}", "web"),
       "its volume and network alias", docker("{{json .Mounts}} {{json .NetworkSettings.Networks}}", "web"))
    env = vm("sudo docker exec web printenv LAB_NOTE NGINX_VERSION")
    ok(env.splitlines()[:1] == [SECRET] and new.split("-")[0] in env, "its own environment and the new image's", "environment differs")
    ok("200" in vm("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18081/"), "and answers")
    ok(gone("web-mydm-old"), "the old container is gone")

    ln = until("container-docker-labshop-shop-1", "Compliant", tries=10)
    ok("Compliant" in ln and f"nginx:{new}" in vm("cat /opt/labshop/compose.yaml"), "the Compose file names the new tag", ln)
    ok(docker("{{.Config.Image}}", "labshop-shop-1").endswith(new), "and Compose recreated the service", docker("{{.Config.Image}}", "labshop-shop-1"))
    ok(vm("sudo grep -c . /opt/labshop/compose.yaml") == str(len(COMPOSE.strip().splitlines())) and "No such" in vm("sudo ls /opt/labshop/compose.yaml.mydm-backup 2>&1"),
       "with nothing else in the file changed, and no copy left once it worked", vm("sudo ls /opt/labshop; sudo cat /opt/labshop/compose.yaml"))

    ln = until("container-docker-picky", "container before is back", tries=10)
    ok("Failed" in ln and docker("{{.Config.Image}} {{.State.Running}}", "picky") == f"{IMAGE} true", "picky comes back as it was", ln)
    ln = line(sync(), "container-docker-picky")
    ok("runs as before" in ln and docker("{{.Config.Image}}", "picky") == IMAGE and gone("picky-mydm-old"),
       "and isn't tried again by itself", ln)

    # 3. The power goes while pweb is being replaced. Managed only now, so the rounds above left it.
    socket_before = vm("systemctl is-active podman.socket")
    m = api(f"/devices/{me}/container-images/manage", {"engine": "podman", "name": "pweb", "source_id": src["source_id"],
                                                         "policy_id": pol["id"], "health_seconds": 60})
    ok(m.get("version"), "Manage puts pweb into the policy too", m)
    api(f"/device-groups/{group['id']}/policies", {"assignments": [{"policy_id": pol["id"], "version": m["version"], "priority": 10}]}, "PUT")

    def assigned():
        now = api(f"/device-groups/{group['id']}/policies")
        return next(a["version"] for a in now["assignments"] if a["policy_id"] == pol["id"])
    # One pass of the update engine, which otherwise comes every five minutes.
    rolled = poll("the rollout of pweb's setting", lambda: api("/app-updates/run", {}) is not None and assigned() > m["version"], tries=8, wait=15)
    ok(rolled, "the rollout gives it the approved image", assigned())
    # A unit of its own, so the round goes on after this ssh session ends.
    vm(f"sudo systemd-run --unit ctr-bg --property StandardOutput=file:/var/tmp/ctr-bg.log {BIN} --dir {DIR} sync")
    seen = poll("the replacement", lambda: "pweb-mydm-old" in vm("sudo podman ps -a --format '{{.Names}}'"), tries=60, wait=3)
    ok(seen, "pweb is being replaced", vm("sudo tail -3 /var/tmp/ctr-bg.log"))
    vm("sudo sh -c 'sync; echo 1 > /proc/sys/kernel/sysrq; (sleep 1; echo b > /proc/sysrq-trigger) >/dev/null 2>&1 &'")
    t.terminate()
    time.sleep(40)
    poll("the VM", lambda: "up" in vm("uptime", timeout=30), tries=20, wait=10)
    t = tunnel()
    ln = until("container-podman-pweb", "interrupted", tries=6)
    ok("interrupted" in ln, "the next round takes it back", ln)
    state = docker("{{.Config.Image}} {{.State.Running}}", "pweb", "podman")
    ok(state == f"docker.io/library/{IMAGE} true" and gone("pweb-mydm-old", "podman"),
       "and the old pweb runs", state)
    # The version the rollout assigned: it carries the approved image.
    v = api(f"/policies/{pol['id']}/versions/{assigned()}")
    settings = v["policy"]["settings"]
    for s in settings:
        if s["id"] == "container-podman-pweb":
            s["value"]["attempt"] = 1
    v2 = api(f"/policies/{pol['id']}/versions", {"settings": settings})
    api(f"/device-groups/{group['id']}/policies", {"assignments": [{"policy_id": pol["id"], "version": v2.get("version"), "priority": 10}]}, "PUT")
    ln = until("container-podman-pweb", "Compliant", tries=6)
    ok("Compliant" in ln and docker("{{.Config.Image}}", "pweb", "podman").endswith(new), "Try again updates it", ln)
    ok(vm("systemctl is-active podman.socket") == socket_before, f"and leaves Podman's socket as it was ({socket_before})",
       vm("systemctl status podman.socket --no-pager | head -3"))

    # 4. Nothing of a container's environment anywhere.
    vm("umask 077; printf '%s\\n' " + SECRET + " > /tmp/ctr-pat")
    found = vm(f"sudo grep -rlF -f /tmp/ctr-pat {DIR} /var/log/mydm 2>/dev/null; sudo journalctl --no-pager | grep -cF -f /tmp/ctr-pat")
    who = vm("sudo journalctl --no-pager -o json | grep -F -f /tmp/ctr-pat | python3 -c \"import sys, json; "
             "print(sorted({json.loads(l).get('SYSLOG_IDENTIFIER', '?') for l in sys.stdin}))\"; rm -f /tmp/ctr-pat")
    ok(found.strip() == "0" and SECRET not in log, "no environment value in the agent's files, output or the journal", f"{found}, from {who}")
    inv = json.dumps(api(f"/devices/{me}/inventory"))
    ok(SECRET not in inv, "nor on the server")
    api(f"/device-groups/{group['id']}/policies", {"assignments": []}, "PUT")
    sync()
    ok(docker("{{.State.Running}}", "web") == "true", "dropping the settings leaves the containers running")
finally:
    try:
        t.terminate()
        print(vm("tail -8 /tmp/ctr-sync.log").replace(SECRET, "<SECRET>"), flush=True)
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
