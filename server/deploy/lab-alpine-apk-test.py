# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: an Alpine (apk) repository feed end to end on an Alpine container (PLAN.md, "Upstream
updates", Alpine sources), against the branch test server of lab-apk-run.sh.

    python server/deploy/lab-alpine-apk-test.py <static linux agent binary> [package] [alpine tag]
    CUT_OFF=1 python server/deploy/lab-alpine-apk-test.py ...   the device has no repository at all

With CUT_OFF=1 the container's repository list is emptied before the agent's first round, so the
packages the app needs can only come from MyDM (contract §46.2, `mdm.package_sets`).


Adds Alpine's main repository from its preset (default 3.23), waits for staging to read the
signed APKINDEX.tar.gz, tracks a package the container doesn't have (default `htop`), checks that
staging downloaded it and found it matching the index and Alpine's signature, approves it and adds
it to a policy (`linux.apk_package@1`). An alpine container (podman, the device) runs sshd on
127.0.0.1:2223; the test opens an SSH reverse tunnel to the device API (127.0.0.1:18991), copies
the agent in, enrolls it and syncs: the agent installs the package with apk add (its dependencies
from the container's own repositories), puts it back after it is removed by hand, and removes it
when the setting is dropped. Prints PASS / FAIL lines and a total, and always removes the
container.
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
KEY = os.environ.get("LAB_KEY") or os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-apk")
API = "http://127.0.0.1:18990"
NAME = "mydm-apk-lab"
DIR = "/var/lib/mdm-apk"
BIN = "/usr/local/bin/mdm-agent"

agent = sys.argv[1]
PKG = sys.argv[2] if len(sys.argv) > 2 else "htop"
TAG = sys.argv[3] if len(sys.argv) > 3 else "3.23"
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
SSH = ["ssh", "-i", KEY, "-p", "2223", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
       "-o", "LogLevel=ERROR", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "root@127.0.0.1"]
A = f"{BIN} --dir {DIR}"
passed = failed = 0
ENV = dict(os.environ, MSYS_NO_PATHCONV="1")
CUT_OFF = os.environ.get("CUT_OFF") == "1"
members = []


def ok(cond, what):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what, flush=True)
    else:
        failed += 1
        print("FAIL:", what, flush=True)


def podman(*args, check=True):
    # In the Podman machine itself on Windows, like lab.sh.
    cmd = ["wsl.exe", "-d", "podman-machine-default", "-u", "root", "--exec", "podman"] if os.name == "nt" else ["podman"]
    return subprocess.run([*cmd, *args], capture_output=True, text=True, env=ENV, check=check).stdout.strip()


def has(name):
    return dev(f"apk info -e {name} >/dev/null 2>&1 && echo yes || echo no") == "yes"


def world():
    return dev("cat /etc/apk/world").split()


def dev(cmd, timeout=900):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
    return (r.stdout.strip() or r.stderr.strip())


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


def wait(what, check, minutes=5, every=10):
    end = time.time() + minutes * 60
    while time.time() < end:
        v = check()
        if v:
            return v
        time.sleep(every)
    print("  (timed out waiting for", what + ")", flush=True)
    return None


def installed():
    return has(PKG)


# The feed, from Alpine's preset.
pid = "alpine-%s-main" % TAG
preset = next(p for p in api("/app-feeds/presets") if p["id"] == pid)
ok(preset["options"].get("signed_by", "").count("BEGIN PUBLIC KEY") >= 3, f"the {pid} preset carries Alpine's keys")
feed = next((f for f in api("/app-feeds") if f["name"] == preset["name"]), None) \
    or api("/app-feeds", {"name": preset["name"], "kind": "alpine", "url": preset["url"], "options": preset["options"]})
api(f"/app-feeds/{feed['id']}/refresh", {})


def index():
    p = api(f"/app-feeds/{feed['id']}/packages?q={PKG}")
    return p if (p.get("index") or {}).get("packages") else None


page = wait("the Alpine index", index, minutes=10, every=15)
ok(page is not None, "staging read the signed APKINDEX.tar.gz")
if page:
    print(f"  {page['index']['packages']} packages, signed: {page['index']['signed']}", flush=True)
    ok(page["index"]["signed"] is True, "the index signature checked out against Alpine's keys")
    ok(any(p["id"] == PKG for p in page["packages"]), f"searching for {PKG} finds it")

# Track it; staging downloads it and checks it against the index and its own signature.
api("/app-updates/sources/import", {"packages": [{"feed_id": feed["id"], "package_id": PKG, "name": PKG}],
                                    "track": {"approval": "manual"}})
src_id = next(s["id"] for s in api("/app-updates/sources") if s["feed_id"] == feed["id"] and s["package_id"] == PKG)


def converted():
    s = api(f"/app-updates/sources/{src_id}")
    return next((v for v in s["versions"] if v.get("setting")), None)


ver = wait("the converted package", converted, minutes=10, every=15)
ok(ver is not None, "staging downloaded and checked the .apk")
if not ver:
    sys.exit(1)
print(f"  {PKG} {ver['version']}: review {ver['review']}, status {ver['status']}", flush=True)
ok(ver["review"] == [], "it matched the index and Alpine's signature: no review notes")
ok(ver["setting"].get("package_name") == PKG and "format" not in ver["setting"], "it becomes an Alpine package setting")
api("/app-updates/versions/decide", {"decision": "approve", "reason": "lab run",
                                     "items": [{"source_id": src_id, "version": ver["version"]}]})

if CUT_OFF:
    sets = wait("the packages it needs", lambda: ((converted() or {}).get("setting") or {}).get("mdm", {}).get("package_sets"), minutes=5)
    release = "alpine-edge" if TAG == "edge" else f"alpine{TAG}"
    one = next((s for s in sets or [] if s["release"] == release and s.get("architecture") == "x86_64"), None)
    members = [p["name"] for p in (one or {}).get("packages", [])]
    ok(bool(members), f"the version carries what it needs for {release}: {', '.join(members)}")

# The device: an Alpine container with sshd, reached on 127.0.0.1:2223.
podman("rm", "-f", NAME, check=False)
pub = open(KEY + ".pub").read().strip()
podman("run", "-d", "--name", NAME, "-p", "127.0.0.1:2223:22", f"docker.io/library/alpine:{TAG}", "sh", "-c",
       f"apk add -q openssh && ssh-keygen -A && mkdir -p /root/.ssh && echo '{pub}' > /root/.ssh/authorized_keys"
       " && chmod 700 /root/.ssh && chmod 600 /root/.ssh/authorized_keys && passwd -u root >/dev/null 2>&1;"
       " exec /usr/sbin/sshd -D -e -o AllowTcpForwarding=yes")
wait("sshd in the container", lambda: dev("echo up") == "up", minutes=2, every=3)
tunnel = None
try:
    print("  ", dev("cat /etc/alpine-release; apk --version"), flush=True)
    ok(not installed(), f"{PKG} is not installed in the container before the test")
    if CUT_OFF:
        lacking = [m for m in members if not has(m)]
        ok(bool(lacking), f"the container lacks {', '.join(lacking)}")
        dev(": > /etc/apk/repositories; rm -rf /var/cache/apk/* /etc/apk/cache/*")
        ok(dev(f"apk add --simulate {PKG} >/dev/null 2>&1 && echo yes || echo no") == "no", "without its repositories apk can't install it by itself")
        wanted = world()
    tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "18991:127.0.0.1:18991", "root@127.0.0.1"])
    time.sleep(3)
    subprocess.run(["scp", "-q", "-P", "2223", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                    "-o", "LogLevel=ERROR", "-o", "UserKnownHostsFile=/dev/null", agent, f"root@127.0.0.1:{BIN}"], check=True)
    dev(f"chmod 0755 {BIN}")
    group = next((g for g in api("/device-groups") if g["name"] == "apk lab"), None) or api("/device-groups", {"name": "apk lab"})
    token = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group["id"]})["token"]
    print("  ", dev(f"{A} enroll --server http://127.0.0.1:18991 --token {token} --allow-http 2>&1 | tail -1"), flush=True)
    pol = next((p for p in api("/policies") if p["name"] == "apk lab"), None) or api("/policies", {"name": "apk lab"})
    r = api(f"/app-updates/sources/{src_id}/add-to-policy", {"policy_id": pol["id"], "mode": "install"})
    ok(r["type"] == "linux.apk_package@1", "the approved version goes into the policy as linux.apk_package@1")
    pv = api(f"/policies/{pol['id']}/versions/{r['version']}")
    settings = pv["policy"]["settings"]
    for s in settings:
        s["value"]["uninstall_on_removal"] = True
    nv = api(f"/policies/{pol['id']}/versions", {"settings": settings})
    api(f"/device-groups/{group['id']}/policies", {"assignments": [{"policy_id": pol["id"], "version": nv["version"], "priority": 10}]}, "PUT")
    out = dev(f"{A} sync 2>&1 | tail -3")
    print("  ", out, flush=True)
    ok(installed(), f"the agent installed {PKG} with apk add")
    print("  ", dev(f"apk info -e -v {PKG}; apk info -R {PKG} 2>/dev/null | head -4 | tr '\\n' ' '"), flush=True)
    print("   world:", dev("cat /etc/apk/world | tr '\\n' ' '"), flush=True)
    ok(dev(f"{PKG} --version >/dev/null 2>&1 && echo yes || echo no") == "yes", f"{PKG} runs")
    if CUT_OFF:
        ok(all(has(m) for m in lacking), "the packages it needs came with it")
        extra = [w for w in world() if w not in wanted]
        ok(len(extra) == 1 and extra[0].startswith(PKG), f"only the app was added to the list of wanted packages ({' '.join(extra)})")
    out = dev(f"{A} sync 2>&1 | grep -i 'apk_package'")
    print("  ", out, flush=True)
    ok("ompliant" in out, "the next round finds the setting compliant")

    # Drift: removed by hand, put back at the next round.
    dev(f"apk del -q {PKG}")
    ok(not installed(), f"{PKG} removed by hand")
    dev(f"{A} sync >/dev/null 2>&1")
    ok(installed(), f"{PKG} removed by hand is put back")

    # Dropped from the policy: removed again.
    nv = api(f"/policies/{pol['id']}/versions", {"settings": []})
    api(f"/device-groups/{group['id']}/policies", {"assignments": [{"policy_id": pol["id"], "version": nv["version"], "priority": 10}]}, "PUT")
    dev(f"{A} sync >/dev/null 2>&1")
    ok(not installed(), f"dropping the setting removes {PKG}")
    if CUT_OFF:
        ok(not any(has(m) for m in lacking), "and the packages that came with it")
        ok(sorted(world()) == sorted(wanted), "the list of wanted packages is as it was")
finally:
    if tunnel:
        tunnel.terminate()
    if os.environ.get("KEEP") != "1":
        podman("rm", "-f", NAME, check=False)
    print(f"{passed} passed, {failed} failed")
