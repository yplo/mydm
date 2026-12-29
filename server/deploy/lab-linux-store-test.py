# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the full-screen app store on a Linux VM (PLAN.md, "App lifecycle and internal app
store": full-screen store), against the branch test server of lab-store-run.sh, seeded by
lab-store-seed.py.

    python server/deploy/lab-linux-store-test.py <vm ip> <dir with static mdm-agent and mdm-tray>

Runs a second agent copy (static build of this branch) as root beside the VM's own, with its own
state directory and socket, through an SSH reverse tunnel to 127.0.0.1:18881. Checks over the
socket: a page of the store (only Linux offers), search and categories, installing "Team Notes"
(the lab .deb) and seeing it installed, unapproved apps from the apt feed only, a request and its
approval. Then serves the tray's web store as the lab user (no desktop on the VM: the address is
printed instead of opening a browser), forwards its port and takes screenshots with headless Edge
on this PC into agent/dist/shots/. Prints PASS / FAIL lines and a total, and always removes the
package, the copy and its state.
"""
import base64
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
LAB = os.path.join(ROOT, ".lab-store")
SHOTS = os.path.join(ROOT, "agent", "dist", "shots")
API = "http://127.0.0.1:18880"
DIR = "/var/lib/mdm-store"
BIN = "/opt/mdm-store"
SOCK = "/run/mdm-store.sock"
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"

ip, bins = sys.argv[1], sys.argv[2]
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
seed = json.load(open(os.path.join(LAB, "seed.json")))
NAMES = seed["names"]  # real apps, or made-up ones after a seed with NO_DOWNLOADS=1
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", f"lab@{ip}"]
SCP = ["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def vm(cmd, timeout=600):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip() or r.stderr.strip()


def api(path, body=None):
    req = urllib.request.Request(API + "/api/v1" + path, method="POST" if body is not None else "GET",
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        t = r.read()
        return json.loads(t) if t else None


CLIENT = """import socket,sys,base64
s=socket.socket(socket.AF_UNIX);s.connect('%s');s.sendall(base64.b64decode(sys.argv[1])+b'\\n')
b=b''
while not b.endswith(b'\\n'):
  c=s.recv(65536)
  if not c: break
  b+=c
print(b.decode().strip())""" % SOCK


def local(req):
    b64 = base64.b64encode(json.dumps(dict(req, v=1)).encode()).decode()
    out = vm(f"python3 {BIN}/call.py {b64}")
    try:
        return json.loads(out.splitlines()[-1])
    except (ValueError, IndexError):
        return {"error": {"code": "client", "message": out[-300:]}}


def wait(what, f, minutes=5, every=10):
    end = time.time() + minutes * 60
    while time.time() < end:
        r = f()
        if r:
            return r
        time.sleep(every)
    print("  (timed out waiting for " + what + ")", flush=True)
    return None


def edge_shot(url, name, w=1440, h=900):
    os.makedirs(SHOTS, exist_ok=True)
    out = os.path.join(SHOTS, name + ".png")
    prof = os.path.join(os.environ.get("TEMP", "."), "edge-store-shot")
    subprocess.run([EDGE, "--headless=new", "--disable-gpu", f"--user-data-dir={prof}", f"--window-size={w},{h}",
                    "--virtual-time-budget=6000", f"--screenshot={out}", url], capture_output=True, timeout=120)
    return os.path.exists(out)


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "18881:127.0.0.1:18881", f"lab@{ip}"])
fwd = None
try:
    time.sleep(3)
    vm(f"sudo mkdir -p {BIN} && sudo chown lab {BIN}")
    for f in ("mdm-agent", "mdm-tray"):
        subprocess.run(SCP + [os.path.join(bins, f), f"lab@{ip}:{BIN}/{f}"], check=True)
    open(os.path.join(LAB, "call.py"), "w", newline="\n").write(CLIENT)
    subprocess.run(SCP + [os.path.join(LAB, "call.py"), f"lab@{ip}:{BIN}/call.py"], check=True)
    vm(f"chmod +x {BIN}/mdm-agent {BIN}/mdm-tray")
    A = f"sudo env MDM_AGENT_SOCKET={SOCK} {BIN}/mdm-agent --dir {DIR}"
    print(vm(f"{A} enroll --server http://127.0.0.1:18881 --token {seed['tokens']['linux']} --allow-http 2>&1 | tail -2"))
    vm(f"sudo sh -c 'MDM_AGENT_SOCKET={SOCK} nohup {BIN}/mdm-agent --dir {DIR} run > /tmp/mdm-store-run.log 2>&1 &'")
    page = wait("the first round", lambda: (lambda r: r.get("store") if r.get("store", {}).get("total") else None)(
        local({"op": "store_list", "limit": 48})), minutes=3, every=5)
    ok(page is not None, "the store answers over the local socket")
    page = page or {"apps": [], "categories": []}
    names = [a["name"] for a in page["apps"]]
    ok(names == sorted(NAMES.values(), key=str.lower),
       f"five Linux offers in name order ({names})")
    ok(all(a["id"].endswith("-linux") for a in page["apps"]), "only the Linux settings")
    ok(len(page["categories"]) == 5 and page.get("unapproved_allowed") is True, "categories and the unapproved switch")
    ok([a["name"] for a in local({"op": "store_list", "query": "media"})["store"]["apps"]] == [NAMES["media"]], "search")
    ic = wait("the icons", lambda: local({"op": "store_icon", "id": "teamnotes-linux"}).get("icon"), minutes=2, every=5)
    ok(ic is not None and base64.b64decode(ic["data"])[:4] == b"\x89PNG", "icons from the content cache")

    # The web store as the user sees it (before the install), then install and look again.
    def serve():
        out = vm(f"MDM_AGENT_SOCKET={SOCK} MDM_STORE_NO_BROWSER=1 timeout 300 {BIN}/mdm-tray --store > /tmp/store-url.txt 2>&1 & sleep 2; cat /tmp/store-url.txt")
        return out.strip().splitlines()[0] if out.strip().startswith("http") else None

    url = serve()
    ok(url is not None, f"the tray serves the web store ({url})")
    if url:
        port = url.split(":")[2].split("/")[0]
        fwd = subprocess.Popen(SSH[:-1] + ["-N", "-L", f"{port}:127.0.0.1:{port}", f"lab@{ip}"])
        time.sleep(3)
        ok(edge_shot(url, "linux-web-store"), "screenshot: the web store")
        # The address is single use: a second load gets nothing.
        try:
            urllib.request.urlopen(url)
            reused = True
        except urllib.error.HTTPError as e:
            reused = e.code != 403
        ok(not reused, "the launch address works only once")

    a = local({"op": "install_app", "id": "teamnotes-linux"})
    ok(a.get("install", {}).get("queued") is True, "install_app is queued")
    inst = wait("the install", lambda: (lambda s: s if s and any(a["id"].startswith("teamnotes") and a["state"] == "installed" for a in s["apps"]) else None)(
        local({"op": "store_list", "query": "team"}).get("store")), minutes=5, every=10)
    if inst is None:
        print("  state:", json.dumps(local({"op": "store_list", "query": "team"}).get("store", {}).get("apps")), flush=True)
    ok(inst is not None and "install ok installed" in vm("dpkg-query -W -f='${Status}' mydm-lab-app"),
       "Team Notes (.deb) installed from the store")

    c = local({"op": "store_catalog", "query": "", "limit": 50}).get("catalog") or {"items": []}
    srcs = {i.get("source") for i in c["items"]}
    # The preset feed, or the "(lab)" one the seed makes where there is none.
    ok(len(srcs) == 1 and all(str(x).startswith("Ubuntu") for x in srcs), f"unapproved apps come from the apt feed only ({srcs})")
    kp = next((i for i in c["items"] if i["package_id"] == "keepassxc"), None)
    r = local({"op": "store_request", "package": {"feed_id": kp["feed_id"], "package_id": "keepassxc"},
               "reason": "Team passwords"}) if kp else {}
    ok(r.get("store_request", {}).get("state") == "pending", "a request for KeePassXC is pending")
    url = serve()
    if url:
        if fwd:
            fwd.terminate()
        port = url.split(":")[2].split("/")[0]
        fwd = subprocess.Popen(SSH[:-1] + ["-N", "-L", f"{port}:127.0.0.1:{port}", f"lab@{ip}"])
        time.sleep(3)
        ok(edge_shot(url.replace("/open/", "/open/") , "linux-web-store-installed"), "screenshot: installed")
    pend = [x for x in api("/store-requests?state=pending") if x["package_id"] == "keepassxc"]
    ok(len(pend) == 1 and pend[0]["user_name"] == "lab", "the request names the user from the socket")
    if pend:
        api(f"/store-requests/{pend[0]['id']}/deny", {"note": "Use the company password manager"})
    c = local({"op": "store_catalog", "query": "keepass"}).get("catalog") or {"items": []}
    ok(c["items"] and c["items"][0].get("request", {}).get("note") == "Use the company password manager",
       "the device sees the decision and the note")
finally:
    if fwd:
        fwd.terminate()
    vm("pkill -f '^/opt/mdm-store/mdm-tray' ; sudo pkill -f '^/opt/mdm-store/mdm-agent'; sudo apt-get remove -y -q mydm-lab-app >/dev/null 2>&1")
    vm(f"sudo rm -rf {DIR} {BIN} {SOCK} /tmp/store-url.txt")
    tunnel.terminate()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
