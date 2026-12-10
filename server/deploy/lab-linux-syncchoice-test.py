# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: one set of bookmarks for all browsers and the person's own choices of what syncs
(docs/design/user-settings-sync.md) between two Linux "devices" on one Ubuntu VM, against the
branch test server of lab-usersync-run.sh.

    sh server/deploy/lab-usersync-run.sh up
    python server/deploy/lab-linux-syncchoice-test.py <vm ip> <static mdm-agent> <static mydm-sync>

Set up like lab-linux-usersync-test.py (two agent copies as root with their own serial numbers,
`lab` on device A and a new `lab2` on device B, one MyDM person; the VM needs gnome-keyring,
libsecret-tools and dbus-x11 so the key is remembered). No browser needs to be installed: the
browsers' own files are made and read here (Chrome's and Chromium's `Bookmarks`, a Firefox profile
with `places.sqlite` in Firefox's layout).

Checks: on A, Chrome's and Firefox's bookmarks merge; on B, Chromium gets both; a choice made on B
for this device only stops bookmarks there while A keeps syncing, and A's choice for all devices
reaches B; switched on again, the bookmark arrives; a bookmark deleted in Chromium on B leaves
Chrome and Firefox on A; no bookmark address in the server's database. Always removes the copies,
their state, the browsers' lab files and `lab2`.
"""
import base64
import json
import os
import secrets
import sqlite3
import subprocess
import sys
import time
import urllib.request
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-usersync")
RUN = os.path.join(LAB, "linux-choices")
API = "http://127.0.0.1:19080"
DB = "mdm_usersync_lab"
BIN = "/opt/mdm-usync"
DEV = {"a": ("/var/lib/mdm-usync-a", "/run/mdm-usync-a.sock"), "b": ("/var/lib/mdm-usync-b", "/run/mdm-usync-b.sock")}
HOME = {"lab": "/home/lab", "lab2": "/home/lab2"}

ip, agent_bin, sync_bin = sys.argv[1], sys.argv[2], sys.argv[3]
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
CA = open(os.path.join(LAB, "ca_sha256.txt")).read().strip()
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", f"lab@{ip}"]
SCP = ["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def vm(cmd, timeout=600, stdin=None):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout, input=stdin)
    return (r.stdout.strip() + ("\n" + r.stderr.strip() if r.stderr.strip() else "")).strip()


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        t = r.read()
        return json.loads(t) if t else None


AS = """#!/bin/sh
u=$1; sock=$2; cmd=$(printf %s "$3" | base64 -d)
exec sudo -u "$u" -H env MDM_AGENT_SOCKET="$sock" PATH=/opt/mdm-usync:/usr/bin:/bin dbus-run-session -- sh -c \
  'printf kr | gnome-keyring-daemon --unlock --components=secrets >/dev/null 2>&1; eval "$0"' "$cmd"
"""


def as_user(user, dev, cmd, stdin=None):
    b64 = base64.b64encode(cmd.encode()).decode()
    return vm(f"{BIN}/as.sh {user} {DEV[dev][1]} {b64}", stdin=stdin)


# --- browser files, read and written here, owned by their user on the VM -----------------------

def fetch(user, path, local):
    """Copies a user's file here (through /tmp, the SSH user is `lab`)."""
    if os.path.exists(local):
        os.remove(local)
    t = f"/tmp/usync-get-{secrets.token_hex(4)}"
    if vm(f"sudo test -f '{path}' && sudo cp '{path}' {t} && sudo chmod 644 {t} && echo yes") != "yes":
        return False
    subprocess.run(SCP + [f"lab@{ip}:{t}", local], check=True)
    vm(f"rm -f {t}")
    return True


def store(user, local, path):
    t = f"/tmp/usync-put-{secrets.token_hex(4)}"
    subprocess.run(SCP + [local, f"lab@{ip}:{t}"], check=True)
    # The folders as the user, as a browser makes them (mydm-sync keeps its backups beside the file).
    vm(f"sudo -u {user} mkdir -p \"$(dirname '{path}')\" && sudo install -o {user} -g {user} -m 600 {t} '{path}' && rm -f {t}")


def chromium_dir(user, browser):
    return f"{HOME[user]}/.config/{browser}/Default"


def ch_read(user, browser):
    p = os.path.join(RUN, f"Bookmarks-{user}-{browser}")
    return json.load(open(p, encoding="utf-8")) if fetch(user, chromium_dir(user, browser) + "/Bookmarks", p) else None


def ch_urls(doc):
    out = []

    def walk(node):
        for c in node.get("children") or []:
            if c.get("type") == "url":
                out.append(c["url"])
            walk(c)
    if doc:
        walk(doc["roots"]["bookmark_bar"])
    return out


def ch_skeleton():
    def folder(i, name):
        return {"children": [], "date_added": "13300000000000000", "guid": str(uuid.uuid4()), "id": str(i),
                "name": name, "type": "folder"}
    return {"roots": {"bookmark_bar": folder(1, "Bookmarks bar"), "other": folder(2, "Other bookmarks"),
                      "synced": folder(3, "Mobile bookmarks")}, "version": 1}


def ch_add(doc, url, title):
    ids = []

    def walk(node):
        if "id" in node:
            ids.append(int(node["id"]))
        for c in node.get("children") or []:
            walk(c)
    for r in doc["roots"].values():
        if isinstance(r, dict):
            walk(r)
    doc["roots"]["bookmark_bar"]["children"].append({
        "date_added": "13300000000000000", "guid": str(uuid.uuid4()), "id": str(max(ids + [10]) + 1),
        "name": title, "type": "url", "url": url})


def ch_remove(doc, url):
    bar = doc["roots"]["bookmark_bar"]
    bar["children"] = [c for c in bar["children"] if c.get("url") != url]


def ch_write(user, browser, doc):
    doc.pop("checksum", None)
    p = os.path.join(RUN, f"Bookmarks-{user}-{browser}")
    json.dump(doc, open(p, "w", encoding="utf-8"), indent=3)
    store(user, p, chromium_dir(user, browser) + "/Bookmarks")


FF_SCHEMA = open(os.path.join(HERE, "lab-win-syncchoice-test.py"), encoding="utf-8").read().split('FF_SCHEMA = """')[1].split('"""')[0]
FF_PROFILE = "/home/lab/.mozilla/firefox/usync.lab"


def ff_read():
    p = os.path.join(RUN, "places.sqlite")
    return sqlite3.connect(p) if fetch("lab", FF_PROFILE + "/places.sqlite", p) else None


def ff_urls(c):
    return [u for (u,) in c.execute(
        "SELECT p.url FROM moz_bookmarks b JOIN moz_places p ON p.id = b.fk JOIN moz_bookmarks f ON f.id = b.parent "
        "WHERE b.type = 1 AND f.guid = 'toolbar_____' ORDER BY b.position")]


def ff_add(c, url, title):
    c.execute("INSERT INTO moz_places (url, title, guid, foreign_count) VALUES (?, ?, ?, 1)", (url, title, secrets.token_urlsafe(9)[:12]))
    fk = c.execute("SELECT last_insert_rowid()").fetchone()[0]
    pos = c.execute("SELECT COUNT(*) FROM moz_bookmarks WHERE parent = 3").fetchone()[0]
    now = int(time.time() * 1_000_000)
    c.execute("INSERT INTO moz_bookmarks (type, fk, parent, position, title, dateAdded, lastModified, guid) "
              "VALUES (1, ?, 3, ?, ?, ?, ?, ?)", (fk, pos, title, now, now, secrets.token_urlsafe(9)[:12]))


def ff_write(c):
    c.commit()
    c.execute("PRAGMA journal_mode = DELETE")
    c.close()
    store("lab", os.path.join(RUN, "places.sqlite"), FF_PROFILE + "/places.sqlite")


run = int(time.time())
username = f"ana.lbm{run}"
pw = "Lab-" + secrets.token_hex(6)
syncpw = "Sync-" + secrets.token_hex(8)
os.makedirs(RUN, exist_ok=True)
A_URL, B_URL, C_URL = (f"https://usync-{x}-{run}.example/" for x in ("a", "b", "c"))

gid = api("/device-groups", {"name": f"Sync choices linux {run}"})["id"]
pid = api("/policies", {"name": f"Shared bookmarks linux {run}"})["id"]
api(f"/policies/{pid}/versions", {"settings": [{"type": "desktop.user_sync@1", "value": {
    "providers": ["git.credentials@1", "browser.bookmarks@1"],
    "browsers": ["firefox", "chrome", "chromium"], "bookmarks_scope": "shared"}}]})
api(f"/device-groups/{gid}/policies", {"assignments": [{"policy_id": pid, "version": 1}]}, method="PUT")
uid = api("/end-users", {"username": username, "display_name": "Ana Linux Bookmarks"})["id"]
api(f"/end-users/{uid}/password", {"password": pw, "must_change": False})


def put_dev(d, dir_, sock):
    text = (f"#!/bin/sh\nprintf 'LAB-USYNC-{d.upper()}-{run}\\n' > /run/mdm-usync-{d}.serial\n"
            f"export MDM_AGENT_SOCKET={sock}\n"
            f"exec unshare -m --propagation private sh -c 'mount --bind /run/mdm-usync-{d}.serial "
            f"/sys/class/dmi/id/product_serial && exec {BIN}/mdm-agent --dir {dir_} \"$@\"' sh \"$@\"\n")
    open(os.path.join(RUN, f"agent-{d}"), "w", newline="\n").write(text)
    subprocess.run(SCP + [os.path.join(RUN, f"agent-{d}"), f"lab@{ip}:{BIN}/agent-{d}"], check=True)
    vm(f"chmod 755 {BIN}/agent-{d}")


def sync(user, dev):
    return as_user(user, dev, "mydm-sync sync 2>&1")


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "19043:127.0.0.1:19043", f"lab@{ip}"])
try:
    time.sleep(3)
    vm(f"sudo mkdir -p {BIN} && sudo chown lab {BIN}")
    subprocess.run(SCP + [agent_bin, f"lab@{ip}:{BIN}/mdm-agent"], check=True)
    subprocess.run(SCP + [sync_bin, f"lab@{ip}:{BIN}/mydm-sync"], check=True)
    open(os.path.join(RUN, "as.sh"), "w", newline="\n").write(AS)
    subprocess.run(SCP + [os.path.join(RUN, "as.sh"), f"lab@{ip}:{BIN}/as.sh"], check=True)
    vm(f"chmod 755 {BIN} {BIN}/* && (id lab2 >/dev/null 2>&1 || sudo useradd -m -s /bin/bash lab2)")
    for d, (dir_, sock) in DEV.items():
        put_dev(d, dir_, sock)
        tok = api("/enrollment-tokens", {"platform": "linux", "device_group_id": gid})["token"]
        print(vm(f"sudo {BIN}/agent-{d} enroll --server https://127.0.0.1:19043 --ca-sha256 {CA} --token {tok} 2>&1 | tail -1"))
        vm(f"sudo sh -c 'nohup {BIN}/agent-{d} run > /tmp/mdm-usync-{d}.log 2>&1 &'")

    # The browsers' files: Chrome and Firefox for `lab` (device A), Chromium for `lab2` (device B).
    doc = ch_skeleton()
    ch_add(doc, A_URL, "Usync A")
    ch_write("lab", "google-chrome", doc)
    vm(f"sudo -u lab mkdir -p {FF_PROFILE} && printf '[Profile0]\\nName=default\\nIsRelative=1\\nPath=usync.lab\\nDefault=1\\n\\n"
       "[General]\\nStartWithLastProfile=1\\nVersion=2\\n' | sudo -u lab tee /home/lab/.mozilla/firefox/profiles.ini >/dev/null")
    p = os.path.join(RUN, "places.sqlite")
    if os.path.exists(p):
        os.remove(p)
    c = sqlite3.connect(p)
    c.executescript(FF_SCHEMA)
    ff_add(c, B_URL, "Usync B")
    ff_add(c, A_URL, "Usync A (Firefox)")
    ff_write(c)
    ch_write("lab2", "chromium", ch_skeleton())

    def on(user, dev):
        return "isn't linked" in as_user(user, dev, "mydm-sync status 2>&1")
    for _ in range(30):
        if on("lab", "a") and on("lab2", "b"):
            break
        time.sleep(5)
    ok(on("lab", "a") and on("lab2", "b"), "both devices hold the sync setting")

    out = as_user("lab", "a", "mydm-sync --stdin link 2>&1", stdin=f"{username}\n{pw}\n")
    out += as_user("lab", "a", "mydm-sync --stdin --remember setup --no-recovery 2>&1", stdin=syncpw + "\n")
    ok("Key kept in" in out, f"A: linked and set up ({out[-120:]})")
    print(sync("lab", "a")[-200:], flush=True)
    e = ch_urls(ch_read("lab", "google-chrome"))
    c = ff_read()
    f = ff_urls(c)
    c.close()
    ok(B_URL in e and e.count(A_URL) == 1 and f.count(A_URL) == 1,
       f"A: Chrome and Firefox merged without doubling ({e} / {f})")

    out = as_user("lab2", "b", "mydm-sync --stdin link 2>&1", stdin=f"{username}\n{pw}\n")
    out += as_user("lab2", "b", "mydm-sync --stdin --remember unlock 2>&1", stdin=syncpw + "\n")
    out += sync("lab2", "b")
    k = ch_urls(ch_read("lab2", "chromium"))
    ok(A_URL in k and B_URL in k, f"B: Chromium on the other computer gets both ({k})")

    # B: bookmarks off on this device only.
    out = as_user("lab2", "b", "mydm-sync choose kind:browser.bookmarks off --here 2>&1")
    ch = as_user("lab2", "b", "mydm-sync choices 2>&1")
    ok("[off] kind:browser.bookmarks  (only on this device)" in ch, f"B: bookmarks off for this computer only ({ch[-200:]})")
    doc = ch_read("lab", "google-chrome")
    ch_add(doc, C_URL, "Usync C")
    ch_write("lab", "google-chrome", doc)
    sync("lab", "a")
    sync("lab2", "b")
    c = ff_read()
    ok(C_URL in ff_urls(c), "A: Chrome's new bookmark reaches Firefox (A still syncs bookmarks)")
    c.close()
    ok(C_URL not in ch_urls(ch_read("lab2", "chromium")), "B: switched off here, Chromium doesn't get it")
    ok("[on]  kind:browser.bookmarks" in as_user("lab", "a", "mydm-sync choices 2>&1"), "A: B's own choice stays on B")

    # A: Chromium off for all devices reaches B.
    as_user("lab", "a", "mydm-sync choose browser:chromium off 2>&1")
    sync("lab2", "b")
    ch = as_user("lab2", "b", "mydm-sync choices 2>&1")
    ok("[off] browser:chromium" in ch, f"B: A's choice for all devices arrived ({ch[-240:]})")
    as_user("lab", "a", "mydm-sync choose browser:chromium on 2>&1")
    as_user("lab2", "b", "mydm-sync choose kind:browser.bookmarks on 2>&1")
    sync("lab2", "b")
    k = ch_urls(ch_read("lab2", "chromium"))
    ok(C_URL in k, f"B: switched on again, the bookmark arrives ({k})")

    # Deleted in Chromium on B, gone from Chrome and Firefox on A.
    sync("lab", "a")
    sync("lab2", "b")
    doc = ch_read("lab2", "chromium")
    ch_remove(doc, A_URL)
    ch_write("lab2", "chromium", doc)
    sync("lab2", "b")
    sync("lab", "a")
    e = ch_urls(ch_read("lab", "google-chrome"))
    c = ff_read()
    f = ff_urls(c)
    c.close()
    ok(A_URL not in e and A_URL not in f and C_URL in e and B_URL in f,
       f"A: a bookmark deleted in Chromium on B left Chrome and Firefox ({e} / {f})")

    dump = subprocess.run(["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--", "podman", "exec", "mdm-db",
                           "pg_dump", "-U", "mdm", DB], capture_output=True, text=True).stdout
    ok(dump and not any(s in dump for s in (A_URL, B_URL, C_URL, "browser:chromium", syncpw)),
       "the database holds no bookmark address, no choice and no secret")
except Exception:
    import traceback
    traceback.print_exc()
    ok(False, "the run stopped on an error (above)")
finally:
    vm(f"sudo pkill -f '^{BIN}/mdm-agent'; sudo pkill -u lab2; sleep 1; sudo userdel -r lab2 >/dev/null 2>&1; "
       f"sudo rm -rf {BIN} {DEV['a'][0]} {DEV['b'][0]} /run/mdm-usync-* /tmp/mdm-usync-*; "
       "sudo rm -rf /home/lab/.config/mydm /home/lab/.local/share/mydm /home/lab/.config/google-chrome /home/lab/.mozilla")
    tunnel.terminate()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
