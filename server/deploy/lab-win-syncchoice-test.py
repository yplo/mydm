# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: one set of bookmarks for all browsers and the person's own choices of what syncs
(docs/design/user-settings-sync.md, "One set of bookmarks for all browsers" and "The person's own
choices") on the Windows 11 VM, against the branch test server of lab-usersync-run.sh.

    sh server/deploy/lab-usersync-run.sh up
    python server/deploy/lab-win-syncchoice-test.py <vm ip>

Uses this branch's debug builds from CARGO_TARGET_DIR (mdm-agent.exe, mdm-sync.exe, mdm-tray.exe
and the lab_seed example), set up like lab-win-usersync-test.py: a copy of the agent beside the
VM's own, the person's commands run in the signed-in user's session. Edge's default profile and
Firefox's default profile (a lab profile made here when the VM has no Firefox; the real profile's
places.sqlite is kept aside and put back otherwise) are edited on this PC between rounds while
neither browser runs.

Checks: Edge's and Firefox's bookmarks merge into one set without doubling a bookmark both had, a
bookmark added in Edge reaches Firefox and one deleted in Firefox leaves Edge, switching Firefox
off for all devices stops it, switching it on only on this PC through the tray brings it back,
the tray's MyDM data carries the switches, and no bookmark address is in the server's database.
With STORE_DIR (ui/mdm-store/build.ps1's output) and SHOTS (a folder on this PC) it also saves a
screenshot of the WinUI 3 MyDM window's Settings sync tab with its switches. Puts both browsers'
bookmarks back and always removes the copy and its state.
"""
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
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
LAB = os.path.join(ROOT, ".lab-usersync")
RUN = os.path.join(LAB, "win-choices")
API = "http://127.0.0.1:19080"
DEV_HTTP = "http://127.0.0.1:19081"
DB = "mdm_usersync_lab"
DIR = r"C:\ProgramData\MDM-usync"
D = DIR.replace("\\", "/")
PIPE = r"\\.\pipe\MyDM.Agent.Usync"
SAFE = PIPE.replace("\\", "\\\\")
SEED = os.path.join(TARGET, "debug", "examples", "lab_seed.exe")
STORE = os.environ.get("STORE_DIR")
SHOTS = os.environ.get("SHOTS")
EDGE = "C:/Users/lab/AppData/Local/Microsoft/Edge/User Data/Default"
FFBASE = "C:/Users/lab/AppData/Roaming/Mozilla/Firefox"

SHOT_PS1 = r"""param([string]$Out, [int]$Wait = 6)
Start-Sleep $Wait
Add-Type -AssemblyName System.Drawing
Add-Type -Namespace W -Name R -MemberDefinition '[DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h); [DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(IntPtr h, int a, out RECT r, int s); public struct RECT { public int L, T, R, B; }'
$h = (Get-Process MyDM.Store | Where-Object { $_.MainWindowHandle -ne 0 } | Select-Object -First 1).MainWindowHandle
[W.R]::SetForegroundWindow($h) | Out-Null
Start-Sleep 1
$r = New-Object W.R+RECT
[W.R]::DwmGetWindowAttribute($h, 9, [ref]$r, 16) | Out-Null
$bmp = New-Object System.Drawing.Bitmap ($r.R - $r.L), ($r.B - $r.T)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($r.L, $r.T, 0, 0, $bmp.Size)
$bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png)
"""

ip = sys.argv[1]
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


def vm(cmd, timeout=600):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip() or r.stderr.strip()


def get(remote, local):
    if os.path.exists(local):
        os.remove(local)
    subprocess.run(SCP + [f"lab@{ip}:{remote}", local])
    return os.path.exists(local)


def send(local, remote):
    subprocess.run(SCP + [local, f"lab@{ip}:{remote}"], check=True)


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        t = r.read()
        return json.loads(t) if t else None


def put(name, text, crlf=True):
    p = os.path.join(RUN, name)
    open(p, "w", newline="\r\n" if crlf else "\n").write(text)
    send(p, f"{D}/{name}")


n = 0


def step(cmdline, stdin=""):
    """Runs one command line in the user's session with the copy's pipe; returns its output."""
    global n
    n += 1
    put(f"in{n}.txt", stdin, crlf=False)
    put(f"step{n}.cmd", "\n".join([
        "@echo off", f"set MDM_AGENT_SOCKET={PIPE}", f"set PATH={DIR};%PATH%", f"cd /d {DIR}",
        f"{cmdline} < in{n}.txt > out{n}.txt 2>&1", f"echo done > done{n}.txt", ""]))
    vm(f"schtasks /Create /F /TN MyDMUsync /SC ONCE /ST 23:59 /RU lab /IT /TR \"{DIR}\\step{n}.cmd\" | Out-Null; "
       "schtasks /Run /TN MyDMUsync | Out-Null")
    end = time.time() + 300
    while time.time() < end and vm(f"Test-Path '{DIR}\\done{n}.txt'") != "True":
        time.sleep(2)
    return vm(f"Get-Content -Raw '{DIR}\\out{n}.txt'")


def browsers_closed():
    vm("Stop-Process -Name msedge,firefox -Force -ErrorAction SilentlyContinue; Start-Sleep 3")


# --- Edge's Bookmarks file, edited on this PC -------------------------------------------------

def edge_read():
    p = os.path.join(RUN, "Bookmarks")
    return json.load(open(p, encoding="utf-8")) if get(f"{EDGE}/Bookmarks", p) else None


def edge_urls(doc, root="bookmark_bar"):
    out = []

    def walk(node):
        for c in node.get("children") or []:
            if c.get("type") == "url":
                out.append(c["url"])
            walk(c)
    if doc:
        walk(doc["roots"][root])
    return out


def edge_write(doc):
    doc.pop("checksum", None)
    p = os.path.join(RUN, "Bookmarks")
    json.dump(doc, open(p, "w", encoding="utf-8"), indent=3)
    send(p, f"{EDGE}/Bookmarks")


def edge_add(doc, url, title):
    ids = []

    def walk(node):
        if "id" in node:
            ids.append(int(node["id"]))
        for c in node.get("children") or []:
            walk(c)
    for r in doc["roots"].values():
        if isinstance(r, dict):
            walk(r)
    doc["roots"]["bookmark_bar"].setdefault("children", []).append({
        "date_added": str(13_300_000_000_000_000), "guid": str(uuid.uuid4()), "id": str(max(ids + [10]) + 1),
        "name": title, "type": "url", "url": url})


def edge_skeleton():
    def folder(i, name):
        return {"children": [], "date_added": "13300000000000000", "guid": str(uuid.uuid4()), "id": str(i),
                "name": name, "type": "folder"}
    return {"roots": {"bookmark_bar": folder(1, "Favorites bar"), "other": folder(2, "Other favorites"),
                      "synced": folder(3, "Mobile favorites")}, "version": 1}


# --- Firefox's places.sqlite, edited on this PC -----------------------------------------------

FF_SCHEMA = """
CREATE TABLE moz_origins (id INTEGER PRIMARY KEY, prefix TEXT NOT NULL, host TEXT NOT NULL, frecency INTEGER NOT NULL,
  recalc_frecency INTEGER NOT NULL DEFAULT 0, alt_frecency INTEGER, recalc_alt_frecency INTEGER NOT NULL DEFAULT 0,
  UNIQUE (prefix, host));
CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, rev_host LONGVARCHAR,
  visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0 NOT NULL, typed INTEGER DEFAULT 0 NOT NULL,
  frecency INTEGER DEFAULT -1 NOT NULL, last_visit_date INTEGER, guid TEXT, foreign_count INTEGER DEFAULT 0 NOT NULL,
  url_hash INTEGER DEFAULT 0 NOT NULL, description TEXT, preview_image_url TEXT, site_name TEXT,
  origin_id INTEGER REFERENCES moz_origins(id), recalc_frecency INTEGER NOT NULL DEFAULT 0, alt_frecency INTEGER,
  recalc_alt_frecency INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX moz_places_guid_uniqueindex ON moz_places (guid);
CREATE INDEX moz_places_url_hashindex ON moz_places (url_hash);
CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER DEFAULT NULL, parent INTEGER,
  position INTEGER, title LONGVARCHAR, keyword_id INTEGER, folder_type TEXT, dateAdded INTEGER, lastModified INTEGER,
  guid TEXT, syncStatus INTEGER NOT NULL DEFAULT 0, syncChangeCounter INTEGER NOT NULL DEFAULT 1);
CREATE UNIQUE INDEX moz_bookmarks_guid_uniqueindex ON moz_bookmarks (guid);
CREATE TABLE moz_bookmarks_deleted (guid TEXT PRIMARY KEY, dateRemoved INTEGER NOT NULL DEFAULT 0);
INSERT INTO moz_bookmarks (id, type, parent, position, title, guid) VALUES
  (1, 2, 0, 0, '', 'root________'), (2, 2, 1, 0, 'menu', 'menu________'), (3, 2, 1, 1, 'toolbar', 'toolbar_____'),
  (4, 2, 1, 2, 'tags', 'tags________'), (5, 2, 1, 3, 'unfiled', 'unfiled_____'), (6, 2, 1, 4, 'mobile', 'mobile______');
"""


def guid12():
    return secrets.token_urlsafe(9)[:12]


def ff_local():
    return os.path.join(RUN, "places.sqlite")


def ff_read(profile):
    for ext in ("-wal", "-shm"):
        if os.path.exists(ff_local() + ext):
            os.remove(ff_local() + ext)
    return sqlite3.connect(ff_local()) if get(f"{profile}/places.sqlite", ff_local()) else None


def ff_urls(c, root="toolbar_____"):
    return [u for (u,) in c.execute(
        "WITH RECURSIVE t(id) AS (SELECT id FROM moz_bookmarks WHERE guid = ? UNION ALL "
        "SELECT b.id FROM moz_bookmarks b JOIN t ON b.parent = t.id) "
        "SELECT p.url FROM moz_bookmarks b JOIN moz_places p ON p.id = b.fk WHERE b.type = 1 AND b.id IN t "
        "ORDER BY b.parent, b.position", (root,))]


def ff_add(c, url, title):
    c.execute("INSERT INTO moz_places (url, title, guid, foreign_count) VALUES (?, ?, ?, 1)", (url, title, guid12()))
    fk = c.execute("SELECT last_insert_rowid()").fetchone()[0]
    parent = c.execute("SELECT id FROM moz_bookmarks WHERE guid = 'toolbar_____'").fetchone()[0]
    pos = c.execute("SELECT COUNT(*) FROM moz_bookmarks WHERE parent = ?", (parent,)).fetchone()[0]
    now = int(time.time() * 1_000_000)
    c.execute("INSERT INTO moz_bookmarks (type, fk, parent, position, title, dateAdded, lastModified, guid) "
              "VALUES (1, ?, ?, ?, ?, ?, ?, ?)", (fk, parent, pos, title, now, now, guid12()))


def ff_remove(c, url):
    row = c.execute("SELECT b.id, b.parent, b.position, b.guid FROM moz_bookmarks b JOIN moz_places p ON p.id = b.fk "
                    "WHERE p.url = ?", (url,)).fetchone()
    c.execute("DELETE FROM moz_bookmarks WHERE id = ?", (row[0],))
    c.execute("UPDATE moz_bookmarks SET position = position - 1 WHERE parent = ? AND position > ?", (row[1], row[2]))
    c.execute("INSERT INTO moz_bookmarks_deleted (guid, dateRemoved) VALUES (?, ?)", (row[3], int(time.time() * 1e6)))


def ff_write(c, profile):
    c.commit()
    c.execute("PRAGMA journal_mode = DELETE")
    c.close()
    send(ff_local(), f"{profile}/places.sqlite")
    vm(f"Remove-Item -Force '{profile}/places.sqlite-wal','{profile}/places.sqlite-shm' -ErrorAction SilentlyContinue")


run = int(time.time())
username = f"ana.bm{run}"
pw = "Lab-" + secrets.token_hex(6)
syncpw = "Sync-" + secrets.token_hex(8)
gitpw = "glpat-LAB" + secrets.token_hex(6)
os.makedirs(RUN, exist_ok=True)
for f in ("cred",):
    if os.path.exists(os.path.join(RUN, f)):
        os.remove(os.path.join(RUN, f))
for name, v in (("pw", pw), ("syncpw", syncpw)):
    open(os.path.join(RUN, name), "w").write(v)
A_URL, B_URL, C_URL = (f"https://usync-{x}-{run}.example/" for x in ("a", "b", "c"))

gid = api("/device-groups", {"name": f"Sync choices {run}"})["id"]
pid = api("/policies", {"name": f"Shared bookmarks {run}"})["id"]
api(f"/policies/{pid}/versions", {"settings": [{"type": "desktop.user_sync@1", "value": {
    "providers": ["git.credentials@1", "browser.bookmarks@1", "windows.settings@1"],
    "browsers": ["firefox", "edge"], "bookmarks_scope": "shared"}}]})
api(f"/device-groups/{gid}/policies", {"assignments": [{"policy_id": pid, "version": 1}]}, method="PUT")
uid = api("/end-users", {"username": username, "display_name": "Ana Bookmarks"})["id"]
api(f"/end-users/{uid}/password", {"password": pw, "must_change": False})


def seed(*extra):
    cred = os.path.join(RUN, "cred")
    if not os.path.exists(cred):
        tok = api("/enrollment-tokens", {"platform": "linux", "device_group_id": gid})["token"]
        req = urllib.request.Request(DEV_HTTP + "/device/v1/enroll", method="POST", headers={"Content-Type": "application/json"},
                                     data=json.dumps({"token": tok, "platform": "linux", "hostname": f"lab-pc-{run}"}).encode())
        with urllib.request.urlopen(req) as r:
            open(cred, "w").write(json.loads(r.read())["device_credential"])
    r = subprocess.run([SEED, DEV_HTTP, cred, "lab-ana", username, os.path.join(RUN, "pw"), os.path.join(RUN, "syncpw"),
                        gitpw, "envLAB" + secrets.token_hex(4), *extra], capture_output=True, text=True)
    return r.stdout + r.stderr


out = seed()
ok("uploaded" in out, f"the other computer set up the person's vault ({out.strip()[-100:]})")

tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "19043:127.0.0.1:19043", f"lab@{ip}"])
runner = None
A = rf'& "{DIR}\mdm-agent.exe" --dir "{DIR}"'
edge_had = ff_had = False
ff_profile = None
ff_made = False
try:
    time.sleep(3)
    browsers_closed()
    # The person's own bookmarks, kept aside to put back.
    vm(f"New-Item -ItemType Directory -Force '{DIR}','{EDGE}' | Out-Null")
    edge_had = get(f"{EDGE}/Bookmarks", os.path.join(RUN, "Bookmarks.orig"))
    if vm(f"Test-Path '{FFBASE}/profiles.ini'") == "True":
        ini = vm(f"Get-Content -Raw '{FFBASE}/profiles.ini'")
        rel = next((l.split("=", 1)[1].strip() for l in ini.splitlines() if l.startswith("Default=") and "/" in l), None)
        rel = rel or next((l.split("=", 1)[1].strip() for l in ini.splitlines() if l.startswith("Path=")), None)
        ff_profile = f"{FFBASE}/{rel}"
        ff_had = get(f"{ff_profile}/places.sqlite", os.path.join(RUN, "places.sqlite.orig"))
    if not ff_had:
        # No Firefox profile with bookmarks here: a lab profile in Firefox's own layout.
        ff_made = vm(f"Test-Path '{FFBASE}/profiles.ini'") != "True"
        ff_profile = f"{FFBASE}/Profiles/usync.lab"
        vm(f"New-Item -ItemType Directory -Force '{ff_profile}' | Out-Null")
        if ff_made:
            put("profiles.ini", "[Profile0]\nName=default\nIsRelative=1\nPath=Profiles/usync.lab\nDefault=1\n\n[General]\nStartWithLastProfile=1\nVersion=2\n")
            vm(f"Copy-Item '{DIR}/profiles.ini' '{FFBASE}/profiles.ini'")
        if os.path.exists(ff_local()):
            os.remove(ff_local())
        c = sqlite3.connect(ff_local())
        c.executescript(FF_SCHEMA)
        ff_write(c, ff_profile)
    print(f"Firefox profile: {ff_profile} ({'kept aside' if ff_had else 'made for the lab'})", flush=True)

    # Before linking: A in Edge, B and A again in Firefox.
    doc = edge_read() or edge_skeleton()
    edge_add(doc, A_URL, "Usync A")
    edge_write(doc)
    c = ff_read(ff_profile)
    ff_add(c, B_URL, "Usync B")
    ff_add(c, A_URL, "Usync A (Firefox)")
    ff_write(c, ff_profile)

    send(os.path.join(TARGET, "debug", "mdm-agent.exe"), f"{D}/mdm-agent.exe")
    send(os.path.join(TARGET, "debug", "mdm-sync.exe"), f"{D}/mydm-sync.exe")
    send(os.path.join(TARGET, "debug", "mdm-tray.exe"), f"{D}/mydm-tray.exe")
    tok = api("/enrollment-tokens", {"platform": "windows", "device_group_id": gid})["token"]
    vm(f"{A} enroll --server https://127.0.0.1:19043 --ca-sha256 {CA} --token {tok} 2>&1 | Out-Null")
    runner = subprocess.Popen(SSH + [f"$env:MDM_AGENT_SOCKET='{SAFE}'; {A} run *> C:/Users/lab/usync-run.log"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(36):
        if "isn't linked" in step("mydm-sync status"):
            break
        time.sleep(5)
    out = step("mydm-sync --stdin link", f"{username}\n{pw}\n")
    ok("Linked lab" in out, f"linked with the MyDM account ({out.strip()[-80:]})")
    out = step("mydm-sync --stdin --remember unlock", syncpw + "\n")
    out += step("mydm-sync sync")
    print(out.strip()[-300:], flush=True)

    ch = step("mydm-sync choices")
    ok(all(f"[on]  {p}" in ch for p in ("kind:git.credentials", "kind:browser.bookmarks", "kind:windows.settings",
                                        "browser:firefox", "browser:edge"))
       and "browser:chrome" not in ch and "kind:keepass" not in ch,
       f"choices list what the policy allows, all on ({' | '.join(ch.splitlines())})")

    browsers_closed()
    e = edge_urls(edge_read())
    c = ff_read(ff_profile)
    f = ff_urls(c)
    c.close()
    ok(B_URL in e, f"Firefox's bookmark reached Edge ({e})")
    ok(e.count(A_URL) == 1 and f.count(A_URL) == 1, f"the bookmark both had is there once in each ({e} / {f})")
    kinds = seed("--list")
    ok("kind browser.bookmarks@1 " in kinds, f"the other computer sees the shared bookmarks ({kinds.strip()[-160:]})")

    # Switch Firefox off for all devices: a new Edge bookmark doesn't reach it.
    out = step("mydm-sync choose browser:firefox off")
    ch = step("mydm-sync choices")
    ok("[off] browser:firefox" in ch and "only on this device" not in ch, f"Firefox switched off for all devices ({out.strip()[-80:]})")
    doc = edge_read()
    edge_add(doc, C_URL, "Usync C")
    edge_write(doc)
    step("mydm-sync sync")
    c = ff_read(ff_profile)
    ok(C_URL not in ff_urls(c), "with Firefox off, Edge's new bookmark doesn't reach it")
    c.close()
    ok("kind sync.choices@1 " in seed("--list"), "the choice syncs to the other computer (encrypted)")

    # Through the tray, as the MyDM window's switch does: on, only on this PC.
    info = step("mydm-tray --info-json")
    ok('"switch"' in info and '"choice_scope"' in info and "browser:firefox" in info,
       "the tray's MyDM data carries the switches and Only on this PC")
    step("mydm-tray --info-action choose:browser:firefox:on:here")
    ch = step("mydm-sync choices")
    ok("[on]  browser:firefox  (only on this device)" in ch, f"the tray switched Firefox on for this PC only ({ch.strip()[-200:]})")
    step("mydm-sync sync")
    c = ff_read(ff_profile)
    ok(C_URL in ff_urls(c), "Firefox switched on again: Edge's bookmark arrives")
    # Deleted in Firefox, gone from Edge.
    ff_remove(c, A_URL)
    ff_write(c, ff_profile)
    step("mydm-sync sync")
    browsers_closed()
    e = edge_urls(edge_read())
    ok(A_URL not in e and B_URL in e and C_URL in e, f"a bookmark deleted in Firefox left Edge ({e})")

    if STORE and SHOTS:
        subprocess.run(SCP + ["-r", STORE, f"lab@{ip}:{D}/store"], check=True)
        put("shot.ps1", SHOT_PS1)
        put("gui.cmd", "\n".join(["@echo off", f"set MDM_AGENT_SOCKET={PIPE}", f"set PATH={DIR};%PATH%",
                                   f"cd /d {DIR}", f"start \"\" {DIR}\\store\\MyDM.Store.exe --info sync", ""]))
        vm(f"schtasks /Create /F /TN MyDMUsyncUi /SC ONCE /ST 23:59 /RU lab /IT /TR \"{DIR}\\gui.cmd\" | Out-Null; "
           "schtasks /Run /TN MyDMUsyncUi | Out-Null")
        time.sleep(15)
        out = f"{DIR}\\windows-info-sync-choices.png"
        step(f"powershell -NoProfile -ExecutionPolicy Bypass -File {DIR}\\shot.ps1 {out}")
        os.makedirs(SHOTS, exist_ok=True)
        ok(get(out.replace("\\", "/"), os.path.join(SHOTS, "windows-info-sync-choices.png")),
           "screenshot: the Settings sync tab with its switches")
        vm("Stop-Process -Name MyDM.Store -Force -ErrorAction SilentlyContinue; schtasks /Delete /F /TN MyDMUsyncUi 2>$null | Out-Null")

    dump = subprocess.run(["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--", "podman", "exec", "mdm-db",
                           "pg_dump", "-U", "mdm", DB], capture_output=True, text=True).stdout
    ok(dump and not any(s in dump for s in (A_URL, B_URL, C_URL, "browser:firefox", gitpw, syncpw)),
       "the database holds no bookmark address, no choice and no secret")
except Exception:
    import traceback
    traceback.print_exc()
    ok(False, "the run stopped on an error (above)")
finally:
    try:
        step("mydm-sync forget")
    except Exception:
        pass
    browsers_closed()
    if edge_had:
        send(os.path.join(RUN, "Bookmarks.orig"), f"{EDGE}/Bookmarks")
    else:
        vm(f"Remove-Item -Force '{EDGE}/Bookmarks' -ErrorAction SilentlyContinue")
    vm(f"Remove-Item -Force '{EDGE}/Bookmarks.mydm-bak','{EDGE}/Bookmarks.mydm-tmp' -ErrorAction SilentlyContinue")
    if ff_profile:
        if ff_had:
            send(os.path.join(RUN, "places.sqlite.orig"), f"{ff_profile}/places.sqlite")
            vm(f"Remove-Item -Force '{ff_profile}/places.sqlite.mydm-bak','{ff_profile}/places.sqlite-wal','{ff_profile}/places.sqlite-shm' -ErrorAction SilentlyContinue")
        else:
            vm(f"Remove-Item -Recurse -Force '{FFBASE}/Profiles/usync.lab' -ErrorAction SilentlyContinue")
            if ff_made:
                vm(f"Remove-Item -Recurse -Force '{FFBASE}' -ErrorAction SilentlyContinue")
    vm("schtasks /Delete /F /TN MyDMUsync 2>$null | Out-Null; "
       "Get-Process mdm-agent -ErrorAction SilentlyContinue | Where-Object { $_.Path -like 'C:\\ProgramData\\MDM-usync*' } | Stop-Process -Force; "
       f"Start-Sleep 2; Remove-Item -Recurse -Force '{DIR}' -ErrorAction SilentlyContinue")
    if runner:
        runner.terminate()
    tunnel.terminate()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
