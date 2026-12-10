# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: settings sync between two Linux "devices" on one GNOME VM (docs/design/user-settings-sync.md),
against the branch test server of lab-usersync-run.sh.

    sh server/deploy/lab-usersync-run.sh up
    python server/deploy/lab-linux-usersync-test.py <vm ip> <static mdm-agent> <static mydm-sync>

The VM needs GNOME's settings parts and git: on an Ubuntu 24.04 cloud image `apt-get install
--no-install-recommends libglib2.0-bin gsettings-desktop-schemas dconf-cli dconf-gsettings-backend
accountsservice gnome-keyring libsecret-tools git dbus-x11 dbus-user-session` (the whole
ubuntu-desktop-minimal brings NetworkManager, which cut the cloud VM's network twice). Two copies of this branch's static agent run as root beside anything the VM
has, each with its own state directory, socket and serial number (a mount namespace binds its own
`product_serial`, since the server retires a device when the same hardware enrolls again), enrolled as two devices over HTTPS through an SSH
reverse tunnel to 127.0.0.1:19043 (the server wants the device certificate for settings sync). The account `lab` uses device A, a new account `lab2` device B, and both
link to the same MyDM device user, as one person on two computers. Everything the person does runs
in a D-Bus session with an unlocked GNOME keyring (the key is remembered there).

Checks: link and set up on A, a git login, a token, GNOME settings, wallpaper, lock screen and
account picture made on A arrive on B; a change on B comes back to A; a wrong sync password is
refused; the server's database holds none of the secrets. Prints PASS / FAIL lines and a total and
always removes the copies, their state and `lab2`.
"""
import base64
import json
import os
import secrets
import struct
import subprocess
import sys
import time
import urllib.request
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-usersync")
API = "http://127.0.0.1:19080"
DB = "mdm_usersync_lab"
BIN = "/opt/mdm-usync"
DEV = {"a": ("/var/lib/mdm-usync-a", "/run/mdm-usync-a.sock"), "b": ("/var/lib/mdm-usync-b", "/run/mdm-usync-b.sock")}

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


# Runs a command as `user` against device `dev`, in a D-Bus session with the GNOME keyring unlocked.
AS = """#!/bin/sh
u=$1; sock=$2; cmd=$(printf %s "$3" | base64 -d)
exec sudo -u "$u" -H env MDM_AGENT_SOCKET="$sock" PATH=/opt/mdm-usync:/usr/bin:/bin dbus-run-session -- sh -c \
  'printf kr | gnome-keyring-daemon --unlock --components=secrets >/dev/null 2>&1; eval "$0"' "$cmd"
"""


def as_user(user, dev, cmd, stdin=None):
    b64 = base64.b64encode(cmd.encode()).decode()
    return vm(f"{BIN}/as.sh {user} {DEV[dev][1]} {b64}", stdin=stdin)


def png(rgb, size=64):
    raw = b"".join(b"\x00" + bytes(rgb) * size for _ in range(size))
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


run = int(time.time())
username = f"ana.sync{run}"
pw = "Lab-" + secrets.token_hex(6)
syncpw = "Sync-" + secrets.token_hex(8)
gitpw = "glpat-LAB" + secrets.token_hex(6)
envv = "envLAB" + secrets.token_hex(6)

gid = api("/device-groups", {"name": f"Sync linux {run}"})["id"]
pid = api("/policies", {"name": f"Settings sync linux {run}"})["id"]
api(f"/policies/{pid}/versions", {"settings": [{"type": "desktop.user_sync@1", "value": {}}]})
api(f"/device-groups/{gid}/policies", {"assignments": [{"policy_id": pid, "version": 1}]}, method="PUT")
uid = api("/end-users", {"username": username, "display_name": "Ana Sync"})["id"]
api(f"/end-users/{uid}/password", {"password": pw, "must_change": False})

def put_dev(d, dir_, sock):
    text = (f"#!/bin/sh\nprintf 'LAB-USYNC-{d.upper()}-{run}\\n' > /run/mdm-usync-{d}.serial\n"
            f"export MDM_AGENT_SOCKET={sock}\n"
            f"exec unshare -m --propagation private sh -c 'mount --bind /run/mdm-usync-{d}.serial "
            f"/sys/class/dmi/id/product_serial && exec {BIN}/mdm-agent --dir {dir_} \"$@\"' sh \"$@\"\n")
    open(os.path.join(LAB, f"agent-{d}"), "w", newline="\n").write(text)
    subprocess.run(SCP + [os.path.join(LAB, f"agent-{d}"), f"lab@{ip}:{BIN}/agent-{d}"], check=True)
    vm(f"chmod 755 {BIN}/agent-{d}")


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "19043:127.0.0.1:19043", f"lab@{ip}"])
try:
    time.sleep(3)
    vm(f"sudo mkdir -p {BIN} && sudo chown lab {BIN}")
    subprocess.run(SCP + [agent_bin, f"lab@{ip}:{BIN}/mdm-agent"], check=True)
    subprocess.run(SCP + [sync_bin, f"lab@{ip}:{BIN}/mydm-sync"], check=True)
    open(os.path.join(LAB, "as.sh"), "w", newline="\n").write(AS)
    subprocess.run(SCP + [os.path.join(LAB, "as.sh"), f"lab@{ip}:{BIN}/as.sh"], check=True)
    vm(f"chmod 755 {BIN} {BIN}/* && (id lab2 >/dev/null 2>&1 || sudo useradd -m -s /bin/bash lab2)")
    for d, (dir_, sock) in DEV.items():
        # Each copy sees a serial number of its own (bound over the VM's in a mount namespace):
        # the server retires a device when the same hardware enrolls again.
        put_dev(d, dir_, sock)
        tok = api("/enrollment-tokens", {"platform": "linux", "device_group_id": gid})["token"]
        print(vm(f"sudo {BIN}/agent-{d} enroll --server https://127.0.0.1:19043 --ca-sha256 {CA} --token {tok} 2>&1 | tail -1"))
        vm(f"sudo sh -c 'nohup {BIN}/agent-{d} run > /tmp/mdm-usync-{d}.log 2>&1 &'")
    # The first round brings the policy with desktop.user_sync@1.
    def on(user, dev):
        return "isn't linked" in as_user(user, dev, "mydm-sync status 2>&1")
    for _ in range(30):
        if on("lab", "a") and on("lab2", "b"):
            break
        time.sleep(5)
    ok(on("lab", "a") and on("lab2", "b"), "both devices hold the sync setting")

    # Device A: link, set up, make things to sync.
    out = as_user("lab", "a", "mydm-sync --stdin link 2>&1", stdin=f"{username}\n{pw}\n")
    ok("Linked lab" in out, f"A: linked with the MyDM account ({out[-80:]})")
    out = as_user("lab", "a", "mydm-sync --stdin --remember setup --no-recovery 2>&1", stdin=syncpw + "\n")
    ok("Key kept in" in out, f"A: sync set up, key kept in the keyring ({out[-120:]})")
    as_user("lab", "a", "printf 'protocol=https\\nhost=gitlab.example\\nusername=ana\\npassword=%s\\n\\n' "
            f"'{gitpw}' | mydm-sync git-credential store")
    as_user("lab", "a", "mydm-sync --stdin env set GITLAB_TOKEN", stdin=envv + "\n")
    wall = base64.b64encode(png((20, 120, 200))).decode()
    lock = base64.b64encode(png((200, 80, 20))).decode()
    face = base64.b64encode(png((40, 160, 60), 96)).decode()
    as_user("lab", "a", "mkdir -p ~/Pictures && "
            f"echo {wall} | base64 -d > ~/Pictures/wall.png && echo {lock} | base64 -d > ~/Pictures/lock.png && "
            "gsettings set org.gnome.desktop.interface color-scheme prefer-dark && "
            "gsettings set org.gnome.desktop.wm.preferences button-layout 'close:' && "
            "gsettings set org.gnome.desktop.background picture-uri file://$HOME/Pictures/wall.png && "
            "gsettings set org.gnome.desktop.screensaver picture-uri file://$HOME/Pictures/lock.png")
    # The account picture is set by root here (AccountsService asks for authentication outside an
    # active graphical session); mydm-sync then reads it like any other.
    vm(f"echo {face} | base64 -d > /tmp/face.png && sudo gdbus call --system --dest org.freedesktop.Accounts "
       "--object-path /org/freedesktop/Accounts/User$(id -u lab) --method org.freedesktop.Accounts.User.SetIconFile /tmp/face.png")
    out = as_user("lab", "a", "mydm-sync sync 2>&1")
    up = int(out.split(" uploaded")[0].split()[-1]) if " uploaded" in out else 0
    # The login and the token went up with the setup round; this one carries GNOME settings and pictures.
    ok(up >= 4, f"A: the round uploads the GNOME settings, wallpaper, lock screen and account picture ({out[-200:]})")

    # Device B: a wrong sync password, then the right one.
    out = as_user("lab2", "b", "mydm-sync --stdin link 2>&1", stdin=f"{username}\n{pw}\n")
    ok("Linked lab2" in out, f"B: linked ({out[-80:]})")
    out = as_user("lab2", "b", "mydm-sync --stdin unlock 2>&1", stdin="Wrong-" + syncpw + "\n")
    ok("locked" in as_user("lab2", "b", "mydm-sync status 2>&1"), f"B: a wrong sync password opens nothing ({out[-80:]})")
    out = as_user("lab2", "b", "mydm-sync --stdin --remember unlock 2>&1", stdin=syncpw + "\n")
    out += "\n" + as_user("lab2", "b", "mydm-sync sync 2>&1")
    ok("downloaded" in out, f"B: opened and synced ({out[-200:]})")
    got = as_user("lab2", "b", "printf 'protocol=https\\nhost=gitlab.example\\n\\n' | mydm-sync git-credential get")
    ok(f"password={gitpw}" in got and "username=ana" in got, "B: git gets the synced login from the helper")
    ok(f"GITLAB_TOKEN" in as_user("lab2", "b", "mydm-sync env") and envv in as_user("lab2", "b", "mydm-sync exec -- printenv GITLAB_TOKEN"),
       "B: the token is there for the shell and for exec")
    ok("prefer-dark" in as_user("lab2", "b", "gsettings get org.gnome.desktop.interface color-scheme"), "B: dark style (dconf)")
    ok("close:" in as_user("lab2", "b", "gsettings get org.gnome.desktop.wm.preferences button-layout"), "B: window buttons (dconf)")
    def picture(schema):
        u = as_user("lab2", "b", f"gsettings get {schema} picture-uri").strip().strip("'")
        if not u.startswith("file://"):
            return None
        return as_user("lab2", "b", f"head -c 8 '{u[7:]}' | od -An -tx1").replace(" ", "")
    ok(picture("org.gnome.desktop.background") == "89504e470d0a1a0a", "B: the wallpaper is set (a PNG of B's own)")
    ok(picture("org.gnome.desktop.screensaver") == "89504e470d0a1a0a", "B: the lock screen is set")
    icon = vm("gdbus call --system --dest org.freedesktop.Accounts --object-path /org/freedesktop/Accounts/User$(id -u lab2) "
              "--method org.freedesktop.DBus.Properties.Get org.freedesktop.Accounts.User IconFile")
    ok("/var/lib/AccountsService/icons/lab2" in icon, f"B: the account picture is set through AccountsService ({icon[-120:]})")

    # Back the other way.
    as_user("lab2", "b", "gsettings set org.gnome.desktop.interface clock-format 12h && mydm-sync sync")
    as_user("lab", "a", "mydm-sync sync")
    ok("12h" in as_user("lab", "a", "gsettings get org.gnome.desktop.interface clock-format"), "A: B's clock format came back")
    ok("prefer-dark" in as_user("lab", "a", "gsettings get org.gnome.desktop.interface color-scheme"), "A: its own settings stay")

    # The server holds only ciphertext.
    dump = subprocess.run(["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--", "podman", "exec", "mdm-db",
                           "pg_dump", "-U", "mdm", DB], capture_output=True, text=True).stdout
    ok(dump and not any(s in dump for s in (gitpw, envv, syncpw, "prefer-dark", "close:")),
       "the database holds none of the secrets, the sync password or the settings in the clear")
finally:
    vm(f"sudo pkill -f '^{BIN}/mdm-agent'; sudo pkill -u lab2; sleep 1; sudo userdel -r lab2 >/dev/null 2>&1; "
       f"sudo rm -rf {BIN} /var/lib/mdm-usync-a /var/lib/mdm-usync-b /run/mdm-usync-*.sock /tmp/face.png; "
       "rm -rf ~/.config/mydm ~/.local/share/mydm ~/Pictures/wall.png ~/Pictures/lock.png")
    tunnel.terminate()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
