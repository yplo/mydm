# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: silent sign-in to web apps (docs/contracts/v1.md section 41) on an Ubuntu 24.04 lab VM with a
real GNOME: GDM, logind and Google Chrome.

    CARGO_TARGET_DIR=... python server/deploy/lab-linux-devsso-test.py <vm ip> <step> [<step> ...] --vnc PORT

Take a snapshot of the VM first and revert it afterwards: the steps install a desktop and Chrome and make
accounts. Give it 4 GB of memory for the run. The server, the app and the DevTools client are those of
lab-win-devsso-test.py. .lab-devsso-linux/ holds the Linux builds of this branch: mdm-agent, mdm-tray and
libpam_mydm.so (debug builds from a rust:1-bookworm container do). Steps, in this order:

  up       the branch test server on this PC
  desktop  GNOME, GDM (asking for a user name), NSS's certutil and Chrome from Google's signed repository
  setup    agent as a system service, tray started with the desktop session, device enrolled; restart
  signin   the person `ana` types her MyDM name and password at GDM (over VMware's VNC)
  browser  the tray gets a certificate by itself; Chrome opens the app with nothing clicked; sign out of
           and back in to work apps
  switch   another person signs in at GDM beside ana, then ana is back at the screen; a locked screen
  signout  ana signs out of GNOME
  down     test server and database removed

Secrets reach the VM on standard input or as keys typed over VNC, never on a command line.
"""
import importlib.util
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import http.server
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name):
    s = importlib.util.spec_from_file_location(name.replace("-", "_"), os.path.join(HERE, name + ".py"))
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


w, vnc = load("lab-win-devsso-test"), load("lab-vnc-shot")
ok, wait, S, api, audit = w.ok, w.wait, w.S, w.api, w.audit
LAB = os.path.join(w.ROOT, ".lab-devsso-linux")
PORT = 5911
CHROME = "/opt/google/chrome/chrome"


def vm(cmd, stdin=None, timeout=600):
    """A shell script as root."""
    import base64
    b = base64.b64encode(cmd.encode()).decode()
    try:
        r = subprocess.run(["ssh", *w.SSH, "lab@" + w.ip, f"sudo bash -c \"$(echo {b} | base64 -d)\""],
                           capture_output=True, timeout=timeout, input=(stdin or "").encode())  # bytes: text mode on Windows sends CRLF
    except subprocess.TimeoutExpired:
        return ""
    return (r.stdout + r.stderr).decode("utf-8", "replace").strip()


def put(path, text, mode="644"):
    vm(f"install -m {mode} /dev/stdin '{path}'", stdin=text)


def as_user(who, cmd):
    """As the person, with their own desktop session's environment."""
    put("/tmp/lab-cmd", cmd + "\n", "755")
    return vm(f"u=$(id -u {who}); cd /; sudo -u {who} env HOME=$(getent passwd {who} | cut -d: -f6) XDG_RUNTIME_DIR=/run/user/$u "
              f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$u/bus sh /tmp/lab-cmd")


def tray(who="ana"):
    o = as_user(who, "/usr/bin/mydm-tray --sso-once")
    try:
        return json.loads(o)
    except ValueError:
        return {"status": {"state": o[:200]}, "held": []}


def op(name, who="ana"):
    """What the tray's menu does, as the person."""
    o = as_user(who, f"""python3 -c "import socket;s=socket.socket(socket.AF_UNIX);s.connect('/run/mdm/agent.sock');"""
                     f"""s.sendall(b'{{\\"v\\":1,\\"op\\":\\"{name}\\"}}\\n');print(s.makefile().readline())" """)
    try:
        return json.loads(o)
    except ValueError:
        return {"error": o[:300]}


def keys(who="ana"):
    return len(re.findall(r"^<\s*\d+>", as_user(who, "certutil -d sql:$HOME/.pki/nssdb -K"), re.M))


def display(who):
    """(session, state) of a person's desktop session, as logind says."""
    o = vm(f"d=$(loginctl show-user {who} -p Display --value 2>/dev/null); [ -n \"$d\" ] && "
           "echo $d $(loginctl show-session $d -p State --value) $(loginctl show-session $d -p Type --value)")
    return tuple(o.split()) if len(o.split()) == 3 else ("", "", "")


def screen(name, text=None):
    """Type at the VM's own screen and keep a picture of it."""
    s, sw, sh = vnc.connect("127.0.0.1", PORT)
    if text:
        vnc.type_text(s, text)
        time.sleep(2)
    sw, sh, px = vnc.frame(s, sw, sh)
    vnc.png(os.path.join(LAB, name + ".png"), sw, sh, px)
    s.close()


def greeter(who, password):
    """Sign in at GDM, which asks for the user name."""
    time.sleep(8)
    screen(f"gdm-{who}-1", "{space}{backspace}")
    screen(f"gdm-{who}-2", who + "\n")
    time.sleep(4)
    screen(f"gdm-{who}-3", password + "\n")
    r = wait(lambda: display(who)[1] == "active", 150, 5)
    time.sleep(5)
    screen(f"gdm-{who}-4")
    return r


class Chrome(w.Browser):
    """Chrome as a service of the person's own desktop session."""

    def __init__(self, who="ana"):
        self.port, self.who = w.PORTS["chrome"], who
        self.close()
        prof = f"$HOME/mydm-lab-{secrets.token_hex(3)}"
        self.started = as_user(who, f"systemd-run --user --collect --unit=mydm-lab-chrome {CHROME} --remote-debugging-port={self.port} "
                                    f"--user-data-dir={prof} --no-first-run --no-default-browser-check --password-store=basic "
                                    "--ozone-platform-hint=auto about:blank")
        self.version = wait(lambda: self.http("/json/version"), 90) or {}
        page = wait(lambda: [t for t in self.http("/json/list") or [] if t["type"] == "page"], 30)
        if not page:
            raise SystemExit(f"Chrome did not start: {self.started} " + as_user(who, "journalctl --user -u mydm-lab-chrome -n 8 --no-pager"))
        self.ws = w.Ws(page[0]["webSocketDebuggerUrl"])

    def close(self):
        as_user(self.who, "systemctl --user stop mydm-lab-chrome 2>/dev/null")
        time.sleep(2)


# ---- steps ---------------------------------------------------------------------------------------


def step_up():
    w.BROWSERS[:] = ["chrome"]
    w.step_up()


def step_desktop():
    put("/usr/share/keyrings/google-linux.asc", vm("curl -fsS https://dl.google.com/linux/linux_signing_key.pub") + "\n")
    put("/etc/apt/sources.list.d/google-chrome.list",
        "deb [arch=amd64 signed-by=/usr/share/keyrings/google-linux.asc] https://dl.google.com/linux/chrome/deb/ stable main\n")
    o = vm("export DEBIAN_FRONTEND=noninteractive; apt-get update -q >/dev/null && apt-get install -y -q --no-install-recommends "
           "gdm3 gnome-session gnome-shell gnome-terminal dbus-user-session dbus-x11 adwaita-icon-theme fonts-ubuntu fonts-dejavu-core "
           "libnss3-tools google-chrome-stable python3 2>&1 | tail -3", timeout=3000)
    ok("Google Chrome" in vm(CHROME + " --version"), vm(CHROME + " --version") or o)
    # GDM asks for the name; the screen stays on. The network stays with systemd-networkd.
    vm("mkdir -p /etc/dconf/profile /etc/dconf/db/local.d; "
       "sed -i 's/^# *disable-user-list=true/disable-user-list=true/' /etc/gdm3/greeter.dconf-defaults")
    ok(vm("grep ^disable-user-list /etc/gdm3/greeter.dconf-defaults") == "disable-user-list=true", "GDM asks for the user name")
    put("/etc/dconf/profile/user", "user-db:user\nsystem-db:local\n")
    put("/etc/dconf/db/local.d/10-lab", "[org/gnome/desktop/session]\nidle-delay=uint32 0\n[org/gnome/desktop/screensaver]\nlock-enabled=true\n")
    vm("dconf update; systemctl set-default graphical.target; systemctl disable apt-daily-upgrade.timer unattended-upgrades 2>/dev/null")
    print("  " + " ".join(vm("systemctl is-enabled systemd-networkd; systemctl is-enabled NetworkManager 2>&1; ls /etc/netplan").split()))


def step_setup():
    vm("systemctl disable --now mydm-agent 2>/dev/null; rm -rf /var/lib/mydm; mkdir -p /opt/d && chown lab /opt/d")
    for f in ("mdm-agent", "mdm-tray", "libpam_mydm.so"):
        subprocess.run(["scp", "-q", *w.SSH, os.path.join(LAB, f), f"lab@{w.ip}:/opt/d/"], check=True)
    vm("install -m 755 /opt/d/mdm-agent /usr/bin/mydm-agent; install -m 755 /opt/d/mdm-tray /usr/bin/mydm-tray; "
       "install -m 644 /opt/d/libpam_mydm.so /usr/lib/x86_64-linux-gnu/security/pam_mydm.so")
    put("/etc/systemd/system/mydm-lab-agent.service",
        "[Unit]\nAfter=network.target\n[Service]\nExecStart=/usr/bin/mydm-agent run\nRestart=always\n"
        "[Install]\nWantedBy=multi-user.target\n")
    put("/etc/xdg/autostart/mydm-tray.desktop", "[Desktop Entry]\nType=Application\nName=MyDM\nExec=/usr/bin/mydm-tray\n"
        "NoDisplay=true\nX-GNOME-Autostart-enabled=true\nX-GNOME-Autostart-Delay=5\n")
    tok = api("/enrollment-tokens", {"platform": "linux", "device_group_id": S["group"]})["token"]
    with open(os.path.join(w.LAB, "ca_sha256.txt")) as f:
        ca = f.read().strip()
    put("/opt/d/token", tok, "600")
    o = vm(f"/usr/bin/mydm-agent enroll --server {w.DEVICE} --token-file /opt/d/token --ca-sha256 {ca} 2>&1 | tail -2; rm /opt/d/token; "
           "systemctl daemon-reload; systemctl enable --now mydm-lab-agent 2>/dev/null")
    devs = [d for d in api("/devices?limit=200")["items"] if d.get("status") != "retired"]
    if not ok(len(devs) == 1, f"the agent enrolled ({o[-200:]})"):
        return
    S["device"] = devs[0]["id"]
    w.save()
    pol = wait(lambda: vm("cat /etc/opt/chrome/policies/managed/mydm-device-sso.json 2>/dev/null"), 180, 5)
    ok(w.CERT in pol, "the agent wrote Chrome's policy: " + " ".join(pol.split()))
    rows = wait(w.states, 180, 5) or {}
    ok(rows and all(v.startswith(("compliant", "applied")) for v in rows.values()), f"every setting is in place ({rows})")
    ok("pam_mydm" in vm("cat /etc/pam.d/gdm-password"), "GDM asks the MyDM sign-in first")
    # The other person is a local account MyDM doesn't know.
    vm("id ben >/dev/null 2>&1 || useradd -m -s /bin/bash ben; chpasswd", stdin=f"ben:{S['other']}\n")
    before = vm("cat /proc/sys/kernel/random/boot_id")
    vm("systemctl reboot", timeout=20)
    ok(wait(lambda: (lambda b: len(b) == 36 and b != before)(vm("cat /proc/sys/kernel/random/boot_id", timeout=30)), 240, 8), "the VM restarted")
    ok(wait(lambda: "gdm" in vm("loginctl list-sessions --no-legend"), 90, 5), "GDM is at the screen")


def step_signin():
    wait(lambda: "gdm" in vm("loginctl list-sessions --no-legend"), 90, 5)
    ok(greeter("ana", S["person"]), f"ana signed in at GDM with her MyDM account ({display('ana')})")
    ok("(ana)" in vm("id ana"), "account: " + vm("id ana"))


def step_browser():
    n = wait(lambda: vm("ps -C mydm-tray -o user= | sort -u"), 60)
    ok(n == "ana", f"the tray runs as ana ({n})")
    issued = wait(lambda: [a for a in audit(200) if a["action"] == "sso.device_certificate_issued"], 120, 5)
    ok(issued, "the tray got a certificate by itself")
    t = tray()
    ok(t["status"]["state"] == "active" and len(t["held"]) == 1 and keys() == 1, f"signed in to work apps ({t})")
    with open(os.path.join(w.LAB, "root-ca.json")) as f:
        put("/opt/d/root.pem", json.load(f)["certificate_pem"])
    vm("chmod 755 /opt/d")
    print("  " + as_user("ana", "certutil -d sql:$HOME/.pki/nssdb -A -n lab-root -t C,, -a -i /opt/d/root.pem"))
    b = Chrome()
    print(f"  {b.version.get('Browser')}, {display('ana')}")
    r = b.open()
    screen("chrome")
    ok(w.signed_in(r), f"Chrome opens the app with nothing clicked or typed ({r})")
    ok("device" in r.get("amr", []) and "mfa" not in r.get("amr", []), f"the token says how: {r.get('amr')}")
    ok(w.signed_in(b.open()), "again without its cookies")
    r = op("sso_signout")
    ok(r.get("sso", {}).get("state") == "signed_out", f"Sign out of work apps ({r.get('sso', r)})")
    t = tray()
    ok(t["held"] == [] and keys() == 0, f"the certificate and its key are gone ({t['held']}, {keys()} keys)")
    r = b.open(fresh=False)
    ok(w.at_page(r), f"then the sign-in page ({r})")
    good = 0
    for i in range(4):
        op("sso_signin")
        tray()
        good += w.signed_in(b.open(seconds=15))
        if i < 3:
            op("sso_signout")
            tray()
            if i % 2:
                b.open(fresh=False, seconds=5)
    ok(good == 4, f"signing in again, the running browser follows {good} of 4 times")
    b.close()


def step_switch():
    b = Chrome()
    ok(w.signed_in(b.open()), "signed in before switching")
    num = display("ana")[0]
    # A locked screen is still ana's.
    vm(f"loginctl lock-session {num}")
    time.sleep(20)
    ok(vm(f"loginctl show-session {num} -p LockedHint --value") == "yes" and tray()["status"]["state"] == "active",
       "a locked screen: still signed in to work apps")
    vm(f"loginctl unlock-session {num}")
    # Switch User: GDM opens a second sign-in screen, where ben signs in.
    as_user("ana", "gdbus call --system --dest org.gnome.DisplayManager --object-path /org/gnome/DisplayManager/LocalDisplayFactory "
                   "--method org.gnome.DisplayManager.LocalDisplayFactory.CreateTransientDisplay")
    ok(wait(lambda: display("ana")[1] == "online", 60), f"GDM took the screen; ana's session: {display('ana')}")
    time.sleep(20)
    r = b.open(fresh=False)
    ok(w.at_page(r), f"the sign-in page, also with the browser's old cookies ({r})")
    ok(tray()["status"]["state"] != "active", f"the tray can't start it from the background ({tray()['status']})")
    ok(greeter("ben", S["other"]), f"ben signed in at GDM beside ana ({display('ben')}, ana {display('ana')})")
    t = tray("ben")
    ok(t["status"]["state"] == "not_linked" and t["held"] == [], f"ben, an account MyDM doesn't know, is not signed in to work apps ({t})")
    r = b.open(fresh=False)
    ok(w.at_page(r), f"ana's browser in the background still gets the sign-in page ({r})")
    vm(f"loginctl activate {num}")
    ok(wait(lambda: display("ana")[1] == "active", 30), "ana is back at the screen")
    ok(wait(lambda: tray()["status"]["state"] == "active", 90, 5), "signed in to work apps again by itself")
    r = b.open()
    ok(w.signed_in(r), f"the running browser signs in again ({r})")
    b.close()


def step_signout():
    as_user("ana", "gnome-session-quit --logout --no-prompt --force")
    ok(wait(lambda: display("ana")[0] == "", 60), "ana signed out of GNOME")
    ended = wait(lambda: [a["detail"] for a in audit(3)
                          if a["action"] == "sso.device_session_ended" and a["detail"]["reason"] == "os_signout"], 60)
    ok(ended, f"the server ended her session ({ended})")
    acts = {a["action"] for a in audit(500)}
    ok({"sso.device_session_started", "sso.device_certificate_issued", "sso.device_session_ended",
        "sso.device_certificate_revoked"} <= acts, "starts, certificates and endings are in the audit log")
    found = vm("grep -rlF -f /dev/stdin /var/lib/mydm /var/log/mydm 2>/dev/null; journalctl -u mydm-lab-agent --no-pager | wc -l", stdin=S["person"] + "\n")
    ok(found.split()[-1:] and "/" not in found, f"no password in the agent's files ({found})")


STEPS = {"up": step_up, "desktop": step_desktop, "setup": step_setup, "signin": step_signin, "browser": step_browser,
         "switch": step_switch, "signout": step_signout, "down": w.step_down}

if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    a = sys.argv[1:]
    if "--vnc" in a:
        i = a.index("--vnc")
        PORT = int(a[i + 1])
        del a[i:i + 2]
    if len(a) < 2 or any(s not in STEPS for s in a[1:]):
        raise SystemExit(__doc__)
    w.ip = a[0]
    w.vm = lambda ps, **k: "200" if "api/versions" in ps and vm("curl -fsS -o /dev/null -w '%{http_code}' " + w.CONSOLE + "/api/versions") == "200" else ""
    if os.path.exists(os.path.join(w.LAB, "state.json")):
        with open(os.path.join(w.LAB, "state.json")) as f:
            S.update(json.load(f))
    app = None
    for s in a[1:]:
        print(f"== {s}", flush=True)
        if s in ("up", "down", "desktop"):
            STEPS[s]()
            continue
        if app is None:
            app = http.server.ThreadingHTTPServer(("127.0.0.1", 19784), w.AppHandler)
            threading.Thread(target=app.serve_forever, daemon=True).start()
        with w.Tunnel():
            STEPS[s]()
    print(f"{w.passed}/{w.passed + w.failed} passed")
    sys.exit(1 if w.failed else 0)
