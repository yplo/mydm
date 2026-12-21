#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Step-by-step pictures of the tray and the App Store on Linux desktops, for the GIFs in the guides.

The "PC" is a container with systemd, a desktop on a virtual screen (agent/packaging/linux-desktop.Containerfile) and
the real agent packages from agent/dist, enrolled in a device group of the lab server, so the pictures show what the
group's policies do (wallpaper, helpdesk, store). It reaches the server as mydm.example.org. No VM is needed.

  python server/deploy/lab-linux-tour.py <pc> up <device group id>   build, start, enroll, sign in
  python server/deploy/lab-linux-tour.py <pc> tour [tray store]      pictures and steps.json in agent/dist/tours/<pc>-<tour>/
  python server/deploy/lab-linux-tour.py <pc> shot <name>            one picture in agent/dist/shots/
  python server/deploy/lab-linux-tour.py <pc> sh|root '<command>'    run something on the desktop, or as root
  python server/deploy/lab-linux-tour.py <pc> down                   remove the container

<pc> is ubuntu-gnome, ubuntu-kde, ubuntu-cinnamon, ubuntu-xfce or rocky-gnome. The lab server's device API is on port 8081
of the Podman machine; the admin token is read from .lab/admin.txt of the main checkout (or ADMIN_FILE). scripts/make-gif.py
turns a tour folder into a GIF. Send the device Unenroll from the console before `down`, or it stays listed."""
import glob
import json
import os
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ADMIN = os.environ.get("ADMIN_FILE", os.path.join(ROOT, "..", "mydm", ".lab", "admin.txt"))
API = os.environ.get("API", "http://127.0.0.1:8080/api/v1")
NAME = "mydm.example.org"
SIZE = (1280, 720)
BASES = {"ubuntu": "docker.io/library/ubuntu:24.04", "rocky": "docker.io/rockylinux/rockylinux:9"}
SESSIONS = {
    "gnome": ("ubuntu:GNOME", "gnome-shell --x11"),
    "kde": ("KDE", "startplasma-x11"),
    "cinnamon": ("X-Cinnamon", "cinnamon-session"),
    "xfce": ("XFCE", "xfce4-session"),
}

sys.stdout.reconfigure(encoding="utf-8")
pc, action, rest = sys.argv[1], sys.argv[2], sys.argv[3:]
distro, desktop = pc.split("-")
BOX = f"mydm-shot-{pc}"
WSL = ["wsl.exe", "-d", "podman-machine-default", "-u", "root", "--exec"] if os.name == "nt" else []
env = dict(os.environ, MSYS_NO_PATHCONV="1")


def inside(path):
    path = path.replace("\\", "/")
    return f"/mnt/{path[0].lower()}{path[2:]}" if path[1:2] == ":" else path


def podman(*args, data=None, check=True):
    r = subprocess.run(WSL + ["podman", *args], input=data, capture_output=True, env=env)
    if check and r.returncode:
        raise SystemExit(f"podman {args[0]} failed: {(r.stderr or r.stdout).decode(errors='replace')[-2000:]}")
    return r.stdout


def root(script, check=True):
    """Runs a script as root in the PC (through standard input, so no shell in between changes it)."""
    return podman("exec", "-i", BOX, "bash", "-s", data=script.encode(), check=check).decode(errors="replace").strip()


def lab(script, check=False):
    """Runs a script as the signed-in person, on their screen and session bus."""
    pre = "export DISPLAY=:1 XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus HOME=/home/lab\ncd\n"
    return podman("exec", "-i", "-u", "lab", BOX, "bash", "-s", data=(pre + script).encode(), check=check).decode(errors="replace").strip()


def api(path, body):
    req = urllib.request.Request(API + path, data=json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {open(ADMIN).read().strip()}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read())


def sign_in():
    current, command = SESSIONS[desktop]
    if distro == "rocky":
        current = "GNOME"
    root("loginctl enable-linger lab")
    time.sleep(3)
    if desktop == "gnome":
        exts = "['ubuntu-appindicators@ubuntu.com', 'ubuntu-dock@ubuntu.com']" if distro == "ubuntu" else "['appindicatorsupport@rgcjonas.gmail.com', 'window-list@gnome-shell-extensions.gcampax.github.com']"
        lab(f"""
gsettings set org.gnome.shell enabled-extensions "{exts}"
[ -d /usr/share/icons/Yaru ] && gsettings set org.gnome.desktop.interface icon-theme Yaru && gsettings set org.gnome.desktop.interface font-name "Ubuntu 11"
gsettings set org.gnome.mutter auto-maximize false
gsettings set org.gnome.shell welcome-dialog-last-shown-version 99
gsettings set org.gnome.shell favorite-apps "['org.gnome.Nautilus.desktop', 'microsoft-edge.desktop', 'mydm-tray.desktop']"
""")
    if desktop == "cinnamon":
        lab("""
gsettings set org.nemo.desktop desktop-layout "false::false"
gsettings set org.cinnamon.desktop.interface icon-theme Yaru
gsettings set org.cinnamon.desktop.interface gtk-theme Yaru
gsettings set org.cinnamon.desktop.wm.preferences theme Yaru
""")
    if desktop == "kde":
        lab("mkdir -p .config; printf '[KSplash]\nEngine=none\nTheme=None\n' > .config/ksplashrc")
    root(f"""
systemctl stop desktop xscreen 2>/dev/null; systemctl reset-failed desktop xscreen 2>/dev/null
systemd-run -q --unit=xscreen Xvfb :1 -screen 0 {SIZE[0]}x{SIZE[1]}x24 -ac -nolisten tcp
sleep 2
systemd-run -q --unit=desktop -p User=lab -p PAMName=login -p WorkingDirectory=/home/lab -E DISPLAY=:1 -E DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u lab)/bus -E XDG_SESSION_TYPE=x11 \\
  -E XDG_SESSION_CLASS=user -E XDG_CURRENT_DESKTOP={current} -E LANG=C.UTF-8 {command}
""")
    time.sleep(15)
    lab("xset s off -dpms; pgrep -x mydm-tray >/dev/null || (DISPLAY=:1 XDG_CURRENT_DESKTOP=%s setsid -f mydm-tray >/tmp/tray.log 2>&1)" % current)
    time.sleep(8)
    if desktop == "kde":
        lab(PLASMA_LAUNCHERS)
        time.sleep(10)
    if desktop == "gnome":
        lab("xdotool key Escape; sleep 1; xdotool key Escape; sleep 1; gdbus call --session -d org.gnome.Shell -o /org/gnome/Shell -m org.freedesktop.DBus.Properties.Set org.gnome.Shell OverviewActive '<false>'")
        time.sleep(3)


def up(group):
    ctx = inside(os.path.join(ROOT, "agent", "packaging"))
    image = f"localhost/mydm/linux-desktop-{pc}"
    print("building", image, flush=True)
    podman("build", "-q", "--build-arg", f"BASE={BASES[distro]}", "--build-arg", f"DESKTOP={desktop}", "-t", image, "-f", f"{ctx}/linux-desktop.Containerfile", ctx)
    podman("rm", "-f", BOX, check=False)
    podman("run", "-d", "--name", BOX, "--hostname", f"{pc}-01", "--systemd=always", "--cap-add=NET_ADMIN", "--shm-size=1g",
           "-v", f"{inside(os.path.join(ROOT, 'agent', 'dist'))}:/dist:ro", image)
    time.sleep(5)
    packages = "/dist/mydm-agent-[0-9]*-linux-x86_64.deb /dist/mydm-agent-desktop-*-linux-x86_64.deb" if distro == "ubuntu" else "/dist/mydm-agent-[0-9]*-linux-x86_64.rpm /dist/mydm-agent-desktop-*-linux-x86_64.rpm"
    tool = "apt-get update -qq && apt-get install -y -qq" if distro == "ubuntu" else "dnf -y -q install"
    root(f"export DEBIAN_FRONTEND=noninteractive; {tool} {packages}")
    root(f"""
host=$(ip route | awk '/^default/ {{print $3}}') # the Podman machine, where the lab server listens
echo "127.0.0.1 {NAME}" >> /etc/hosts
systemd-run -q --unit=to-server socat TCP-LISTEN:80,bind=127.0.0.1,fork,reuseaddr TCP:$host:8081
""")
    token = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group, "max_uses": 1, "description": "tour pictures"})["token"]
    # The token goes in through standard input, never on a command line.
    podman("exec", "-i", BOX, "sh", "-c", "umask 077; cat > /root/token", data=token.encode())
    print(root(f"mydm-agent enroll --server http://{NAME} --token-file /root/token --allow-http 2>&1 | tail -3; e=${{PIPESTATUS[0]}}; rm -f /root/token; [ $e = 0 ] || exit $e; systemctl enable --now mydm-agent 2>&1; systemctl is-active mydm-agent"), flush=True)
    time.sleep(int(os.environ.get("ROUND_WAIT", "60")))
    sign_in()
    print(root("mydm-agent status 2>&1 | head -40", check=False))


def shot(path):
    png = podman("exec", "-u", "lab", "-e", "DISPLAY=:1", BOX, "import", "-window", "root", "png:-")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "wb").write(png)


# Plasma's taskbar starts with launchers of programs these PCs don't have: keep the file manager and the browser.
PLASMA_LAUNCHERS = r"""
systemctl --user stop plasma-plasmashell
python3 - <<'E'
import re
f = "/home/lab/.config/plasma-org.kde.plasma.desktop-appletsrc"
s = open(f).read()
m = re.search(r"\[Containments\]\[(\d+)\]\[Applets\]\[(\d+)\]
(?:[^\[]*
)?plugin=org.kde.plasma.icontasks", s)
head = "[Containments][%s][Applets][%s][Configuration][General]
" % m.groups()
s = re.sub(r"^launchers=.*
", "", s.replace(head, ""), flags=re.M)
open(f, "w").write(s + "
" + head + "launchers=preferred://filemanager,preferred://browser
")
E
systemctl --user start plasma-plasmashell
"""

# Where things are on each PC's screen, as rings [x, y, width, height]: the tray icon, its menu entries, and in the window
# (moved to the same place every time by FIT) the Settings tab and the Install button of an app
# (Geany on Ubuntu, Firefox on Rocky Linux: the demo's only .rpm).
FIT = "sleep 8; wmctrl -r :ACTIVE: -b remove,maximized_vert,maximized_horz; sleep 2; wmctrl -r :ACTIVE: -e 0,{}; sleep 1; xdotool mousemove 700 702"
CLOSE = "wmctrl -c 'App Store · MyDM'; wmctrl -c 'Status · MyDM'; wmctrl -c 'Settings · MyDM'; xdotool key Escape mousemove 640 400; sleep 2"
PLACES = {
    "ubuntu-gnome": {"window": "110,40,1130,640", "tray": [1162, 3, 36, 26], "status": [1026, 294, 238, 33], "store": [1026, 151, 238, 33], "tab": [207, 130, 85, 38], "install": [1079, 227, 103, 37]},
    "ubuntu-kde": {"window": "60,40,1130,610", "tray": [1042, 680, 30, 30], "status": [1024, 400, 250, 26], "store": [1024, 308, 250, 26], "tab": [163, 101, 91, 45], "install": [1020, 218, 109, 38]},
    "ubuntu-cinnamon": {"window": "60,20,1130,630", "tray": [1146, 685, 30, 30], "button": 3, "status": [1042, 424, 232, 25], "store": [1042, 347, 232, 25], "tab": [157, 98, 85, 38], "install": [1029, 195, 103, 37]},
    "rocky-gnome": {"window": "70,40,1130,610", "tray": [1165, 3, 34, 26], "status": [1012, 287, 242, 31], "store": [1012, 158, 242, 31], "tab": [167, 114, 92, 38], "install": [627, 192, 107, 36]},
}
INSTALLED = {"ubuntu": "dpkg-query -W -f '${Status}' geany | grep -q 'ok installed'", "rocky": "rpm -q firefox >/dev/null"}


def steps(name):
    p = PLACES[pc]
    button = p.get("button", 1)  # Cinnamon opens the menu on a right-click only
    if name == "tray":
        return [
            {"before": CLOSE, "caption": "The MyDM icon sits with the other status icons", "ring": p["tray"], "button": button},
            {"caption": "Its menu shows the state of this PC and the helpdesk", "ring": p["status"]},
            {"before": FIT.format(p["window"]), "caption": "Device status: last sync, server and helpdesk", "ring": p["tab"]},
            {"caption": "Settings lists every setting your organization manages"},
        ]
    return [
        {"before": CLOSE, "caption": "Click the MyDM icon" if button == 1 else "Right-click the MyDM icon", "ring": p["tray"], "button": button},
        {"caption": "Choose Open App Store", "ring": p["store"]},
        {"before": FIT.format(p["window"]), "caption": "Pick an app and click Install", "ring": p["install"]},
        {"caption": "Installing needs no administrator rights", "wait": 3, "timeout": 240, "until": INSTALLED[distro]},
        {"caption": "Installed: the app is ready to use", "wait": 15},
    ]


def tour(name):
    folder = os.path.join(ROOT, "agent", "dist", "tours", f"{pc}-{name}")
    for f in glob.glob(os.path.join(folder, "*")):
        os.remove(f)
    frames, count = [], 0
    for s in steps(name):
        if s.get("before"):
            lab(s["before"])
        until = time.time() + s.get("timeout", 0)
        first = len(frames)
        while True:
            time.sleep(s.get("wait", 2))
            if len(frames) > first and (time.time() >= until or root(s["until"] + " && echo yes", check=False).endswith("yes")):
                break
            count += 1
            file = f"{count:02}.png"
            shot(os.path.join(folder, file))
            frames.append({"file": file, "caption": s["caption"], "ring": s.get("ring")})
            if "until" not in s:
                break
        if len(frames) - first > 3:  # a long wait: its first, middle and last picture are enough
            frames[first:] = [frames[first], frames[(first + len(frames)) // 2], frames[-1]]
        if s.get("ring"):
            x, y, w, h = s["ring"]
            lab(f"xdotool mousemove {x + w // 2} {y + h // 2} sleep 0.3 click {s.get('button', 1)}")
    json.dump({"frames": frames}, open(os.path.join(folder, "steps.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(folder, len(frames), "pictures")


if action == "up":
    up(rest[0])
elif action == "signin":
    sign_in()
elif action == "tour":
    for t in rest or ["tray", "store"]:
        tour(t)
elif action == "shot":
    shot(os.path.join(ROOT, "agent", "dist", "shots", rest[0] + ".png"))
elif action == "sh":
    print(lab(rest[0]))
elif action == "root":
    print(root(rest[0], check=False))
elif action == "down":
    podman("rm", "-f", BOX)
else:
    raise SystemExit(__doc__)
