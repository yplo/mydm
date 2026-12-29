# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the agent starts the MyDM tray again when it stops (Ubuntu VM with a desktop).

    python server/deploy/lab-linux-tray-watch-test.py <vm ip> <mydm-agent.deb> <mydm-agent-desktop.deb>

Installs a small Xfce desktop with an automatic sign-in for the lab user and both packages, then ends the
tray, hides it and switches its autostart off, and looks whether it comes back only where it should. Take
a snapshot of the VM first and revert to it afterwards. Prints PASS / FAIL lines and a total.
"""
import os
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
KEY = os.path.join(os.path.abspath(os.path.join(ROOT, "..", "mydm")), ".lab", "vm_ed25519")
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
ip, agent, desktop = sys.argv[1:4]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what, flush=True)


def vm(cmd, timeout=1500):
    r = subprocess.run(["ssh", *OPTS, f"lab@{ip}", "sh -s"], input=cmd.encode(), capture_output=True, timeout=timeout)
    return (r.stdout + r.stderr).decode("utf-8", "replace").strip()


def tray():
    """The process ID of the lab user's tray, or ""."""
    return vm("pgrep -u lab -x mydm-tray", 30)


def came(old, seconds):
    t = time.time()
    while time.time() - t < seconds:
        pid = tray()
        if pid and pid != old:
            return round(time.time() - t)
        time.sleep(2)
    return None


for f in (agent, desktop):
    subprocess.run(["scp", "-q", *OPTS, f, f"lab@{ip}:/tmp/{os.path.basename(f)}"], check=True, timeout=300)
a, d = (f"/tmp/{os.path.basename(f)}" for f in (agent, desktop))
print(vm(f"""export DEBIAN_FRONTEND=noninteractive
sudo rm -rf /var/lib/mydm; sudo apt-get update -qq
sudo -E apt-get install -y -qq --no-install-recommends xserver-xorg lightdm lightdm-gtk-greeter xfce4-session xfce4-panel xfwm4 xfdesktop4 xfce4-settings dbus-x11 dbus-user-session elementary-xfce-icon-theme >/tmp/apt.log 2>&1
echo "desktop $?"
sudo -E apt-get install -y -qq --allow-downgrades --no-install-recommends {a} {d} >>/tmp/apt.log 2>&1; echo "agent $?"
sudo mkdir -p /etc/lightdm/lightdm.conf.d
printf '[Seat:*]\\nautologin-user=lab\\nautologin-session=xfce\\nuser-session=xfce\\n' | sudo tee /etc/lightdm/lightdm.conf.d/50-lab.conf >/dev/null
sudo systemctl enable mydm-agent >/dev/null 2>&1; sudo systemctl restart mydm-agent lightdm; sleep 5
systemctl is-active mydm-agent lightdm; tail -2 /tmp/apt.log"""), flush=True)
t = came("", 120)
ok(t is not None, f"the tray starts with the desktop ({t} s)")
if t is None:
    print(vm("loginctl list-sessions; ps -u lab; journalctl -u mydm-agent -n 20 --no-pager"))
    sys.exit(1)
time.sleep(35)  # the agent has seen it

pid = tray()
vm(f"kill -9 {pid}")
t = came(pid, 110)
ok(t is not None, f"the tray ended: the agent starts it again ({t} s)")
ok(len(tray().split()) == 1, "one tray, as the lab user")
ok("0000000000000000" in vm(f"grep CapEff /proc/{tray()}/status"), "without administrator rights")

time.sleep(35)
old = tray()
vm(f"pkill -9 xfce4-panel; kill -9 {old}")
t = came(old, 200)
ok(t is not None, f"the panel and the tray ended: the tray is back ({t} s)")
listed = vm("""sleep 20; XDG_RUNTIME_DIR=/run/user/$(id -u) busctl --user get-property org.kde.StatusNotifierWatcher \
/StatusNotifierWatcher org.kde.StatusNotifierWatcher RegisteredStatusNotifierItems""")
ok("StatusNotifierItem" in listed, f"and the new panel lists its icon ({listed[-90:]})")

time.sleep(35)
print(vm("sudo systemctl restart mydm-agent"), end="")
time.sleep(40)  # a fresh count, and the tray seen
vm("touch /run/user/$(id -u)/mydm-tray.hidden; pkill -9 -x mydm-tray")
ok(came("", 100) is None, "hidden until the next sign-in: it stays closed")
vm("""rm /run/user/$(id -u)/mydm-tray.hidden; mkdir -p ~/.config/autostart
printf '[Desktop Entry]\\nHidden=true\\n' > ~/.config/autostart/mydm-tray.desktop""")
ok(came("", 100) is None, "autostart switched off by the person: it stays closed")
vm("rm ~/.config/autostart/mydm-tray.desktop")
t = came("", 110)
ok(t is not None, f"switched on again: it comes back ({t} s)")
print(vm("sudo journalctl -u mydm-agent --no-pager | grep -i tray | tail -8"))
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
