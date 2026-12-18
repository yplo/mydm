#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: desktop.branding@1 (PLAN.md, "Branding images") on a Linux lab VM.

A second agent copy (binary in /usr/local/lib/mdm-branding, state in /var/lib/mdm-branding) runs
beside the VM's own over an SSH reverse tunnel to this branch's test server (default API
http://127.0.0.1:18780, device API 127.0.0.1:18781).

  1. publishes a wallpaper, a lock screen and a boot logo;
  2. syncs: images in /usr/share/mydm/branding, the Plymouth theme `mydm` chosen in
     plymouthd.conf and inside the rebuilt initramfs; the dconf database where GNOME is installed;
     a second sync is compliant;
  3. where Plymouth lacks what a graphical theme needs (server and cloud images: no label plugin
     or fontconfig), checks that nothing was changed and the reason is reported;
  4. publishes an empty version: plymouthd.conf, the initramfs and the files are back as before.

  python server/deploy/lab-linux-branding-test.py --agent agent/dist/mdm-agent-<v>-x86_64
      [--vm 192.168.243.130]
"""
import argparse
import hashlib
import io
import json
import os
import subprocess
import sys
import time
import urllib.request

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
p = argparse.ArgumentParser()
p.add_argument("--vm", default="192.168.243.130")
p.add_argument("--api", default="http://127.0.0.1:18780/api/v1")
p.add_argument("--device-port", type=int, default=18781)
p.add_argument("--lab", default=os.path.join(ROOT, ".lab-branding"))
p.add_argument("--agent", required=True)
p.add_argument("--keep", action="store_true", help="stop before the drop: leave the setting applied (to look at the boot splash)")
a = p.parse_args()

ADMIN = open(os.path.join(a.lab, "admin.txt")).read().strip()
KEY = os.path.join(ROOT, ".lab", "vm_ed25519")
if not os.path.exists(KEY):
    KEY = os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519")
BIN = "/usr/local/lib/mdm-branding/mdm-agent"
DIR = "/var/lib/mdm-branding"
WEB = "/usr/share/mydm/branding"
passed = failed = 0


def check(cond, msg):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", msg)
    else:
        failed += 1
        print("FAIL:", msg)


def api(method, path, body=None, raw=None, headers=None):
    h = {"Authorization": "Bearer " + ADMIN}
    if raw is None:
        h["Content-Type"] = "application/json"
    h.update(headers or {})
    req = urllib.request.Request(a.api + path, method=method,
                                 data=raw if raw is not None else (None if body is None else json.dumps(body).encode()),
                                 headers=h)
    with urllib.request.urlopen(req) as r:
        t = r.read()
        return json.loads(t) if t else None


def ssh_args():
    return ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no"]


def vm(cmd, timeout=900):
    r = subprocess.run(["ssh", *ssh_args(), "lab@" + a.vm, "sudo sh -c " + json.dumps(cmd)],
                       capture_output=True, text=True, timeout=timeout)
    return (r.stdout + r.stderr).strip()


def image(fmt, size, text, logo=False):
    w, h = size
    im = Image.new("RGBA" if logo else "RGB", size, (0, 0, 0, 0) if logo else "white")
    d = ImageDraw.Draw(im)
    if not logo:
        for y in range(h):
            t = y / h
            d.line([(0, y), (w, y)], fill=(int(30 + 200 * t), int(60 + 150 * t), int(120 + 100 * t)))
    try:
        f = ImageFont.truetype("segoeuib.ttf", h // 4)
    except OSError:
        f = ImageFont.load_default()
    d.text((w / 2, h / 2), text, fill="white", font=f, anchor="mm")
    b = io.BytesIO()
    im.save(b, fmt)
    return b.getvalue()


def upload(name, data):
    r = api("POST", "/content/images", raw=data, headers={"X-Filename": name, "Content-Type": "application/octet-stream"})
    return {"sha256": r["sha256"], "size": r["size"], "name": name}


imgs = {
    "wall": ("wallpaper.png", image("PNG", (1920, 1080), "Example Ltd")),
    "lock": ("lockscreen.png", image("PNG", (1920, 1080), "Locked")),
    "boot": ("boot.png", image("PNG", (800, 300), "Example Ltd", logo=True)),
}
refs = {k: upload(n, d) for k, (n, d) in imgs.items()}
stamp = time.strftime("%H%M%S")
value = {
    "wallpaper": {"image": refs["wall"], "style": "fill"},
    "lock_screen": {"image": refs["lock"]},
    "boot_logo": {"image": refs["boot"], "background": "#10233f"},
    "prevent_changes": True,
}
group = api("POST", "/device-groups", {"name": "Branding linux " + stamp})
pol = api("POST", "/policies", {"name": "Branding linux " + stamp})
api("POST", "/policies/%s/versions" % pol["id"], {"settings": [{"type": "desktop.branding@1", "id": "default", "value": value}]})
api("PUT", "/device-groups/%s/policies" % group["id"], {"assignments": [{"policy_id": pol["id"], "version": 1, "priority": 10}]})
tok = api("POST", "/enrollment-tokens", {"device_group_id": group["id"], "platform": "linux", "description": "branding lab"})

kernel = vm("uname -r")
initrd = "/boot/initrd.img-" + kernel
has_plymouth = vm("test -d /usr/share/plymouth/themes && echo yes") == "yes"
has_dconf = vm("command -v dconf >/dev/null && echo yes") == "yes"
print("kernel %s, plymouth %s, dconf %s" % (kernel, has_plymouth, has_dconf))
conf_before = vm("cat /etc/plymouth/plymouthd.conf 2>/dev/null; echo END")
THEME_Q = "plymouth-set-default-theme 2>/dev/null || update-alternatives --query default.plymouth 2>/dev/null | grep ^Value || true"
theme_before = vm(THEME_Q)

had_fb = vm("grep -rqs '^FRAMEBUFFER=y' /etc/initramfs-tools /usr/share/initramfs-tools/conf-hooks.d && echo yes") == "yes"
tunnel = subprocess.Popen(["ssh", *ssh_args(), "-o", "ExitOnForwardFailure=yes", "-N", "-R",
                           "18781:127.0.0.1:%d" % a.device_port, "lab@" + a.vm],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(4)
subprocess.run(["scp", "-q", *ssh_args(), a.agent, "lab@%s:/tmp/mdm-agent-branding" % a.vm], check=True)
vm("install -D -m 0755 /tmp/mdm-agent-branding %s && rm /tmp/mdm-agent-branding" % BIN)
print(vm("%s --dir %s enroll --server http://127.0.0.1:18781 --token %s --allow-http --reenroll 2>&1 | tail -1" % (BIN, DIR, tok["token"])))
t0 = time.time()
# umask 077 as in the service's unit: a root shell's 022 hid that people couldn't read the files.
out = vm("umask 077; %s --dir %s sync 2>&1 | tail -15" % (BIN, DIR), timeout=1800)
print("sync took %.0f s\n%s" % (time.time() - t0, out))

for key, fname in (("wall", "wallpaper.png"), ("lock", "lockscreen.png")):
    got = vm("sha256sum %s/%s | cut -d' ' -f1" % (WEB, fname))
    check(got == hashlib.sha256(imgs[key][1]).hexdigest(), "%s/%s with the uploaded hash" % (WEB, fname))
NOBODY = "runuser -u nobody -- "
check(vm(NOBODY + "head -c 4 %s/wallpaper.png | od -An -tx1" % WEB) == "89 50 4e 47", "images readable by every user")
if has_dconf:
    check("picture-uri='file://%s/wallpaper.png'" % WEB in vm("cat /etc/dconf/db/local.d/60-mydm-branding"), "dconf database")
    check(vm(NOBODY + "cat /etc/dconf/db/local >/dev/null 2>&1 && echo yes") == "yes", "GNOME's settings readable by every user")
else:
    check("no GNOME" in out or "desktop" in out, "no desktop reported as a note")
# Graphical themes need the script and label plugins and, on Debian/Ubuntu, fontconfig.
graphical = has_plymouth and vm(
    "ls /usr/lib/*/plymouth/label*.so /usr/lib64/plymouth/label*.so 2>/dev/null | head -1") != "" and vm(
    "{ command -v fc-cache || grep -q dracut /usr/sbin/update-initramfs; } >/dev/null 2>&1 && echo yes") == "yes"
print("graphical Plymouth themes possible:", graphical)
if graphical:
    check(vm("sha256sum /usr/share/plymouth/themes/mydm/logo.png | cut -d' ' -f1") == hashlib.sha256(imgs["boot"][1]).hexdigest(), "Plymouth logo")
    check("Theme=mydm" in vm("cat /etc/plymouth/plymouthd.conf"), "plymouthd.conf chooses mydm")
    check("mydm" in vm(THEME_Q), "mydm is the default theme")
    if had_fb:
        check("mydm.script" in vm("lsinitramfs %s 2>/dev/null | grep themes/mydm || lsinitrd %s 2>/dev/null | grep themes/mydm" % (initrd, initrd)),
              "theme inside the rebuilt initramfs")
    else:
        check("FRAMEBUFFER" in out, "an initramfs without graphics is reported")
    check("splash" in out or "splash" in vm("cat /proc/cmdline"), "a missing `splash` is reported")
elif has_plymouth:
    # A server image: the agent must leave Plymouth alone and say why (a graphical theme there
    # makes every later initramfs build fail, kernel updates included).
    check("can't show a graphical theme" in out, "missing Plymouth pieces reported")
    check(vm("cat /etc/plymouth/plymouthd.conf 2>/dev/null; echo END") == conf_before, "plymouthd.conf untouched")
    check(vm(THEME_Q) == theme_before, "default theme untouched")
    check(vm("test -e /usr/share/plymouth/themes/mydm && echo yes") == "", "no theme installed")
out2 = vm("umask 077; %s --dir %s sync 2>&1 | tail -15" % (BIN, DIR))
nothing_applies = not graphical and not has_dconf
check("desktop.branding" in out2 and ("compliant" in out2.lower() or (nothing_applies and "unsupported" in out2.lower())),
      "second sync compliant (unsupported where no part applies)")

if a.keep:
    tunnel.terminate()
    print("== kept applied (--keep): %d passed, %d failed" % (passed, failed))
    sys.exit(1 if failed else 0)

# ---- dropped ----
api("POST", "/policies/%s/versions" % pol["id"], {"settings": []})
api("PUT", "/device-groups/%s/policies" % group["id"], {"assignments": [{"policy_id": pol["id"], "version": 2, "priority": 10}]})
print(vm("%s --dir %s sync 2>&1 | tail -5" % (BIN, DIR), timeout=1800))
check(vm("cat /etc/plymouth/plymouthd.conf 2>/dev/null; echo END") == conf_before, "plymouthd.conf as before")
check(vm(THEME_Q) == theme_before, "theme back to %r" % theme_before)
if has_plymouth:
    check(vm("lsinitramfs %s 2>/dev/null | grep -c themes/mydm || true" % initrd) in ("0", ""), "initramfs without the theme")
check(vm("find %s /usr/share/plymouth/themes/mydm 2>/dev/null | wc -l" % WEB) == "0", "branding files and folders removed")

check(vm("update-initramfs -u >/dev/null 2>&1 && echo ok || dracut -f >/dev/null 2>&1 && echo ok", timeout=900).endswith("ok"),
      "the initramfs still builds")
vm("rm -rf %s /usr/local/lib/mdm-branding" % DIR)

tunnel.terminate()
print("== branding on Linux: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
