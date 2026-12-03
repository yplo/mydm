#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: desktop.branding@1 (PLAN.md, "Branding images") on the Windows 11 lab VM.

Uses its own test server (default API http://127.0.0.1:18780, device API :18781, e.g. lab-run.sh
with LAB=<worktree>/.lab-branding and its own database) and a second agent instance on the VM with
its own state directory, run as LocalSystem through a scheduled task, with `mdm-tray.exe` beside it
(the screensaver). The VM's own agent service is stopped during the run.

  1. uploads a wallpaper (PNG), lock screen (JPEG), screensaver (PNG) and About logo (BMP) through
     /content/images and publishes them with the About details and a boot logo;
  2. enrolls the second instance and syncs: images in C:\\Windows\\Web\\MyDM, MyDM.scr, the
     OEM values, the machine and user policies (read back as the lab user
     after gpupdate), the boot logo reported as a firmware note; a second sync is compliant;
  3. reboots into the lab user's session (Winlogon autologon must be on), reads the user policies
     and lets the tray (--apply-branding) set the user's lock screen; with --shots DIR and VNC on
     the VM (RemoteDisplay.vnc.port) photographs the desktop, the screensaver and the lock screen;
  4. publishes an empty version: values and files are put back.

  python server/deploy/lab-win-branding-test.py [--vm 192.168.243.132] [--shots docs/images]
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
p.add_argument("--vm", default="192.168.243.132")
p.add_argument("--api", default="http://127.0.0.1:18780/api/v1")
p.add_argument("--server", default="http://127.0.0.1:18781", help="device API as the VM sees it (through ssh -R)")
p.add_argument("--device-port", type=int, default=18781)
p.add_argument("--lab", default=os.path.join(ROOT, ".lab-branding"))
p.add_argument("--bin", default="C:/Users/yplo/.cache/mydm-branding-target/debug")
p.add_argument("--shots", default=None, help="directory for VNC screenshots (needs --vnc)")
p.add_argument("--vnc", type=int, default=5913)
p.add_argument("--wallpaper", default=None, help="a JPEG made by the console's generator, for the wallpaper, lock screen and screensaver")
a = p.parse_args()

ADMIN = open(os.path.join(a.lab, "admin.txt")).read().strip()
KEY = os.path.join(ROOT, ".lab", "vm_ed25519")
if not os.path.exists(KEY):
    KEY = os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519")

DIR = r"C:\ProgramData\MDM-branding"
EXE = r"C:\Users\lab\mdm-agent-branding\mdm-agent.exe"
WEB = r"C:\Windows\Web\MyDM"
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


def vm(script, timeout=900, stdin=None):
    r = subprocess.run(["ssh", *ssh_args(), "lab@" + a.vm, script], capture_output=True, text=True,
                       timeout=timeout, input=stdin)
    return r.stdout.strip()


def as_system(cmdline, name="MyDMBrandingTask"):
    log = r"C:\ProgramData\MDM-branding-task.log"
    return vm("$a = New-ScheduledTaskAction -Execute cmd.exe -Argument '/c \"%s > \"%s\" 2>&1\"'; "
              "Register-ScheduledTask -TaskName %s -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null; "
              "Start-ScheduledTask %s; Start-Sleep 2; "
              "while ((Get-ScheduledTask %s).State -eq 'Running') { Start-Sleep 2 }; "
              "Unregister-ScheduledTask %s -Confirm:$false; Get-Content '%s' -Raw; Remove-Item '%s'"
              % (cmdline, log, name, name, name, name, log, log))


def sync():
    return as_system('"%s" --dir "%s" sync' % (EXE, DIR))


def reg(key, name, hive="HKEY_LOCAL_MACHINE"):
    return vm("(Get-ItemProperty -Path 'Registry::%s\\%s' -Name '%s' -ErrorAction SilentlyContinue).'%s'" % (hive, key, name, name))


def image(fmt, size, text, logo=False):
    w, h = size
    im = Image.new("RGB", size, "white")
    d = ImageDraw.Draw(im)
    if not logo:
        for y in range(h):
            t = y / h
            d.line([(0, y), (w, y)], fill=(int(30 + 200 * t), int(60 + 150 * t), int(120 + 100 * t)))
        for i, base in enumerate((0.6, 0.7, 0.8)):
            pts = [(x, h * base - 60 * (1 + i) * abs(((x / w) * 3 + i * 0.4) % 2 - 1)) for x in range(0, w + 1, 16)]
            d.polygon([(0, h)] + pts + [(w, h)], fill=(40 + 30 * i, 110 + 25 * i, 70 + 10 * i))
    else:
        d.rectangle([8, 8, w - 8, h - 8], fill=(47, 91, 211))
    try:
        f = ImageFont.truetype("segoeuib.ttf", max(12, h // (3 if logo else 9)))
    except OSError:
        f = ImageFont.load_default()
    d.text((w / 2, h / 2), text, fill="white", font=f, anchor="mm")
    b = io.BytesIO()
    im.save(b, fmt)
    return b.getvalue()


def upload(name, data):
    r = api("POST", "/content/images", raw=data, headers={"X-Filename": name, "Content-Type": "application/octet-stream"})
    return {"sha256": r["sha256"], "size": r["size"], "name": name}


def shot(name, keys=None):
    if not a.shots:
        return
    args = [sys.executable, os.path.join(ROOT, "server", "deploy", "lab-vnc-shot.py"), "127.0.0.1", str(a.vnc),
            os.path.join(a.shots, name)]
    if keys:
        args += ["--keys", keys]
    subprocess.run(args, check=False, timeout=120)
    print("screenshot", name)


# ---- 1. images and the policy ----
imgs = {
    "wall": ("wallpaper.png", image("PNG", (1920, 1080), "Example Ltd")),
    "lock": ("lockscreen.jpg", image("JPEG", (1920, 1080), "Example Ltd - locked")),
    "saver": ("screensaver.png", image("PNG", (1920, 1080), "Example Ltd screensaver")),
    "oem": ("logo.bmp", image("BMP", (120, 120), "EX", logo=True)),
    "boot": ("boot.png", image("PNG", (800, 300), "Example Ltd", logo=True)),
}
if a.wallpaper:
    data = open(a.wallpaper, "rb").read()
    for k, n in (("wall", "wallpaper.jpg"), ("lock", "lockscreen.jpg"), ("saver", "screensaver.jpg")):
        imgs[k] = (n, data)
refs = {k: upload(n, d) for k, (n, d) in imgs.items()}
stamp = time.strftime("%H%M%S")
value = {
    "wallpaper": {"image": refs["wall"], "style": "fill"},
    "lock_screen": {"image": refs["lock"]},
    "screensaver": {"image": refs["saver"], "idle_minutes": 5, "require_password": True},
    "boot_logo": {"image": refs["boot"], "background": "#10233f"},
    "about": {"logo": refs["oem"], "organization": "Example Ltd", "support_url": "https://help.example.com",
              "support_phone": "+65 6123 4567", "support_hours": "Mon-Fri 8:00-18:00"},
    "prevent_changes": True,
}
group = api("POST", "/device-groups", {"name": "Branding lab " + stamp})
pol = api("POST", "/policies", {"name": "Branding " + stamp})
api("POST", "/policies/%s/versions" % pol["id"], {"settings": [{"type": "desktop.branding@1", "id": "default", "value": value}]})
api("PUT", "/device-groups/%s/policies" % group["id"], {"assignments": [{"policy_id": pol["id"], "version": 1, "priority": 10}]})
tok = api("POST", "/enrollment-tokens", {"device_group_id": group["id"], "platform": "windows", "description": "branding lab"})

# ---- 2. second agent ----
OEM = r"SOFTWARE\Microsoft\Windows\CurrentVersion\OEMInformation"
PROBES = {
    "oem manufacturer": lambda: reg(OEM, "Manufacturer"),
    "oem logo": lambda: reg(OEM, "Logo"),
    "policy lock image": lambda: reg(r"SOFTWARE\Policies\Microsoft\Windows\Personalization", "LockScreenImage"),
}
before = {k: f() for k, f in PROBES.items()}
print("before:", before)


def open_tunnel():
    t = subprocess.Popen(["ssh", *ssh_args(), "-o", "ExitOnForwardFailure=yes", "-N", "-R",
                          "18781:127.0.0.1:%d" % a.device_port, "lab@" + a.vm],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(5)
    return t


tunnel = open_tunnel()
vm("Stop-Service MyDMAgent -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force C:\\Users\\lab\\mdm-agent-branding | Out-Null")
for f in ("mdm-agent.exe", "mdm-tray.exe"):
    subprocess.run(["scp", "-q", *ssh_args(), os.path.join(a.bin, f), "lab@%s:C:/Users/lab/mdm-agent-branding/%s" % (a.vm, f)], check=True)
out = vm("& '%s' --dir '%s' enroll --server %s --token %s --allow-http --reenroll 2>&1" % (EXE, DIR, a.server, tok["token"]))
print(out.splitlines()[-1] if out else "(no output)")
out = sync()
print("\n".join(out.splitlines()[-15:]))

files = vm("Get-ChildItem '%s' | ForEach-Object { $_.Name + ' ' + (Get-FileHash $_.FullName).Hash }" % WEB)
names = {l.split()[0]: l.split()[1].lower() for l in files.splitlines() if l.strip()}
print("files:", sorted(names))


def ext(data):
    return "png" if data[1:4] == b"PNG" else "bmp" if data[:2] == b"BM" else "jpg"


for key, stem in (("wall", "wallpaper"), ("lock", "lockscreen"), ("saver", "screensaver"), ("oem", "oem-logo")):
    fname = "%s.%s" % (stem, ext(imgs[key][1]))
    check(names.get(fname) == hashlib.sha256(imgs[key][1]).hexdigest(), "%s in %s with the uploaded hash" % (fname, WEB))
check("MyDM.scr" in names, "MyDM.scr installed")
check(reg(OEM, "Manufacturer") == "Example Ltd", "OEM manufacturer")
check(reg(OEM, "Logo") == WEB + r"\oem-logo.bmp", "OEM logo")
check(reg(OEM, "SupportURL") == "https://help.example.com", "OEM support URL")
check(PROBES["policy lock image"]() == WEB + r"\lockscreen.jpg", "machine policy LockScreenImage (gpupdate)")
check(reg(r"SOFTWARE\Policies\Microsoft\Windows\Personalization", "NoChangingLockScreen") == "", "Pro: lock screen not locked (it would stop the tray)")
check("tray sets it" in out, "Pro: the lock screen is left to the tray, and the state says so")
devs = [d for d in api("GET", "/devices?limit=200")["items"] if d.get("device_group_id") == group["id"] and d.get("status") != "retired"]
check(len(devs) == 1, "test device enrolled")
out = sync()
check("Compliant" in out, "second sync compliant")
check("firmware" in out, "boot logo reported as a firmware note")


# ---- 3. as the signed-in user (Winlogon autologon on the VM) ----
def as_user(cmdline):
    log = r"C:\Users\lab\branding-user.log"
    script = ("$a = New-ScheduledTaskAction -Execute cmd.exe -Argument '/c \"%s > \"%s\" 2>&1\"'; "
              "$p = New-ScheduledTaskPrincipal -UserId lab -LogonType Interactive; "
              "Register-ScheduledTask -TaskName MyDMUser -Action $a -Principal $p -Force | Out-Null; "
              "Start-ScheduledTask MyDMUser; Start-Sleep 2; "
              "while ((Get-ScheduledTask MyDMUser).State -eq 'Running') { Start-Sleep 2 }; "
              "Unregister-ScheduledTask MyDMUser -Confirm:$false; Get-Content '%s' -Raw; Remove-Item '%s'"
              % (cmdline, log, log, log))
    return vm(script)


def user_reg(key, name):
    out = as_user('reg query "HKCU\\%s" /v "%s"' % (key, name))
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[0] == name:
            return parts[2].strip()
    return ""


SYSPOL = r"Software\Microsoft\Windows\CurrentVersion\Policies\System"
DESKPOL = r"Software\Policies\Microsoft\Windows\Control Panel\Desktop"
TRAY = r"C:\Users\lab\mdm-agent-branding\mdm-tray.exe"
tunnel.terminate()
vm("Restart-Computer -Force")
time.sleep(90)
for _ in range(40):
    if vm("whoami"):
        break
    time.sleep(10)
time.sleep(45)
check(user_reg(SYSPOL, "Wallpaper") == WEB + r"\wallpaper." + ext(imgs["wall"][1]), "user policy Wallpaper")
check(user_reg(SYSPOL, "WallpaperStyle") == "4", "user policy WallpaperStyle fill")
check(user_reg(DESKPOL, "SCRNSAVE.EXE") == WEB + r"\MyDM.scr", "user policy screensaver")
check(user_reg(DESKPOL, "ScreenSaveTimeOut") == "300", "screensaver after 5 minutes")
check(as_user('"%s" --apply-branding' % TRAY).strip() == "applied", "tray set the user's lock screen")
check(as_user('"%s" --apply-branding' % TRAY).strip() == "unchanged", "and leaves it alone next time")
if a.shots:
    os.makedirs(a.shots, exist_ok=True)
    as_user("powershell -NoProfile -Command (New-Object -ComObject Shell.Application).MinimizeAll()")
    time.sleep(3)
    shot("win-branding-desktop.png")
    # Task Scheduler won't start a .scr itself (0x80070002); cmd does, as Windows would.
    vm("$a = New-ScheduledTaskAction -Execute cmd.exe -Argument '/c %s\\MyDM.scr /s'; "
       "$p = New-ScheduledTaskPrincipal -UserId lab -LogonType Interactive; "
       "Register-ScheduledTask -TaskName MyDMScr -Action $a -Principal $p -Force | Out-Null; Start-ScheduledTask MyDMScr; Start-Sleep 6; "
       "Unregister-ScheduledTask MyDMScr -Confirm:$false" % WEB)
    shot("win-branding-screensaver.png")
    vm("Get-Process | Where-Object { $_.Path -like '*MyDM.scr' } | Stop-Process -Force")
    as_user("rundll32.exe user32.dll,LockWorkStation")
    time.sleep(5)
    shot("win-branding-lockscreen.png")
vm("Stop-Service MyDMAgent -ErrorAction SilentlyContinue")
tunnel = open_tunnel()

# ---- 4. dropped: values and files go back ----
api("POST", "/policies/%s/versions" % pol["id"], {"settings": []})
api("PUT", "/device-groups/%s/policies" % group["id"], {"assignments": [{"policy_id": pol["id"], "version": 2, "priority": 10}]})
print("\n".join(sync().splitlines()[-5:]))
after = {k: f() for k, f in PROBES.items()}
for k in PROBES:
    check(after[k] == before[k], "%s back to %r (is %r)" % (k, before[k], after[k]))
left = vm("Get-ChildItem '%s' -ErrorAction SilentlyContinue | ForEach-Object Name" % WEB)
check(left == "", "branding files removed (left: %r)" % left)
as_user("gpupdate /target:user /force")
check(user_reg(SYSPOL, "Wallpaper") == "", "user wallpaper policy gone")
check(as_user('"%s" --apply-branding' % TRAY).strip() == "restored", "tray put the user's own lock screen back")

vm("Remove-Item -Recurse -Force '%s','C:\\Users\\lab\\mdm-agent-branding' -ErrorAction SilentlyContinue; "
   "Remove-Item -Recurse -Force '%s' -ErrorAction SilentlyContinue; Start-Service MyDMAgent -ErrorAction SilentlyContinue" % (DIR, WEB))
tunnel.terminate()
print("== branding on Windows: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
