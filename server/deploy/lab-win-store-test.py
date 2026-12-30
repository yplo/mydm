# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the full-screen app store on a Windows VM (PLAN.md, "App lifecycle and internal app
store": full-screen store), against the branch test server of lab-store-run.sh, seeded by
lab-store-seed.py.

    python server/deploy/lab-win-store-test.py <vm ip> [--shots]

Runs a second agent copy (this branch's debug build) beside the VM's own, with its own state
directory and local pipe, through an SSH reverse tunnel to 127.0.0.1:18881. Checks over the local
pipe what the store app and the tray's web store ask: a page of the store (only this platform's
offers, categories, search, filters), an icon, installing "Team Notes" (the lab MSI) and seeing it
installed, unapproved apps from the Windows feeds only, a request and the admin's approval seen on
the device, and the tray's store words. With --shots (needs the lab user signed in on the VM's
screen) it opens the WinUI 3 store and the web store in the user's session and copies screenshots
to agent/dist/shots/. Prints PASS / FAIL lines and a total, and always uninstalls the test app and
removes the copy.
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
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
STORE = os.environ.get("STORE_DIR", os.path.join(ROOT, "ui", "mdm-store", "dist", "x64"))  # ui/mdm-store/build.ps1
LAB = os.path.join(ROOT, ".lab-store")
SHOTS = os.path.join(ROOT, "agent", "dist", "shots")
API = "http://127.0.0.1:18880"
DIR = r"C:\ProgramData\MDM-store"
PIPE = "MyDM.Agent.Store"
# The full pipe name with every backslash doubled: one level is lost on the way through ssh.
SAFE = (chr(92) * 2 + "." + chr(92) + "pipe" + chr(92) + PIPE).replace(chr(92), chr(92) * 2)

ip = sys.argv[1]
shots = "--shots" in sys.argv
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
seed = json.load(open(os.path.join(LAB, "seed.json")))
NAMES = seed["names"]  # real apps, or made-up ones after a seed with NO_DOWNLOADS=1
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", f"lab@{ip}"]
SCP = ["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def vm(cmd, timeout=600):
    r = subprocess.run(SSH + ["-o", "LogLevel=ERROR", cmd], capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip() or r.stderr.strip()


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        t = r.read()
        return json.loads(t) if t else None


def local(req):
    """One agent_local@1 request over the copy's pipe, as the store app sends it."""
    req = dict(req, v=1)
    b64 = base64.b64encode(json.dumps(req).encode()).decode()
    out = vm(f"powershell -NoProfile -ExecutionPolicy Bypass -File {DIR}\\call.ps1 {b64}")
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


CALL_PS1 = r"""param([string]$B64)
$req = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($B64))
$c = New-Object System.IO.Pipes.NamedPipeClientStream('.', '%PIPE%', [System.IO.Pipes.PipeDirection]::InOut)
$c.Connect(5000)
$enc = New-Object System.Text.UTF8Encoding($false)
$w = New-Object System.IO.StreamWriter($c, $enc); $w.AutoFlush = $true; $w.NewLine = "`n"
$r = New-Object System.IO.StreamReader($c, $enc)
$w.WriteLine($req)
$r.ReadLine()
$c.Dispose()
""".replace("%PIPE%", PIPE)

# Screenshot of the user's whole screen, run in their session by a scheduled task.
SHOT_PS1 = r"""param([string]$Out, [int]$Wait = 8)
Start-Sleep $Wait
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
$bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png)
"""

# Waits for an open menu in the user's session, writes its entries down and takes the picture. It
# runs before the menu opens: a menu closes when another window comes to the front.
MENU_PS1 = r"""param([string]$Out)
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices; using System.Text;
public static class Menu {
  [DllImport("user32", CharSet = CharSet.Unicode)] static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string cls, string title);
  [DllImport("user32")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32")] static extern IntPtr SendMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
  [DllImport("user32")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32")] static extern int GetMenuItemCount(IntPtr m);
  [DllImport("user32", CharSet = CharSet.Unicode)] static extern int GetMenuString(IntPtr m, uint i, StringBuilder s, int max, uint flags);
  public static uint Pid;
  public static List<string> Read() {
    IntPtr h = IntPtr.Zero;
    while ((h = FindWindowEx(IntPtr.Zero, h, "#32768", null)) != IntPtr.Zero) {
      if (!IsWindowVisible(h)) continue;
      IntPtr menu = SendMessage(h, 0x01E1, IntPtr.Zero, IntPtr.Zero); // MN_GETHMENU
      int n = GetMenuItemCount(menu); if (n < 1) continue;
      GetWindowThreadProcessId(h, out Pid);
      var items = new List<string>();
      for (uint i = 0; i < n; i++) { var s = new StringBuilder(300); GetMenuString(menu, i, s, 300, 0x400); if (s.Length > 0) items.Add(s.ToString()); }
      return items;
    }
    return null;
  }
}
'@
$end = (Get-Date).AddSeconds(60)
while (-not ($items = [Menu]::Read()) -and (Get-Date) -lt $end) { Start-Sleep -Milliseconds 300 }
Start-Sleep 1
$items = [Menu]::Read()
$b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
$bmp.Save("$Out.png", [System.Drawing.Imaging.ImageFormat]::Png)
$path = if ($items) { (Get-Process -Id ([Menu]::Pid)).Path }
[IO.File]::WriteAllText("$Out.json", (ConvertTo-Json @{ items = @($items); program = $path }))
"""


def in_session(cmdline, name):
    """Run a command line in the signed-in user's session (scheduled task, interactive only)."""
    vm(f"schtasks /Create /F /TN MyDMStore{name} /SC ONCE /ST 23:59 /RU lab /IT /TR \"{cmdline}\" | Out-Null; "
       f"schtasks /Run /TN MyDMStore{name} | Out-Null")


def shot(name, wait=8):
    out = f"{DIR}\\{name}.png"
    vm(f"Remove-Item -Force '{out}' -ErrorAction SilentlyContinue")
    in_session(f"powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File {DIR}\\shot.ps1 {out} {wait}", "Shot")
    if not wait_for(lambda: vm(f"Test-Path '{out}'") == "True", wait + 30):
        return False
    os.makedirs(SHOTS, exist_ok=True)
    subprocess.run(SCP + [f"lab@{ip}:{out.replace(chr(92), '/')}", os.path.join(SHOTS, name + ".png")])
    return os.path.exists(os.path.join(SHOTS, name + ".png"))


def wait_for(f, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if f():
            return True
        time.sleep(2)
    return False


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "18881:127.0.0.1:18881", f"lab@{ip}"])
runner = None
A = rf'& "{DIR}\mdm-agent.exe" --dir "{DIR}"'
try:
    time.sleep(3)
    vm(f"New-Item -ItemType Directory -Force '{DIR}' | Out-Null")
    for f in ("mdm-agent.exe", "mdm-tray.exe"):
        subprocess.run(SCP + [os.path.join(TARGET, "debug", f), f"lab@{ip}:{DIR.replace(chr(92), '/')}/{f}"], check=True)
    for name, body in (("call.ps1", CALL_PS1), ("shot.ps1", SHOT_PS1), ("menu.ps1", MENU_PS1)):
        p = os.path.join(LAB, name)
        open(p, "w", newline="\r\n").write(body)
        subprocess.run(SCP + [p, f"lab@{ip}:{DIR.replace(chr(92), '/')}/{name}"], check=True)
    if STORE:
        subprocess.run(SCP + ["-r", STORE, f"lab@{ip}:{DIR.replace(chr(92), '/')}/store"], check=True)

    vm(f"{A} enroll --server http://127.0.0.1:18881 --token {seed['tokens']['windows']} --allow-http 2>&1 | Out-Null")
    runner = subprocess.Popen(SSH + [f"$env:MDM_AGENT_SOCKET='{SAFE}'; {A} run *> C:/Users/lab/store-run.log"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    page = wait("the first round", lambda: (lambda r: r.get("store") if r.get("store", {}).get("total") else None)(
        local({"op": "store_list", "limit": 48})), minutes=3, every=5)
    if page is None:
        print("  answer:", json.dumps(local({"op": "store_list", "limit": 48}))[:600], flush=True)
    ok(page is not None, "the store answers over the local pipe")
    page = page or {"apps": [], "categories": [], "counts": {}}
    names = [a["name"] for a in page["apps"]]
    ok(names == sorted(NAMES.values(), key=str.lower),
       f"five Windows offers in name order, no Linux ones ({names})")
    ok([c["name"] for c in page["categories"]] == ["Business", "Development", "Media", "Productivity", "Utilities"],
       "categories listed")
    ok(page.get("unapproved_allowed") is True, "the policy allows listing unapproved apps")
    ok(all(a.get("has_icon") for a in page["apps"]), "every offer has an icon from the catalogue")
    r = local({"op": "store_list", "query": NAMES["archiver"]})["store"]
    ok([a["name"] for a in r["apps"]] == [NAMES["archiver"]], f"search finds {NAMES['archiver']}")
    r = local({"op": "store_list", "category": "media"})["store"]
    ok([a["name"] for a in r["apps"]] == [NAMES["media"]] and r["counts"]["all"] == 1, "category filter")
    ic = wait("the icons", lambda: local({"op": "store_icon", "id": "teamnotes-windows"}).get("icon"), minutes=2, every=5)
    ok(ic is not None and base64.b64decode(ic["data"])[:4] == b"\x89PNG", "the icon comes from the content cache")

    if shots and STORE:
        env = f"set MDM_AGENT_SOCKET={SAFE}&& "
        cmd = f"{DIR}\\open-store.cmd"
        vm(f"Set-Content -Encoding ascii '{cmd}' '@echo off','set MDM_AGENT_SOCKET={SAFE}','start \"\" \"{DIR}\\store\\MyDM.Store.exe\" %*'")
        in_session(cmd, "Open")
        ok(shot("windows-11-store"), "screenshot: the WinUI 3 store")
        vm("Stop-Process -Name MyDM.Store -Force -ErrorAction SilentlyContinue")
        # With MDM_AGENT_SOCKET the store skips its check that the agent service serves the pipe. Open
        # it once more as people do: on the installed agent's own pipe, without elevation.
        if "MyDM.Agent" in vm("[IO.Directory]::GetFiles('//./pipe/') | Where-Object { $_ -like '*MyDM.Agent' }"):
            log = "C:/Users/lab/AppData/Local/Temp/mydm-store.log"
            vm(f"Remove-Item -Force {log} -ErrorAction SilentlyContinue")
            in_session(f"{DIR}\\store\\MyDM.Store.exe", "Own")
            time.sleep(10)
            ok(vm("(Get-Process MyDM.Store -ErrorAction SilentlyContinue).Count") == "1"
               and "agent: un" not in vm(f"Get-Content {log} -ErrorAction SilentlyContinue"),
               "without elevation the store reaches the installed agent")
            vm("Stop-Process -Name MyDM.Store -Force -ErrorAction SilentlyContinue")
        else:
            ok(False, "the VM's own agent runs (needed to check the store without elevation)")

    # Install Team Notes from the store; it shows as installed.
    a = local({"op": "install_app", "id": "teamnotes-windows"})
    ok(a.get("install", {}).get("queued") is True, "install_app is queued")
    inst = wait("the install", lambda: (lambda s: s if s and any(a["id"].startswith("teamnotes") and a["state"] == "installed" for a in s["apps"]) else None)(
        local({"op": "store_list", "query": "team notes"}).get("store")), minutes=6, every=10)
    ok(inst is not None, "Team Notes is installed and shown as installed")
    r = local({"op": "store_list", "filter": "installed"})["store"]
    ok(r["total"] == 1 and r["counts"]["available"] == 4, "filters: 1 installed, 4 available")
    if shots and STORE:
        in_session(f"{DIR}\\open-store.cmd --filter installed", "Open")
        ok(shot("windows-11-store-installed"), "screenshot: the Installed filter")
        vm("Stop-Process -Name MyDM.Store -Force -ErrorAction SilentlyContinue")

    # Unapproved apps: only the Windows feed, request, approval.
    c = local({"op": "store_catalog", "query": "", "limit": 50}).get("catalog") or {"items": []}
    srcs = {i.get("source") for i in c["items"]}
    ok(len(srcs) == 1 and all(str(x).startswith("Chocolatey") for x in srcs), f"unapproved apps come from the Windows feed only ({srcs})")
    putty = next((i for i in c["items"] if i["package_id"] == "putty"), None)
    if shots and STORE:
        in_session(f"{DIR}\\open-store.cmd --unapproved", "Open")
        ok(shot("windows-11-store-unapproved"), "screenshot: unapproved apps")
        vm("Stop-Process -Name MyDM.Store -Force -ErrorAction SilentlyContinue")
    r = local({"op": "store_request", "package": {"feed_id": putty["feed_id"], "package_id": "putty"},
               "reason": "SSH to the lab switches"}) if putty else {}
    ok(r.get("store_request", {}).get("state") == "pending", "a request for PuTTY is pending")
    pend = [x for x in api("/store-requests?state=pending") if x["package_id"] == "putty"]
    ok(len(pend) == 1 and pend[0]["reason"] == "SSH to the lab switches", "the request is in the console's queue")
    if pend:
        api(f"/store-requests/{pend[0]['id']}/approve", {"note": "Available next week"})
    c = local({"op": "store_catalog", "query": "putty"}).get("catalog") or {"items": []}
    ok(c["items"] and c["items"][0].get("request", {}).get("state") == "approved", "the device sees the approval")

    words = json.loads(vm(f"& '{DIR}\\mdm-tray.exe' --store-strings") or "{}")
    ok(words.get("App Store") == "App Store" and "Show unapproved apps" in words, "the tray gives the store its words")

    if shots:
        # The tray menu: one Open App Store entry, no apps. The VM's own tray holds the one-tray
        # mutex, so a second one ends at once: stop it (it starts again at the next sign-in).
        vm("Stop-Process -Name mydm-tray, mdm-tray -Force -ErrorAction SilentlyContinue")
        cmd = f"{DIR}\\open-menu.cmd"
        vm(f"Set-Content -Encoding ascii '{cmd}' '@echo off','set MDM_AGENT_SOCKET={SAFE}','start \"\" \"{DIR}\\mdm-tray.exe\" --show-menu'")
        out = f"{DIR}\\windows-tray-store"
        vm(f"Remove-Item -Force '{out}.*' -ErrorAction SilentlyContinue")
        in_session(f"powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File {DIR}\\menu.ps1 {out}", "MenuShot")
        time.sleep(8)
        in_session(cmd, "Menu")
        wait_for(lambda: vm(f"Test-Path '{out}.json'") == "True", 90)
        try:
            menu = json.loads(vm(f"Get-Content -Raw -Encoding UTF8 '{out}.json'"))
        except ValueError:
            menu = {}
        items = [i for i in menu.get("items") or [] if i]
        ok(items and str(menu.get("program")).lower().startswith(DIR.lower()), f"the tray menu is open ({menu.get('program')})")
        ok(sum("App Store" in i for i in items) == 1 and not any(n in i for n in NAMES.values() for i in items),
           f"it has one App Store entry and no apps ({items})")
        os.makedirs(SHOTS, exist_ok=True)
        png = os.path.join(SHOTS, "windows-tray-store.png")
        if os.path.exists(png):
            os.remove(png)
        if items:
            subprocess.run(SCP + [f"lab@{ip}:{out.replace(chr(92), '/')}.png", png])
        ok(os.path.exists(png), "screenshot: the tray menu")
        vm(f"Get-CimInstance Win32_Process -Filter \"Name='mdm-tray.exe'\" | Where-Object {{ $_.ExecutablePath -like '{DIR}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}")
        # Web store (what Linux desktops without an app of their own get; on Windows only with MDM_STORE_WEB): the tray serves it, Edge shows it as an app.
        cmd = f"{DIR}\\open-web.cmd"
        vm(f"Set-Content -Encoding ascii '{cmd}' '@echo off','set MDM_AGENT_SOCKET={SAFE}','set MDM_STORE_WEB=1','start \"\" \"{DIR}\\mdm-tray.exe\" --store'")
        in_session(cmd, "Web")
        ok(shot("windows-11-web-store", wait=12), "screenshot: the web store in an Edge app window")
        vm("Stop-Process -Name msedge -Force -ErrorAction SilentlyContinue")
        vm(f"Get-CimInstance Win32_Process -Filter \"Name='mdm-tray.exe'\" | Where-Object {{ $_.ExecutablePath -like '{DIR}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}")
finally:
    vm(f"Get-ScheduledTask -TaskName 'MyDMStore*' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false")
    vm("Stop-Process -Name MyDM.Store -Force -ErrorAction SilentlyContinue")
    product = open(os.path.join(MAIN, ".lab", "test-packages", "product-code-1.1.0.txt")).read().strip()
    vm(f"Start-Process msiexec -ArgumentList '/x','{product}','/qn' -Wait")
    if runner:
        runner.terminate()
    vm(f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{DIR}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}")
    time.sleep(2)
    vm(f"Remove-Item -Recurse -Force '{DIR}' -ErrorAction SilentlyContinue")
    tunnel.terminate()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
