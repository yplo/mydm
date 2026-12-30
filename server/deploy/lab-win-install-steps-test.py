# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: what the real Windows agent says about each install, second by second, while two apps
are asked for shortly after each other beside a required one, over a slow line
(docs/design/progress-and-notifications-on-devices.md, "The step of an install").

    python server/deploy/lab-tunnel.py 8081 python server/deploy/lab-win-install-steps-test.py \\
        <vm ip> <builds> <output folder>

<builds> holds mdm-agent.exe, mydm-tray.exe, mydm-credprov.dll and store\\ (ui/mdm-store/build.ps1),
debug builds, because only those take another local pipe. A copy of them runs beside anything the VM
has, as in lab-win-tour.py, enrolled with the shared lab server through a relay in this script that
passes KBPS (default 1000) kilobytes a second. The lab user must be signed in at the desktop. Take a
VM snapshot first and revert it afterwards.

Writes steps.jsonl (the agent's local answer about each second), steps.txt (only the changes) and a
picture of the screen every two seconds. Prints PASS / FAIL lines; its group and policy on the lab
server are deleted at the end.
"""
import base64
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
MAIN = os.environ.get("LAB_MAIN", "F:/Development/mydm")
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
API = os.environ.get("API", "http://127.0.0.1:8080/api/v1")
ADMIN = open(os.environ.get("ADMIN_FILE", os.path.join(MAIN, ".lab", "admin.txt"))).read().strip()
IP, BUILDS, OUT = sys.argv[1:4]
DEVICE = int(os.environ.get("DEVICE", "8081"))
RATE = int(os.environ.get("KBPS", "1000")) * 1000
DIR, PIPE, NAME = r"C:\ProgramData\MDM-steps", "MyDM.Agent.Steps", "mydm.example.org"
UNIX = DIR.replace(chr(92), "/")
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
CSC = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
# Name, megabytes, seconds its installer takes, asked for by a person.
APPS = [("Lab Base", 10, 12, False), ("Lab Editor", 16, 15, True), ("Lab Viewer", 8, 12, True)]
RANK = {"starting": 0, "queued": 0, "downloading": 1, "verifying": 2, "ready": 3, "installing": 4, "finishing": 5}
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(time.strftime("%H:%M:%S ") + ("PASS: " if cond else "FAIL: ") + what, flush=True)
    return cond


def vm(cmd, timeout=120):
    """PowerShell in the VM, through standard input: nothing shows on a command line."""
    r = subprocess.run(["ssh", *OPTS, f"lab@{IP}", "powershell -NoProfile -NonInteractive -Command -"],
                       capture_output=True, timeout=timeout, input=(cmd + "\n").encode())
    return (r.stdout.decode(errors="replace").strip() or r.stderr.decode(errors="replace").strip()).replace("\r", "")


def put(local, name):
    subprocess.run(["scp", "-q", "-r", *OPTS, local, f"lab@{IP}:{UNIX}/{name}"], check=True)


def put_text(name, text):
    code = base64.b64encode(text.encode()).decode()
    vm(f"[IO.File]::WriteAllBytes('{DIR}\\{name}', [Convert]::FromBase64String('{code}'))")


def api(path, body=None, method=None, raw=None):
    req = urllib.request.Request(API + path, method=method or ("POST" if body is not None or raw else "GET"),
                                 data=raw or (json.dumps(body).encode() if body is not None else None),
                                 headers={"Authorization": f"Bearer {ADMIN}", "X-Filename": "lab-slow-installer.exe",
                                          "Content-Type": "application/octet-stream" if raw else "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{path}: {e.code} {e.read().decode(errors='replace')[:400]}") from None


def wait(f, seconds, every=3):
    end = time.time() + seconds
    while time.time() < end:
        v = f()
        if v:
            return v
        time.sleep(every)
    return None


def enrolled():
    """This run's device, while the server counts it as in use."""
    return api(f"/devices?hide_retired=true&device_group_id={group}")["items"] if group else []


class Line:
    """The slow line: all connections together get RATE bytes a second towards the VM."""
    def __init__(self):
        self.lock, self.free = threading.Lock(), time.monotonic()
        self.srv = socket.create_server(("127.0.0.1", 0))
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def pump(self, a, b, slow):
        try:
            while d := a.recv(16384):
                if slow:
                    with self.lock:
                        self.free = max(self.free, time.monotonic()) + len(d) / RATE
                        due = self.free
                    time.sleep(max(0, due - time.monotonic()))
                b.sendall(d)
        except OSError:
            pass
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def run(self):
        while True:
            c, _ = self.srv.accept()
            try:
                u = socket.create_connection(("127.0.0.1", DEVICE), 10)
            except OSError:
                c.close()
                continue
            u.settimeout(None)
            threading.Thread(target=self.pump, args=(c, u, False), daemon=True).start()
            threading.Thread(target=self.pump, args=(u, c, True), daemon=True).start()


ASK = r"""
function Ask([string]$Json) {
  $p = New-Object IO.Pipes.NamedPipeClientStream('.', '%PIPE%', [IO.Pipes.PipeDirection]::InOut)
  try { $p.Connect(5000); $w = New-Object IO.StreamWriter($p); $r = New-Object IO.StreamReader($p); $w.WriteLine($Json); $w.Flush(); $r.ReadLine() }
  catch { '{"client":"no answer"}' } finally { $p.Dispose() }
}
""".replace("%PIPE%", PIPE)
WATCH = ASK + r"""
$out = New-Object IO.StreamWriter('%DIR%\steps.jsonl'); $out.AutoFlush = $true
while (-not (Test-Path '%DIR%\stop')) {
  $t = [DateTime]::UtcNow
  $out.WriteLine('{"t":"' + $t.ToString('HH:mm:ss.f') + '","a":' + (Ask '{"v":1,"op":"store_list","limit":48}') + '}')
  $rest = 1000 - ([DateTime]::UtcNow - $t).TotalMilliseconds
  if ($rest -gt 0) { Start-Sleep -Milliseconds $rest }
}
""".replace("%DIR%", DIR)
FILM = r"""
$env:MDM_AGENT_SOCKET = '\\.\pipe\%PIPE%'; $env:MDM_LANG = 'en'
Add-Type -AssemblyName System.Drawing, System.Windows.Forms
Add-Type 'using System; using System.Runtime.InteropServices; public static class U {
  [DllImport("user32")] public static extern bool SetProcessDPIAware();
  [DllImport("user32")] public static extern bool MoveWindow(IntPtr h, int x, int y, int w, int t, bool p); }'
[void][U]::SetProcessDPIAware()
New-Item -ItemType Directory -Force '%DIR%\film' | Out-Null
Start-Process '%DIR%\mydm-tray.exe'
$s = Start-Process '%DIR%\store\MyDM.Store.exe' '--windowed' -PassThru
for ($i = 0; $i -lt 40 -and $s.MainWindowHandle -eq 0; $i++) { Start-Sleep 1; $s.Refresh() }
[void][U]::MoveWindow($s.MainWindowHandle, 20, 20, 1000, 700, $true); Start-Sleep 5
Set-Content '%DIR%\ready' 1
while (-not (Test-Path '%DIR%\stop')) {
  $b = [Windows.Forms.SystemInformation]::PrimaryMonitorSize
  $m = New-Object Drawing.Bitmap $b.Width, $b.Height; $g = [Drawing.Graphics]::FromImage($m)
  $g.CopyFromScreen(0, 0, 0, 0, $b); $m.Save('%DIR%\film\' + [DateTime]::UtcNow.ToString('HHmmss') + '.png'); $g.Dispose(); $m.Dispose()
  Start-Sleep 2
}
""".replace("%PIPE%", PIPE).replace("%DIR%", DIR)


def ask(req):
    text = vm(f"{ASK}\nAsk '{json.dumps(dict(req, v=1))}'")
    try:
        return json.loads(text.splitlines()[-1])
    except (ValueError, IndexError):
        return {"client": text[-300:]}


def apps_of(answer):
    return (answer.get("store") or {}).get("apps") or []


def listed():
    return {a["name"]: a for a in apps_of(ask({"op": "store_list", "limit": 48}))}


def publish(settings):
    v = api(f"/policies/{policy}/versions", {"settings": settings})
    api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": policy, "version": v["version"], "priority": 10}]}, "PUT")


def package(megabytes):
    """The installer with random bytes behind it: a hash and a size of its own."""
    data = open(EXE, "rb").read()
    blob = api("/content", raw=data + os.urandom(megabytes * 1_000_000 - len(data)))
    return {"sha256": blob["sha256"], "size": blob["size"]}


def value(name, seconds, **more):
    return {"name": name, "format": "exe", "version": "1.0", "display_name": name,
            "install_args": [name, str(seconds)], "mdm": PACKAGES[name], **more}


def said(rows, name):
    """An app's (time, state, phase, whole progress) over the run."""
    return [(r["t"], a["state"], (a.get("progress") or {}).get("phase"), a.get("progress") or {})
            for r in rows for a in apps_of(r["a"]) if a["name"] == name]


def check(rows):
    ok(len(rows) > 40 and not any("client" in r["a"] for r in rows), f"the agent answered each time ({len(rows)} answers)")
    installing = {}
    waited = []
    for name, _, _, asked in APPS:
        s = said(rows, name)
        phases = [p for _, state, p, _ in s if state == "installing"]
        order = [p for i, p in enumerate(phases) if not i or phases[i - 1] != p]
        print(f"  {name}: {' > '.join(str(p) for p in order)}", flush=True)
        ok(s and s[-1][1] == "installed", f"{name} is installed at the end")
        ok("downloading" in order and "installing" in order, f"{name}: both its download and its installation were seen")
        steps = [RANK.get(p, -1) for p in order]
        ok(steps == sorted(steps) and -1 not in steps, f"{name}: its steps never go back, and none is missing")
        if asked:
            bare = [p for _, _, ph, p in s if ph == "queued" and not (p.get("waits") or p.get("waiting_for"))]
            ok(not bare, f"{name}: waiting always has its reason")
        loads = [p for _, _, ph, p in s if ph == "downloading"]
        done = [p["done_bytes"] for p in loads]
        ok(done == sorted(done) and len(set(done)) > 3, f"{name}: its download only grows ({len(set(done))} figures)")
        ok(all(p.get("total_bytes") == PACKAGES[name]["size"] for p in loads), f"{name}: with its whole size")
        ready = [p for _, _, ph, p in s if ph == "ready"]
        if ready:
            waited.append(name)
            # With no other app ahead of it the store says that its installation comes next.
            behind = [(p.get("waiting_for"), o) for t, _, ph, p in s if ph == "ready" for n in PACKAGES if n != name
                      for t2, _, ph2, _ in said(rows, n) if t2 == t and ph2 == "installing" for o in [n]]
            ok(all(w == o for w, o in behind), f"{name}: downloaded, it names the app installing before it ({len(behind)} answers)")
        for t, _, ph, _ in s:
            if ph == "installing":
                installing.setdefault(t, []).append(name)
    ok(all(len(n) == 1 for n in installing.values()), "never two at once are installing")
    ok(waited, f"the gap between download and installation was seen ({', '.join(waited)})")


def pull(rows_file):
    """Fetches what the VM wrote and writes the changes only, to read."""
    subprocess.run(["scp", "-q", "-r", *OPTS, f"lab@{IP}:{UNIX}/steps.jsonl", f"lab@{IP}:{UNIX}/film", f"lab@{IP}:{UNIX}/run.log", OUT], check=True)
    rows = [json.loads(x) for x in open(rows_file, encoding="utf-8-sig") if x.strip()]
    last = {}
    with open(os.path.join(OUT, "steps.txt"), "w", encoding="utf-8") as f:
        for r in rows:
            for a in apps_of(r["a"]):
                p = a.get("progress") or {}
                key = (a["state"], p.get("phase"), p.get("waiting_for"), p.get("waits"))
                if last.get(a["name"]) != key:
                    last[a["name"]] = key
                    f.write(f"{r['t']}  {a['name']:<12} {a['state']:<11} {json.dumps(p)}\n")
    return rows


def run():
    global agent
    ui = {"type": "mdm.agent_ui@1", "value": {"show_settings": "full", "show_app_store": True}}
    offers = [{"type": "desktop.store_app@1", "id": n.lower().replace(" ", "-"), "value": value(n, secs, publisher="MyDM Lab", category="Lab")}
              for n, _, secs, asked in APPS if asked]
    needs = [{"type": "desktop.applications@1", "id": n.lower().replace(" ", "-"), "value": value(n, secs, action="install")}
             for n, _, secs, asked in APPS if not asked]
    publish([ui] + offers)
    vm(f"Stop-Process -Name mydm-tray,mdm-tray,MyDM.Store -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force '{DIR}' | Out-Null; "
       f"icacls '{DIR}' /grant 'lab:(OI)(CI)M' | Out-Null; Add-Content C:\\Windows\\System32\\drivers\\etc\\hosts '127.0.0.1 {NAME}'")
    for f in ("mdm-agent.exe", "mydm-tray.exe", "mydm-credprov.dll", "store"):
        put(os.path.join(BUILDS, f), f)
    put_text("watch.ps1", WATCH)
    put_text("film.ps1", FILM)
    put_text("token.txt", api("/enrollment-tokens", {"platform": "windows", "device_group_id": group, "max_uses": 1,
                                                     "description": "install steps"})["token"])
    print("  " + vm(f"& '{DIR}\\mdm-agent.exe' --dir '{DIR}' enroll --server http://{NAME} --token-file '{DIR}\\token.txt' --allow-http 2>&1 | "
                    f"Select-Object -Last 2; Remove-Item -Force '{DIR}\\token.txt'"), flush=True)
    put_text("run.ps1", f"$env:MDM_AGENT_SOCKET = '\\\\.\\pipe\\{PIPE}'; & '{DIR}\\mdm-agent.exe' --dir '{DIR}' run *> '{DIR}\\run.log'")
    agent = subprocess.Popen(["ssh", *OPTS, f"lab@{IP}", f"powershell -NoProfile -ExecutionPolicy Bypass -File {DIR}\\run.ps1"],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not ok(wait(lambda: {"Lab Editor", "Lab Viewer"} <= set(listed()), 240, 5), "the agent offers both apps"):
        return
    for name in ("watch", "film"):
        vm(f"schtasks /Create /F /TN MyDMSteps-{name} /SC ONCE /ST 23:59 /RU lab /IT /TR \"conhost.exe --headless powershell -NoProfile "
           f"-ExecutionPolicy Bypass -File {DIR}\\{name}.ps1\" | Out-Null; schtasks /Run /TN MyDMSteps-{name} | Out-Null")
    ok(wait(lambda: vm(f"Test-Path '{DIR}\\ready'") == "True", 90, 2), "the App Store and the tray are open")
    publish([ui] + needs + offers)
    # As people do it: one app, a look at the list, the next one.
    ids = {n: a["id"] for n, a in listed().items()}
    print("  asked for Lab Editor:", ask({"op": "install_app", "id": ids["Lab Editor"]}), flush=True)
    time.sleep(3)
    print("  asked for Lab Viewer:", ask({"op": "install_app", "id": ids["Lab Viewer"]}), flush=True)
    ask({"op": "sync_now"})
    wait(lambda: all(listed().get(n, {}).get("state") == "installed" for n, *_ in APPS), 420, 5)
    time.sleep(6)
    vm(f"Set-Content '{DIR}\\stop' 1; Start-Sleep 5")
    check(pull(os.path.join(OUT, "steps.jsonl")))


os.makedirs(OUT, exist_ok=True)
EXE = os.path.join(OUT, "lab-slow-installer.exe")
subprocess.run([CSC, "/nologo", "/target:winexe", f"/out:{EXE}", os.path.join(HERE, "lab-slow-installer.cs")], check=True)
group = policy = agent = None
line = Line()
tunnel = subprocess.Popen(["ssh", *OPTS, "-o", "ExitOnForwardFailure=yes", "-N", "-R", f"80:127.0.0.1:{line.port}", f"lab@{IP}"],
                          stdin=subprocess.DEVNULL)
try:
    stamp = time.strftime("%m%d-%H%M%S")
    group = api("/device-groups", {"name": f"Install steps {stamp}"})["id"]
    policy = api("/policies", {"name": f"Install steps {stamp}"})["id"]
    PACKAGES = {n: package(mb) for n, mb, _, _ in APPS}
    run()
finally:
    # While its agent still runs: a group with a device in use can't be deleted.
    try:
        left = enrolled()
        for d in left:
            api(f"/devices/{d['id']}/commands", {"type": "unenroll", "params": {"keep_agent": True}})
        if left and not wait(lambda: ask({"op": "sync_now"}) and not enrolled(), 90, 6):
            print("  the device didn't unenroll", flush=True)
    except (RuntimeError, ValueError, subprocess.TimeoutExpired, OSError) as e:
        print("  the device didn't unenroll:", e, flush=True)
    try:
        vm(f"Set-Content '{DIR}\\stop' 1; Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{DIR}*' }} | "
           "ForEach-Object { Stop-Process -Id $_.ProcessId -Force }")
    except (subprocess.TimeoutExpired, OSError) as e:
        print("  the VM's copies weren't ended:", e, flush=True)
    for p in (agent, tunnel):
        if p:
            p.terminate()
    for thing, path, body, method in ((group, f"/device-groups/{group}/policies", {"assignments": []}, "PUT"),
                                      (policy, f"/policies/{policy}", None, "DELETE"), (group, f"/device-groups/{group}", None, "DELETE")):
        try:
            if thing:
                api(path, body, method)
        except RuntimeError as e:
            print("  left on the lab server:", e, flush=True)
print(f"{passed} passed, {failed} failed", flush=True)
sys.exit(1 if failed else 0)
