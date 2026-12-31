# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: Install all updates in the WinUI 3 App Store (docs/design/store-update-all.md, contract §85) on a
Windows VM with the real agent MSI, against the store lab server (`lab.sh up store`, API 18880, device 18881):

1. the MSI is installed and enrolled through an SSH reverse tunnel; the lab user is signed in on the screen;
2. a policy installs the lab app 1.0.0 by itself, then names 1.1.0 with "People update it" (`when_older: offer`);
3. the agent answers `policy_updates: 1`, the app stays at 1.0.0, and the WinUI 3 store shows Install all updates (1);
4. pressing it (UI Automation in the user's session) installs 1.1.0, and the button goes away.

    python -X utf8 lab-win-store-update-all-test.py <vm ip> <agent msi> <test-packages folder> <lab folder> <shots folder>

Prints PASS / FAIL lines and a total. Turns automatic sign-in off again and removes the lab app, the agent and its
files at the end. Passed by hand on mdm-win11 on 31 Dec 2026 (agent 26.12.31 from main 67e4c95f7).
"""
import base64
import json
import os
import subprocess
import sys
import time
import urllib.request

ip, msi, packages, lab, shots = sys.argv[1:6]
MAIN = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
API, DEV = "http://127.0.0.1:18880", 18881
DIR = r"C:\ProgramData\MDM-sua"
MYDM = r"C:\Program Files\MyDM"
WL = r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
admin = open(os.path.join(lab, "admin.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
SSH = ["ssh", *OPTS, f"lab@{ip}"]
SCP = ["scp", *OPTS]
results = []


def ok(cond, what):
    results.append(bool(cond))
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)
    return cond


def vm(cmd, timeout=600, stdin=None):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout, input=stdin)
    return r.stdout.strip() or r.stderr.strip()


def api(path, body=None, method=None, raw=None):
    data = raw if raw is not None else json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if data is not None else "GET"), data=data,
                                 headers={"Authorization": f"Bearer {admin}",
                                          "Content-Type": "application/octet-stream" if raw is not None else "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{path}: {e.code} {e.read().decode(errors='replace')}") from None


def wait(what, f, seconds=300, every=10):
    end = time.time() + seconds
    while time.time() < end:
        r = f()
        if r:
            return r
        time.sleep(every)
    print(f"  (timed out waiting for {what})", flush=True)
    return None


CALL_PS1 = r"""param([string]$B64)
$req = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($B64))
$c = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'MyDM.Agent', [System.IO.Pipes.PipeDirection]::InOut)
$c.Connect(5000)
$enc = New-Object System.Text.UTF8Encoding($false)
$w = New-Object System.IO.StreamWriter($c, $enc); $w.AutoFlush = $true; $w.NewLine = "`n"
$r = New-Object System.IO.StreamReader($c, $enc)
$w.WriteLine($req)
$r.ReadLine()
$c.Dispose()
"""
SHOT_PS1 = r"""param([string]$Out, [int]$Wait = 8)
Start-Sleep $Wait
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
$bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png)
"""
# Finds a button by its name in the user's session and presses it; writes what happened to $Out.
PRESS_PS1 = r"""param([string]$Name, [string]$Out)
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$root = [Windows.Automation.AutomationElement]::RootElement
$cond = New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::NameProperty, $Name)
$end = (Get-Date).AddSeconds(60); $e = $null
while (-not $e -and (Get-Date) -lt $end) { $e = $root.FindFirst([Windows.Automation.TreeScope]::Descendants, $cond); if (-not $e) { Start-Sleep 1 } }
if (-not $e) { Set-Content $Out 'not found'; exit }
try { $e.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke(); Set-Content $Out 'pressed' }
catch { Set-Content $Out ('failed: ' + $_) }
"""


def local(req):
    b64 = base64.b64encode(json.dumps(dict(req, v=1)).encode()).decode()
    out = vm(f"powershell -NoProfile -ExecutionPolicy Bypass -File {DIR}\\call.ps1 {b64}")
    try:
        return json.loads(out.splitlines()[-1])
    except (ValueError, IndexError):
        return {"error": {"message": out[-300:]}}


def in_session(cmdline, name):
    """Runs a command line in the lab user's session, from a .cmd file in a folder without spaces: a quoted
    path (Program Files) inside schtasks' quoted /TR never starts."""
    put(f"{name}.cmd", "@echo off\r\n" + cmdline + "\r\n")
    vm(f"schtasks /Create /F /TN MyDMSua{name} /SC ONCE /ST 23:59 /RU lab /IT /TR {DIR}\\{name}.cmd | Out-Null; "
       f"schtasks /Run /TN MyDMSua{name} | Out-Null")


def shot(name, wait_s=8):
    out = f"{DIR}\\{name}.png"
    vm(f"Remove-Item -Force '{out}' -ErrorAction SilentlyContinue")
    in_session(f"powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File {DIR}\\shot.ps1 {out} {wait_s}", "Shot")
    if not wait("the picture", lambda: vm(f"Test-Path '{out}'") == "True", wait_s + 60, 3):
        return False
    os.makedirs(shots, exist_ok=True)
    subprocess.run(SCP + [f"lab@{ip}:{out.replace(chr(92), '/')}", os.path.join(shots, name + ".png")])
    return True


def put(name, text):
    vm(f"[IO.File]::WriteAllText('{DIR}\\{name}', [Console]::In.ReadToEnd())", stdin=text)


def lab_app_version():
    return vm("(Get-ItemProperty HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*,"
              "HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* -ErrorAction SilentlyContinue | "
              "Where-Object DisplayName -like 'MyDM Lab Test App*' | Select-Object -First 1).DisplayVersion")


def boot():
    return vm("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')", timeout=30)


def signed_in():
    return vm("(Get-Process explorer -IncludeUserName -ErrorAction SilentlyContinue).UserName").lower().endswith("\\lab")


def sign_in():
    """The lab user on the screen: automatic sign-in for one restart, then off again."""
    if signed_in():
        return True
    password = open(os.path.join(MAIN, ".lab", "win-lab.pass"), encoding="utf-8").read().strip()
    before = boot()
    vm(f"$p = [Console]::In.ReadLine(); Set-ItemProperty '{WL}' AutoAdminLogon '1'; "
       f"Set-ItemProperty '{WL}' DefaultUserName 'lab'; Set-ItemProperty '{WL}' DefaultPassword $p; "
       "Restart-Computer -Force", stdin=password + "\n")
    there = wait("the lab user's desktop", lambda: boot() not in ("", before)
                 and signed_in(),
                 600, 10)
    vm(f"Set-ItemProperty '{WL}' AutoAdminLogon '0'; Remove-ItemProperty '{WL}' DefaultPassword -ErrorAction SilentlyContinue")
    return there


def upload(path, name):
    return api("/content", raw=open(path, "rb").read())


def main():
    vm(f"New-Item -ItemType Directory -Force '{DIR}' | Out-Null")
    put("call.ps1", CALL_PS1)
    put("shot.ps1", SHOT_PS1)
    put("press.ps1", PRESS_PS1)
    subprocess.run(SCP + [msi, f"lab@{ip}:C:/ProgramData/MDM-sua/agent.msi"], check=True)
    code = vm(f"(Start-Process msiexec.exe -ArgumentList '/i','{DIR}\\agent.msi','/qn','/norestart' -Wait -PassThru).ExitCode")
    if not ok(code.strip() in ("0", "3010"), f"the agent MSI installs ({code})"):
        return
    ok(os.path.basename(msi) and vm(f"Test-Path '{MYDM}\\store\\MyDM.Store.exe'") == "True", "the MSI carries the WinUI 3 store")

    # Policy 1: the lab app 1.0.0, installed by the policy.
    pc = {v: open(os.path.join(packages, f"product-code-{v}.txt")).read().strip() for v in ("1.0.0", "1.1.0")}
    blobs = {}
    for v in ("1.0.0", "1.1.0"):
        data = open(os.path.join(packages, f"mydm-lab-app-{v}.msi"), "rb").read()
        blobs[v] = (api("/content", raw=data, method="POST"), len(data))

    def app(v, **more):
        b, size = blobs[v]
        return {"type": "desktop.applications@1", "id": "lab-app", "platforms": ["windows"],
                "value": {"name": "MyDM lab app", "action": "install", "format": "msi", "version": v,
                          "product_code": pc[v], "mdm": {"sha256": b["sha256"], "size": size}, **more}}
    ui = {"type": "mdm.agent_ui@1", "id": "default", "value": {"show_app_store": True, "support_contact": "IT Service Desk"}}
    stamp = int(time.time())
    policy = api("/policies", {"name": f"Install all updates (Windows) {stamp}"})["id"]
    group = api("/device-groups", {"name": f"Install all updates (Windows) {stamp}"})["id"]

    def publish(settings):
        ver = api(f"/policies/{policy}/versions", {"settings": settings})["version"]
        api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": policy, "version": ver, "priority": 10}]}, "PUT")
    publish([ui, app("1.0.0")])

    tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", f"{DEV}:127.0.0.1:{DEV}", SSH[-1]])
    try:
        time.sleep(5)
        token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group, "max_uses": 1})
        put("t.txt", token.get("token") or token.get("secret"))
        out = vm(f"& '{MYDM}\\mydm-agent.exe' enroll --server http://127.0.0.1:{DEV} --allow-http --reenroll --token-file '{DIR}\\t.txt'; "
                 f"Remove-Item '{DIR}\\t.txt'; Restart-Service MyDMAgent")
        if not ok(wait("enrollment", lambda: (api(f"/devices?device_group_id={group}") or {}).get("items"), 120, 5), "enrolled"):
            print(out)
            return
        ok(wait("1.0.0", lambda: lab_app_version() == "1.0.0", 600, 15), "the policy installs the lab app 1.0.0 by itself")

        publish([ui, app("1.1.0", when_older="offer")])
        local({"op": "sync_now"})
        page = wait("policy_updates", lambda: (local({"op": "store_list", "limit": 48}).get("store") or {}).get("policy_updates"), 600, 15)
        ok(page == 1, f"the agent counts one update the policy leaves to the person ({page})")
        ok(lab_app_version() == "1.0.0", "1.0.0 stays until the person asks")

        if not ok(sign_in(), "the lab user is signed in on the screen"):
            return
        time.sleep(30)
        in_session(f'start "" "{MYDM}\\store\\MyDM.Store.exe"', "Open")
        ok(wait("the store", lambda: "MyDM.Store" in vm("(Get-Process MyDM.Store -ErrorAction SilentlyContinue).Name"), 60, 5),
           "the WinUI 3 store opens in the user's session")
        time.sleep(10)
        ok(shot("windows-11-store-install-all-updates"), "picture of the store with the button")
        in_session(f"powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File {DIR}\\press.ps1 \"Install all updates (1)\" {DIR}\\press.txt", "Press")
        said = wait("the press", lambda: vm(f"Get-Content '{DIR}\\press.txt' -ErrorAction SilentlyContinue"), 120, 5)
        ok(said == "pressed", f"pressing Install all updates (1) ({said})")
        ok(wait("1.1.0", lambda: lab_app_version() == "1.1.0", 900, 15), "installs the lab app 1.1.0")
        left = wait("no more updates", lambda: (local({"op": "store_list", "limit": 48}).get("store") or {}).get("policy_updates") == 0, 300, 15)
        ok(left, "and nothing is left to update")
        ok(shot("windows-11-store-install-all-updates-done", 20), "picture after the press")
    finally:
        tunnel.terminate()
        vm(f"Set-ItemProperty '{WL}' AutoAdminLogon '0'; Remove-ItemProperty '{WL}' DefaultPassword -ErrorAction SilentlyContinue")
        # Leave the VM as found: no lab app, no agent, no tasks (the next run checks for an earlier agent).
        print(vm("Get-ItemProperty HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*,"
                 "HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* -ErrorAction SilentlyContinue | "
                 "Where-Object DisplayName -like 'MyDM*' | ForEach-Object { $c = (Start-Process msiexec.exe -ArgumentList "
                 "'/x',$_.PSChildName,'/qn','/norestart' -Wait -PassThru).ExitCode; \"removed $($_.DisplayName): $c\" }; "
                 "Get-ScheduledTask -TaskName 'MyDMSua*' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false; "
                 f"Remove-Item -Recurse -Force '{DIR}' -ErrorAction SilentlyContinue"))
    print(f"== Install all updates on Windows: {sum(results)} of {len(results)} passed")


if __name__ == "__main__":
    main()
    sys.exit(0 if results and all(results) else 1)
