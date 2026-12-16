# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the Visual C++ and .NET runtime templates on a Windows 7 SP1 or 8.1 VM
(docs/design/runtime-templates.md), against the branch test server of `lab.sh up runtimes7` in the
VM mdm-labhost, through the lab shell (lab-win7-shell.py serve, as for lab-win7-test.py).

    python server/deploy/lab-win7-runtimes-test.py <win7 agent exe>

The VM comes from lab-win7-vm.sh (WIN=8.1 for Windows 8.1). Adds the winget and Chocolatey feeds from
their presets and applies the templates "Visual C++ runtime (latest)" and ".NET runtimes (latest)"
(.NET 10, .NET 6 and .NET Framework) to a group, without quarantine. A copy of the Windows 7 agent
(build-win7.ps1), served to the VM from mdm-labhost, enrolls with its own state folder and pipe.
Checks that one round installs Visual C++ 14.44 (the last release for Windows before 10) and the
.NET 6 desktop runtime and reports the Windows 10 releases unsupported; .NET Framework 4.8 is
installed where it is missing (Windows 8.1 has 4.5.1; the Windows 7 VM got 4.8 for WMF 5.1) and,
when its installer asks for a restart, reported pending until the VM restarts, then compliant.
The next round changes nothing, and dropping the policies leaves everything in place. Prints PASS
/ FAIL lines and a total, and removes the agent copy. The VM is deleted after the run, so the
runtimes stay (unless the run is repeated, remove nothing by hand).
"""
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
LAB = os.path.join(ROOT, ".lab-runtimes7")
LABHOST = "192.168.243.10"
API = f"http://{LABHOST}:19590"
DEVICE = f"http://{LABHOST}:19591"
FILES = 19599  # a plain file server in mdm-labhost for the agent copy
DIR = r"C:\ProgramData\MDM-runtimes"
BIN = r"C:\Program Files\MDM-runtimes"
PIPE = r"\\.\pipe\MyDM.Agent.Runtimes"
sys.path.insert(0, HERE)
shell = __import__("lab-win7-shell")

exe = sys.argv[1]
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
HOST = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", f"lab@{LABHOST}"]
passed = failed = 0


def ok(cond, what, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what, flush=True)
    else:
        failed += 1
        print("FAIL:", what, ("| " + str(detail)[:600]) if detail else "", flush=True)
    return bool(cond)


def vm(cmd, timeout=1800):
    return shell.run(cmd, timeout).strip()


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.loads(r.read() or b"null")


def wait(what, check, minutes=10, every=15):
    end = time.time() + minutes * 60
    while time.time() < end:
        try:
            v = check()
        except Exception as e:  # noqa: BLE001 - lab polling
            print("  (", what, ":", e, ")", flush=True)
            v = None
        if v:
            return v
        time.sleep(every)
    print("  (timed out waiting for", what + ")", flush=True)
    return None


def feed(pid):
    p = next(p for p in api("/app-feeds/presets") if p["id"] == pid)
    return next((f for f in api("/app-feeds") if f["name"] == p["name"]), None) \
        or api("/app-feeds", {"name": p["name"], "kind": p["kind"], "url": p["url"], "options": p.get("options") or {}})


UNINSTALL_KEYS = ("'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
                  "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'")


def installed(name):
    out = vm(f"Get-ItemProperty {UNINSTALL_KEYS} -ErrorAction SilentlyContinue | "
             f"Where-Object {{ $_.DisplayName -like '{name}' }} | ForEach-Object {{ $_.DisplayName }}")
    return [line for line in out.splitlines() if line.strip() and not line.startswith("exit=")]


def netfx():
    out = vm("(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full' -ErrorAction SilentlyContinue).Release")
    try:
        return int(out.splitlines()[0])
    except (ValueError, IndexError):
        return 0


def sync():
    pipe = PIPE.replace("\\", "\\\\")
    return vm(f"$env:MDM_AGENT_SOCKET='{pipe}'; & '{BIN}\\mdm-agent.exe' --dir '{DIR}' sync 2>&1 | Out-String")


def runtime_lines(out):
    return [line.strip() for line in out.splitlines() if "desktop.runtime" in line]


def line_of(lines, key):
    return next((line for line in lines if f"[{key}]" in line), "")


# ---- the VM ------------------------------------------------------------------------------------
info = vm("[Environment]::OSVersion.Version.ToString() + ' ps=' + $PSVersionTable.PSVersion.Major")
print("  VM:", info.splitlines()[0], flush=True)
win81 = info.startswith("6.3")
ok(info.startswith("6.1.7601") or win81, "Windows 7 SP1 or 8.1", info)
fx_before = netfx()
print(f"   .NET Framework release before: {fx_before}", flush=True)
ok(not installed("Microsoft Visual C++*Redistributable*"), "the VM has no Visual C++ runtime")

# ---- the templates -----------------------------------------------------------------------------
feed("winget")
feed("chocolatey")
group = api("/device-groups", {"name": time.strftime("runtimes win7 %H%M%S")})
applied = {}
for tid, apps in (("vcredist", None), ("dotnet", ["dotnet-10", "dotnet-6", "dotnet-framework"])):
    body = {"group_id": group["id"], "platforms": ["windows"], "quarantine_days": 0, "min_watch_hours": 0}
    if apps:
        body["apps"] = apps
    applied[tid] = api(f"/app-templates/{tid}/apply", body)
    print(f"   {tid} applied:", json.dumps(applied[tid]["outcomes"]), flush=True)
ok(all(a.get("policy_id") for a in applied.values()), "both templates made their policy")

WANT = {"tpl-vcredist-x64-14.44", "tpl-vcredist-x86-14.44", "tpl-dotnet-desktop-6-x64"}


def runtime_settings():
    found = {}
    for a in applied.values():
        vers = [v["version"] for v in api(f"/policies/{a['policy_id']}")["versions"]]
        if vers:
            pv = api(f"/policies/{a['policy_id']}/versions/{max(vers)}")
            found.update({s.get("id"): s["value"] for s in pv["policy"]["settings"] if s["type"] == "desktop.runtime@1"})
    return found if WANT | {"tpl-dotnet-framework-48", "tpl-dotnet-framework-481"} <= set(found) else None


settings = wait("staging to convert the runtimes", runtime_settings, minutes=120, every=30)
if not ok(settings, f"the policies carry the runtimes: {sorted(settings or {})}"):
    raise SystemExit(1)
for sid, v in sorted(settings.items()):
    print(f"   {sid}: {v['runtime']} {v['arch']} {v.get('version')} os={json.dumps(v.get('os'))}", flush=True)

# ---- the agent copy ----------------------------------------------------------------------------
subprocess.run(HOST + [f"mkdir -p /tmp/rt-files && cd /tmp/rt-files && (nohup python3 -m http.server {FILES} >/dev/null 2>&1 &)"], check=True)
subprocess.run(["scp", "-q", *HOST[1:-1], exe, f"lab@{LABHOST}:/tmp/rt-files/mdm-agent.exe"], check=True)
try:
    out = vm(f"New-Item -ItemType Directory -Force '{DIR}','{BIN}' | Out-Null; "
             f"(New-Object Net.WebClient).DownloadFile('http://{LABHOST}:{FILES}/mdm-agent.exe', '{BIN}\\mdm-agent.exe'); "
             f"(Get-Item '{BIN}\\mdm-agent.exe').Length")
    print("   agent copy:", out.splitlines()[0], flush=True)
    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group["id"]})["token"]
    # The token goes through a file the run deletes, never on a command line of the agent.
    out = vm(f"Set-Content -LiteralPath '{DIR}\\t.txt' -Value '{token}' -NoNewline; "
             f"& '{BIN}\\mdm-agent.exe' --dir '{DIR}' enroll --server {DEVICE} --token-file '{DIR}\\t.txt' --allow-http 2>&1 | Select-Object -Last 2 | Out-String; "
             f"Remove-Item '{DIR}\\t.txt'")
    print("  ", out[-300:].replace("\n", " | "), flush=True)
    dev = next((d["id"] for d in api(f"/devices?device_group_id={group['id']}")["items"]), None)
    if not ok(dev, "the agent copy enrolled"):
        raise SystemExit(1)

    t0 = time.time()
    lines = runtime_lines(sync())
    print("   " + "\n   ".join(lines)[:4000], flush=True)
    print(f"   round took {int(time.time() - t0)} s", flush=True)
    vc = installed("Microsoft Visual C++*Redistributable*")
    ok(any("x64" in n for n in vc) and any("x86" in n for n in vc) and all("14.44" in n or "2015-2022" in n for n in vc),
       f"Visual C++ 14.44 for x64 and x86 is installed: {vc}")
    ok("Compliant" in line_of(lines, "tpl-vcredist-x64-14.44") and "nsupported" in line_of(lines, "tpl-vcredist-x64"),
       "14.44 compliant, the newest release unsupported here")
    net6 = installed("Microsoft Windows Desktop Runtime*6.*")
    ok(any("x64" in n for n in net6), f"the .NET 6 desktop runtime is installed: {net6}")
    ok("nsupported" in line_of(lines, "tpl-dotnet-desktop-10-x64"), ".NET 10 is unsupported here")
    ok(not any("ailed" in line for line in lines), "no runtime failed")

    fx_key = "tpl-dotnet-framework-48"  # 4.8.1 is for Windows 10 20H2 to Windows 11 21H2 only
    fx_line = line_of(lines, fx_key)
    ok("nsupported" in line_of(lines, "tpl-dotnet-framework-481"), ".NET Framework 4.8.1 is unsupported here")
    print(f"   .NET Framework: {fx_key}: {fx_line}; release {netfx()}", flush=True)
    if fx_before < 528040:
        ok(("restart" in fx_line or "Compliant" in fx_line or "Applied" in fx_line),
           ".NET Framework 4.8 was installed")
        if "restart" in fx_line:
            again = runtime_lines(sync())
            ok("restart" in line_of(again, fx_key), "before the restart it is not run again, and says so")
            vm("shutdown.exe /r /t 5 /f")
            time.sleep(60)
            ok(wait("the VM after the restart", lambda: "ready" in vm("'ready'", timeout=60), minutes=15, every=20),
               "the VM restarted")
            after = runtime_lines(sync())
            ok("Compliant" in line_of(after, fx_key), f"after the restart it is compliant: {line_of(after, fx_key)}")
        ok(netfx() >= 528040, f".NET Framework release is 4.8 or later: {netfx()}")
    else:
        ok("Compliant" in fx_line, ".NET Framework 4.8 was already there: compliant without an install")

    before = (installed("Microsoft Visual C++*Redistributable*"), installed("Microsoft Windows Desktop Runtime*"))
    lines = runtime_lines(sync())
    ok(lines and not any("pplied" in line or "ailed" in line for line in lines), "the next round changes nothing")
    api(f"/device-groups/{group['id']}/policies", {"assignments": []}, "PUT")
    sync()
    ok((installed("Microsoft Visual C++*Redistributable*"), installed("Microsoft Windows Desktop Runtime*")) == before,
       "dropping the policies leaves the runtimes in place")
finally:
    try:
        vm(f"Get-WmiObject Win32_Process | Where-Object {{ $_.ExecutablePath -like '{BIN}*' }} | ForEach-Object {{ $_.Terminate() }} | Out-Null; "
           f"Remove-Item -Recurse -Force '{DIR}','{BIN}' -ErrorAction SilentlyContinue")
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    subprocess.run(HOST + [f"pkill -f '^python3 -m http.server {FILES}'; rm -rf /tmp/rt-files"], check=False)
    print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
