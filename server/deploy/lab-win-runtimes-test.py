# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the Visual C++ and .NET runtime templates on a Windows VM (docs/design/runtime-templates.md),
against the branch test server of `lab.sh up runtimes`.

    python server/deploy/lab-win-runtimes-test.py <vm ip> [--keep]

Adds the winget feed from its preset and applies the application templates "Visual C++ runtime
(latest)" and ".NET runtimes (latest)" (.NET 10 only) to a group, without quarantine. Staging converts
the winget packages and MyDM puts them into the group's template policy as `desktop.runtime@1`
settings. A second agent copy (this worktree's debug build, with its own state folder and pipe)
enrolls through an SSH reverse tunnel. Checks that the VM has neither runtime before, that one round
installs the ones for this Windows and processor and reports the others (older Windows, Arm64)
unsupported, that `dotnet --list-runtimes` lists the desktop runtime, that the next round changes
nothing, and that dropping the policy leaves the runtimes in place. Prints PASS / FAIL lines and a
total, and always uninstalls the runtimes (the lab VM stays without the Visual C++ runtime) unless
--keep, and removes the agent copy.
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
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
LAB = os.path.join(ROOT, ".lab-runtimes")
API = "http://127.0.0.1:19580"
DEV_PORT = 19581
DIR = r"C:\ProgramData\MDM-runtimes"
BIN = r"C:\Program Files\MDM-runtimes"
PIPE = r"\\.\pipe\MyDM.Agent.Runtimes"
VCRT = "Microsoft Visual C++*Redistributable*"
NET = "Microsoft Windows Desktop Runtime*10.*"
GROUP = time.strftime("runtimes windows %H%M%S")  # a new group per run: the last step drops its policies

ip = sys.argv[1]
keep = "--keep" in sys.argv
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
SSH = ["ssh", *OPTS, "-o", "ServerAliveInterval=15", f"lab@{ip}"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what, flush=True)
    else:
        failed += 1
        print("FAIL:", what, flush=True)
    return bool(cond)


def vm(cmd, timeout=1800):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")
    return r.stdout.strip() or r.stderr.strip()


def scp(src, dst):
    subprocess.run(["scp", "-q", *OPTS, src, dst], check=True)


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


def wait(what, check, minutes=10, every=15):
    end = time.time() + minutes * 60
    while time.time() < end:
        try:
            v = check()
        except Exception as e:  # noqa: BLE001
            print("  (", what, ":", e, ")", flush=True)
            v = None
        if v:
            return v
        time.sleep(every)
    print("  (timed out waiting for", what + ")", flush=True)
    return None


UNINSTALL_KEYS = ("'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
                  "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'")


def installed(name):
    out = vm(f"Get-ItemProperty {UNINSTALL_KEYS} -ErrorAction SilentlyContinue | "
             f"Where-Object DisplayName -like '{name}' | ForEach-Object {{ $_.DisplayName }}")
    return [line for line in out.splitlines() if line.strip()]


def sync():
    pipe = PIPE.replace("\\", "\\\\")
    return vm(f"$env:MDM_AGENT_SOCKET='{pipe}'; & '{BIN}\\mdm-agent.exe' --dir '{DIR}' sync 2>&1 | Out-String")


def feed(pid):
    p = next(p for p in api("/app-feeds/presets") if p["id"] == pid)
    return next((f for f in api("/app-feeds") if f["name"] == p["name"]), None) \
        or api("/app-feeds", {"name": p["name"], "kind": p["kind"], "url": p["url"], "options": p.get("options") or {}})


def uninstall(name):
    # Bundles (the Visual C++ and .NET installers) uninstall quietly through their own exe.
    vm(f"Get-ItemProperty {UNINSTALL_KEYS} -ErrorAction SilentlyContinue | "
       f"Where-Object {{ $_.DisplayName -like '{name}' -and $_.BundleCachePath }} | ForEach-Object {{ "
       "Start-Process -FilePath $_.BundleCachePath -ArgumentList '/uninstall','/quiet','/norestart' -Wait }; "
       f"Get-ItemProperty {UNINSTALL_KEYS} -ErrorAction SilentlyContinue | "
       f"Where-Object {{ $_.DisplayName -like '{name}' -and $_.PSChildName -like '{{*' -and -not $_.SystemComponent }} | ForEach-Object {{ "
       "Start-Process msiexec.exe -ArgumentList '/x', $_.PSChildName, '/qn', '/norestart' -Wait }")


def runtime_lines(out):
    return [line.strip() for line in out.splitlines() if "runtime" in line.lower()]


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", f"{DEV_PORT}:127.0.0.1:{DEV_PORT}", f"lab@{ip}"])
try:
    time.sleep(3)
    build = vm("(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion').CurrentBuild")
    print("   Windows build", build, flush=True)
    ok(not installed(VCRT), "the VM has no Visual C++ runtime")
    ok(not installed(NET), "nor the .NET 10 desktop runtime")

    feed("winget")
    group = next((g for g in api("/device-groups") if g["name"] == GROUP), None) or api("/device-groups", {"name": GROUP})
    applied = {}
    for tid, apps in (("vcredist", None), ("dotnet", ["dotnet-10"])):
        body = {"group_id": group["id"], "platforms": ["windows"], "quarantine_days": 0, "min_watch_hours": 0}
        if apps:
            body["apps"] = apps
        preview = api(f"/app-templates/{tid}/apply", dict(body, dry_run=True))
        print(f"   {tid} preview:", json.dumps(preview["outcomes"]), flush=True)
        applied[tid] = api(f"/app-templates/{tid}/apply", body)
        print(f"   {tid} applied:", json.dumps(applied[tid]["outcomes"]), flush=True)
    ok(all(a.get("policy_id") for a in applied.values()), "both templates made their policy")

    def runtime_settings():
        found = {}
        for a in applied.values():
            vers = [v["version"] for v in api(f"/policies/{a['policy_id']}")["versions"]]
            if not vers:
                continue
            ver = max(vers)
            pv = api(f"/policies/{a['policy_id']}/versions/{ver}")
            for s in pv["policy"]["settings"]:
                if s["type"] == "desktop.runtime@1":
                    found[s.get("id")] = s["value"]
        # 4 Visual C++ (latest and 14.44, x64 and x86) and 3 .NET desktop runtimes (x64, x86, arm64).
        return found if len(found) >= 7 else None
    settings = wait("staging to convert every runtime", runtime_settings, minutes=90, every=30)
    if not ok(settings, f"the policies carry the runtimes: {sorted(settings or {})}"):
        raise SystemExit
    for sid, v in sorted(settings.items()):
        print(f"   {sid}: {v['runtime']} {v['arch']} {v['version']} os={json.dumps(v.get('os'))}", flush=True)

    vm(f'New-Item -ItemType Directory -Force "{DIR}","{BIN}" | Out-Null')
    scp(os.path.join(TARGET, "debug", "mdm-agent.exe"), f"lab@{ip}:C:/Users/lab/mdm-agent-runtimes.exe")
    vm(f'Copy-Item C:/Users/lab/mdm-agent-runtimes.exe "{BIN}/mdm-agent.exe" -Force; Remove-Item C:/Users/lab/mdm-agent-runtimes.exe')
    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group["id"]})["token"]
    out = subprocess.run(SSH + [f'$t = [Console]::In.ReadLine(); Set-Content -LiteralPath "{DIR}/t.txt" -Value $t -NoNewline; '
                                f'& "{BIN}\\mdm-agent.exe" --dir "{DIR}" enroll --server http://127.0.0.1:{DEV_PORT} --token-file "{DIR}/t.txt" --allow-http 2>&1 | Select-Object -Last 2; '
                                f'Remove-Item "{DIR}/t.txt"'], input=token + "\n", capture_output=True, text=True, timeout=300)
    print("  ", out.stdout.strip()[-300:], flush=True)
    dev = next((d["id"] for d in api(f"/devices?device_group_id={group['id']}")["items"]), None)
    if not ok(dev, "the second agent enrolled"):
        raise SystemExit

    t0 = time.time()
    out = sync()
    lines = runtime_lines(out)
    print("   " + "\n   ".join(lines)[:3000], flush=True)
    print(f"   round took {int(time.time() - t0)} s", flush=True)
    vc = installed(VCRT)
    ok(any("x64" in n for n in vc) and any("x86" in n for n in vc), f"both Visual C++ runtimes are installed: {vc}")
    ok(not any("2015-2022" in n for n in vc), "the newest one, not 14.44")
    net = installed(NET)
    # The template gives the x86 .NET runtime to 32-bit PCs only (pc_architectures i686).
    ok(any("x64" in n for n in net) and not any("x86" in n for n in net), f"the x64 .NET 10 desktop runtime is installed: {net}")
    lst = vm("& 'C:\\Program Files\\dotnet\\dotnet.exe' --list-runtimes 2>&1 | Out-String")
    ok("Microsoft.WindowsDesktop.App 10." in lst, f"dotnet --list-runtimes lists the desktop runtime: {lst.splitlines()[-1:] }")
    unsup = [line for line in lines if "unsupported" in line.lower()]
    ok(any("14.44" in line or "older" in line.lower() for line in unsup) or len(unsup) >= 3,
       f"the runtimes for older Windows and Arm64 are unsupported ({len(unsup)} lines)")
    ok(not any("failed" in line.lower() for line in lines), "no runtime failed")

    out = sync()
    lines = runtime_lines(out)
    ok(lines and not any("applied" in line.lower() or "failed" in line.lower() for line in lines)
       and installed(VCRT) == vc, "the next round changes nothing")

    api(f"/device-groups/{group['id']}/policies", {"assignments": []}, "PUT")
    sync()
    ok(installed(VCRT) == vc and installed(NET) == net, "dropping the policies leaves the runtimes in place")
finally:
    try:
        vm(f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{BIN}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}")
        if not keep:
            uninstall(NET)
            uninstall(VCRT)
        vm(f'Remove-Item -Recurse -Force "{DIR}","{BIN}" -ErrorAction SilentlyContinue')
        print("  left after cleanup:", installed(VCRT) or "-", installed(NET) or "-", flush=True)
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
