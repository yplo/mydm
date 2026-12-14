# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: a Windows app that needs a runtime, on a machine without it (docs/design/app-dependencies.md),
against the branch test server of `lab.sh up appdeps`.

    python server/deploy/lab-win-appdeps-test.py <vm ip>

Adds the Chocolatey and winget feeds from their presets and tracks KeePassXC from Chocolatey, whose
package needs `vcredist140`. MyDM tracks the runtime by itself, from winget (Chocolatey's runtime
package runs scripts MyDM can't convert), and one approval with what it needs approves both; **Add to policy** puts the app with the runtime as a component into a policy. A
second agent copy (this branch's debug build, with its own state folder and pipe) enrolls through an
SSH reverse tunnel to 127.0.0.1:19161. Checks that the VM has no Visual C++ runtime before, that the
policy carries the runtime as a component, that one round installs the runtime and then the app, that
the app's command-line tool (which needs the runtime) runs, that the next round is compliant, and that
dropping the setting removes the app but keeps the runtime. Prints PASS / FAIL lines and a total, and
always uninstalls the app and the runtime and removes the agent copy.
"""
import json
import os
import subprocess
import sys
import time
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
LAB = os.path.join(ROOT, ".lab-appdeps")
API = "http://127.0.0.1:19160"
DIR = r"C:\ProgramData\MDM-appdeps"
BIN = r"C:\Program Files\MDM-appdeps"
PIPE = r"\\.\pipe\MyDM.Agent.AppDeps"
APP = "keepassxc"
CLI = r"C:\Program Files\KeePassXC\keepassxc-cli.exe"
VCRT = "Microsoft Visual C++*Redistributable (x64)*"

ip = sys.argv[1]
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


def vm(cmd, timeout=1200):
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


def installed(name):
    return vm("Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
              "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | "
              f"Where-Object DisplayName -like '{name}' | ForEach-Object {{ $_.DisplayName }}")


def sync():
    pipe = PIPE.replace("\\", "\\\\")
    return vm(f"$env:MDM_AGENT_SOCKET='{pipe}'; & '{BIN}\\mdm-agent.exe' --dir '{DIR}' sync 2>&1 | Out-String")


def feed(pid):
    p = next(p for p in api("/app-feeds/presets") if p["id"] == pid)
    return next((f for f in api("/app-feeds") if f["name"] == p["name"]), None) \
        or api("/app-feeds", {"name": p["name"], "kind": p["kind"], "url": p["url"], "options": p.get("options") or {}})


def uninstall(name):
    vm("Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
       "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | "
       f"Where-Object DisplayName -like '{name}' | ForEach-Object {{ "
       "if ($_.QuietUninstallString) { cmd.exe /c $_.QuietUninstallString } "
       "elseif ($_.PSChildName -like '{*') { Start-Process msiexec.exe -ArgumentList '/x', $_.PSChildName, '/qn', '/norestart' -Wait } }")


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "19161:127.0.0.1:19161", f"lab@{ip}"])
try:
    time.sleep(3)
    ok(not installed(VCRT), "the VM has no Visual C++ runtime")
    ok(not installed("KeePassXC*"), "nor KeePassXC")

    choco, winget = feed("chocolatey"), feed("winget")
    sid = next((s["id"] for s in api("/app-updates/sources") if s["feed_id"] == choco["id"] and s["package_id"] == APP), None) \
        or api("/app-updates/sources", {"feed_id": choco["id"], "package_id": APP, "name": "KeePassXC", "approval": "manual"})["id"]
    v = wait("the converted version", lambda: next(
        (v for v in api(f"/app-updates/sources/{sid}")["versions"] if v.get("setting")), None), minutes=30)
    if not ok(v, f"staging converted {APP}"):
        raise SystemExit
    print(f"   {APP} {v['version']} ({v['status']})", flush=True)

    def need():
        d = api(f"/app-updates/sources/{sid}/dependencies")
        row = next((x for x in d["versions"] if x["version"] == v["version"]), None)
        return next((n for n in (row or {}).get("needs", []) if n["package_id"].lower() == "vcredist140"), None)
    n = need()
    print("   its need:", json.dumps(n), flush=True)
    ok(n is not None and n.get("source_id"), "it needs vcredist140, and MyDM tracks it by itself")
    rt = next(s for s in api("/app-updates/sources") if s["id"] == n["source_id"])
    ok(rt["feed_id"] == winget["id"], f"from winget: {rt['package_id']}")
    r = wait("the runtime's converted version", lambda: next(
        (x for x in api(f"/app-updates/sources/{rt['id']}")["versions"] if x.get("setting")), None), minutes=60)
    if not ok(r, "staging converted the runtime"):
        raise SystemExit
    if v["status"] != "approved":
        ok(need()["state"] == "waiting", "the need waits for its approval")
        a = api(f"/app-updates/sources/{sid}/versions/{urllib.parse.quote(v['version'])}/approve",
                {"reason": "lab run", "with_dependencies": True})
        print("   approved:", json.dumps(a)[:400], flush=True)
    ok(wait("ready", lambda: need()["state"] == "ready", minutes=3), "one approval with what it needs approves the runtime too")

    group = next((g for g in api("/device-groups") if g["name"] == "appdeps windows"), None) or api("/device-groups", {"name": "appdeps windows"})
    pol = next((p for p in api("/policies") if p["name"] == "appdeps windows"), None) or api("/policies", {"name": "appdeps windows"})
    v = next(x for x in api(f"/app-updates/sources/{sid}")["versions"] if x["version"] == v["version"])

    def publish(settings):
        nv = api(f"/policies/{pol['id']}/versions", {"settings": settings})
        api(f"/device-groups/{group['id']}/policies",
            {"assignments": [{"policy_id": pol["id"], "version": nv["version"], "priority": 10}]}, "PUT")
        return api(f"/policies/{pol['id']}/versions/{nv['version']}")

    base = [{"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 60}}]
    publish(base)
    # As an admin does: Add to policy, which brings what the app needs.
    added = api(f"/app-updates/sources/{sid}/add-to-policy", {"policy_id": pol["id"], "mode": "install", "setting_id": "keepassxc"})
    api(f"/device-groups/{group['id']}/policies",
        {"assignments": [{"policy_id": pol["id"], "version": added["version"], "priority": 10}]}, "PUT")
    pv = api(f"/policies/{pol['id']}/versions/{added['version']}")
    sent = next(s for s in pv["policy"]["settings"] if s["type"] == "desktop.applications@1")["value"]
    comps = sent.get("mdm", {}).get("components") or sent.get("components") or []
    print("   components in the policy:", json.dumps(comps)[:500], flush=True)
    ok(len(comps) == 1, "the signed policy carries the runtime as a component")
    # Uninstalled when dropped, so the last check can see that the runtime stays.
    sent["uninstall_on_removal"] = True
    publish([x if x["type"] != "desktop.applications@1" else dict(x, value=sent) for x in pv["policy"]["settings"]])

    vm(f'New-Item -ItemType Directory -Force "{DIR}","{BIN}" | Out-Null')
    scp(os.path.join(TARGET, "debug", "mdm-agent.exe"), f"lab@{ip}:C:/Users/lab/mdm-agent-appdeps.exe")
    vm(f'Copy-Item C:/Users/lab/mdm-agent-appdeps.exe "{BIN}/mdm-agent.exe" -Force; Remove-Item C:/Users/lab/mdm-agent-appdeps.exe')
    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group["id"]})["token"]
    out = subprocess.run(SSH + [f'$t = [Console]::In.ReadLine(); Set-Content -LiteralPath "{DIR}/t.txt" -Value $t -NoNewline; '
                                f'& "{BIN}\\mdm-agent.exe" --dir "{DIR}" enroll --server http://127.0.0.1:19161 --token-file "{DIR}/t.txt" --allow-http 2>&1 | Select-Object -Last 2; '
                                f'Remove-Item "{DIR}/t.txt"'], input=token + "\n", capture_output=True, text=True, timeout=300)
    print("  ", out.stdout.strip()[-300:], flush=True)
    dev = next((d["id"] for d in api(f"/devices?device_group_id={group['id']}")["items"]), None)
    if not ok(dev, "the second agent enrolled"):
        raise SystemExit

    t0 = time.time()
    out = sync()
    print("  ", "\n   ".join(line for line in out.splitlines() if "applications" in line or "component" in line.lower())[:1500], flush=True)
    print(f"   round took {int(time.time() - t0)} s", flush=True)
    rt_name = installed(VCRT)
    ok(rt_name, f"the runtime is installed: {rt_name}")
    ok(installed("KeePassXC*"), "and KeePassXC")
    first = vm("$a = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' "
               f"-ErrorAction SilentlyContinue | Where-Object {{ $_.DisplayName -like '{VCRT}' -or $_.DisplayName -like 'KeePassXC*' }} | "
               "Sort-Object { [int]$_.InstallDate }, { (Get-Item $_.PSPath).LastWriteTime } | Select-Object -First 1; $a.DisplayName")
    ok("Visual C++" in first, f"the runtime came first ({first})")
    cli = vm(f"& '{CLI}' --version 2>&1 | Out-String")
    ok(cli.startswith("keepassxc-cli 2."), f"keepassxc-cli, which needs the runtime, runs: {cli[:40]}")
    out = sync()
    ok("ompliant" in "".join(line for line in out.splitlines() if "applications" in line), "the next round finds it compliant")

    publish(base)
    sync()
    ok(not installed("KeePassXC*"), "dropping the setting removes KeePassXC")
    ok(installed(VCRT), "and keeps the runtime: other programs may use it")
finally:
    try:
        vm(f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{BIN}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}")
        uninstall("KeePassXC*")
        uninstall(VCRT)
        vm(f'Remove-Item -Recurse -Force "{DIR}","{BIN}" -ErrorAction SilentlyContinue')
        print("  left after cleanup:", installed(VCRT) or "-", installed("KeePassXC*") or "-", flush=True)
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
