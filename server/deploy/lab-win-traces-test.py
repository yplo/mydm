# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the way of real apps from a feed to their programs (docs/design/app-provenance-tracing.md, "The chain
in the console"), against the branch test server of lab-appctl-run.sh started with STAGING=1.

    python server/deploy/lab-win-traces-test.py <vm ip> [--record]

Tracks Notepad++, WinMerge and 7-Zip in the winget community feed as demo mode does, adds them to a
policy, and has a second agent copy (this branch's debug build) beside the VM's own install them.
Then it compares what the console's API shows with the VM: feed, policy version, package and the
SHA-256 of every program. `--record` writes the installs to schema/demo/app-traces.json, which demo
mode shows on its sample devices. The test server keeps its records for screenshots until
lab-appctl-run.sh down; the VM is always cleaned up. Refuses to start when the VM has one of the apps already, so it never
removes one it didn't install. Prints PASS / FAIL lines and a total.
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
LAB = os.path.join(ROOT, ".lab-appctl")
OUT = os.path.join(ROOT, "schema", "demo", "app-traces.json")
API = "http://127.0.0.1:18780"
DIR = r"C:\ProgramData\MDM-traces"
BIN = r"C:\Program Files\MDM-traces"
PIPE = r"\\.\pipe\MyDM.Agent.Traces"
APPS = {"Notepad++": "Notepad++.Notepad++", "WinMerge": "WinMerge.WinMerge", "7-Zip": "7zip.7zip"}
UNINSTALL = ("Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
             "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | "
             "Where-Object { $_.DisplayName -match '^(Notepad\\+\\+|WinMerge|7-Zip)' }")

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


def vm(cmd, timeout=600):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip() or r.stderr.strip()


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{path}: {e.code} {e.read().decode(errors='replace')}") from e


def wait(what, check, minutes=5, every=10):
    end = time.time() + minutes * 60
    while time.time() < end:
        v = check()
        if v:
            return v
        time.sleep(every)
    print("  (timed out waiting for", what + ")", flush=True)
    return None


def installed():
    return [x for x in vm(UNINSTALL + " | ForEach-Object { $_.DisplayName }").splitlines() if x.strip()]


def start():
    pipe = PIPE.replace("\\", "\\\\")
    return subprocess.Popen(SSH + [f"$env:MDM_AGENT_SOCKET='{pipe}'; $env:MDM_LOG='info'; "
                                   f'& "{BIN}\\mdm-agent.exe" --dir "{DIR}" run *>> C:/Users/lab/traces-run.log'],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def stop():
    vm(f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{BIN}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}; Start-Sleep 2")


def send_inventory_again():
    stop()
    vm(f"Get-ChildItem '{DIR}\\*.json' | ForEach-Object {{ $t = Get-Content -Raw -LiteralPath $_.FullName; "
       "if ($t -match '\"inventory_at\"') { $t -replace '\"inventory_at\":\\s*\"[^\"]*\"', '\"inventory_at\": null' | "
       "Set-Content -LiteralPath $_.FullName -Encoding ascii -NoNewline } }")
    start()


before = installed()
if before:
    sys.exit(f"the VM already has {before}: remove them by hand first")
tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "18781:127.0.0.1:18781", f"lab@{ip}"])
run_id = str(int(time.time()))
try:
    time.sleep(3)
    vm(f'New-Item -ItemType Directory -Force "{DIR}","{BIN}" | Out-Null')
    subprocess.run(["scp", "-q", *OPTS, os.path.join(TARGET, "debug", "mdm-agent.exe"), f"lab@{ip}:C:/Users/lab/mdm-agent-traces.exe"], check=True)
    vm(f'Copy-Item C:/Users/lab/mdm-agent-traces.exe "{BIN}/mdm-agent.exe" -Force; Remove-Item C:/Users/lab/mdm-agent-traces.exe')

    feed = next((f for f in api("/app-feeds") if f["kind"] == "winget_github"), None) or api(
        "/app-feeds", {"name": "winget community", "kind": "winget_github", "url": "https://github.com/microsoft/winget-pkgs", "visibility": "public"})
    group = api("/device-groups", {"name": f"Office PCs {run_id}"})["id"]
    pol = api("/policies", {"name": f"Office apps {run_id}"})["id"]
    v = api(f"/policies/{pol}/versions", {"settings": [{"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 60}}]})["version"]
    api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": v, "priority": 10}]}, "PUT")

    ids = {}
    known = {s["package_id"]: s["app_id"] for s in api("/app-updates/sources")}
    for name, package in APPS.items():
        ids[name] = known.get(package) or api("/app-updates/sources", {
            "feed_id": feed["id"], "package_id": package, "name": name, "approval": "automatic",
            "quarantine_days": 0, "min_watch_hours": 0})["app_id"]
        api(f"/apps/{ids[name]}/add-to-policy", {"policy_id": pol, "mode": "install", "when_approved": True})

    def in_policy():
        cur = max(api(f"/policies/{pol}")["versions"], key=lambda x: x["version"])["version"]
        have = {(s["value"].get("mdm") or {}).get("app_id") for s in api(f"/policies/{pol}/versions/{cur}")["policy"]["settings"]}
        return cur if set(ids.values()) <= have else None
    version = wait("staging to fetch the packages and the engine to approve them", in_policy, minutes=20)
    ok(version is not None, "the three packages came from the feed and are in the policy")
    if version is None:
        raise RuntimeError("no packages")
    api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": version, "priority": 10}]}, "PUT")

    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group})["token"]
    subprocess.run(SSH + [f'$t = [Console]::In.ReadLine(); Set-Content -LiteralPath "{DIR}/t.txt" -Value $t -NoNewline; '
                          f'& "{BIN}\\mdm-agent.exe" --dir "{DIR}" enroll --server http://127.0.0.1:18781 --token-file "{DIR}/t.txt" --allow-http 2>&1 | Select-Object -Last 2; '
                          f'Remove-Item "{DIR}/t.txt"'], input=token + "\n", text=True, timeout=300)
    dev = next(d["id"] for d in api(f"/devices?device_group_id={group}")["items"])
    start()
    ok(wait("the installs", lambda: len(installed()) >= 3, minutes=10) is not None, "the agent installs all three")
    time.sleep(70)  # the round that installed them ends and the next one sees them
    send_inventory_again()

    def chains():
        got = {c["app"]["name"]: c for c in api(f"/devices/{dev}/app-provenance")["items"] if c.get("app") and c["traced"] and c["trace"].get("programs")}
        return got if set(APPS) <= set(got) else None
    got = wait("the traces", chains, minutes=8) or {}
    states = {s["id"]: s for s in api(f"/devices/{dev}/reports")[0]["settings"]}
    ok(all(s["state"] == "compliant" for s in states.values()), "every setting is compliant: " + json.dumps([s for s in states.values() if s["state"] != "compliant"]))
    record = []
    for name, package in APPS.items():
        c = got.get(name)
        ok(c is not None, f"{name}: the device reports its trace")
        if not c:
            continue
        t = c["trace"]
        print("  " + json.dumps(t), flush=True)
        ok(bool(c["feed"]) and c["feed"]["package_id"] == package and c["feed"]["approved_at"], f"{name}: the feed and its approval")
        ok(bool(c["policy"]) and c["policy"]["id"] == pol and c["policy"]["version"] == version, f"{name}: the policy version that installed it")
        ok(bool(c["package"]) and c["package"]["sha256"] == t["installer"]["sha256"], f"{name}: the installer in the content store")
        same = []
        for p in t["programs"]:
            path = p["path"].replace("'", "''")
            same.append(vm(f"(Get-FileHash -Algorithm SHA256 -LiteralPath '{path}').Hash").lower() == p.get("sha256"))
        ok(bool(same) and all(same), f"{name}: Windows computes the same hash for all {len(same)} programs")
        record.append({"name": name, "package_sha256": t["installer"]["sha256"],
                       "trace": {k: x for k, x in t.items() if k not in ("app_id", "policy", "by", "installed_at")}})
    if "--record" in sys.argv and not failed:
        text = json.dumps({"apps": record}, indent=2, ensure_ascii=False) + "\n"
        host = vm("$env:COMPUTERNAME").lower()
        if "\\\\users\\\\" in text.lower() or host in text.lower():
            ok(False, "nothing of the lab VM is in the recording")
        else:
            with open(OUT, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            print("  recorded:", OUT, flush=True)
finally:
    try:
        print(vm("Get-Content C:/Users/lab/traces-run.log -ErrorAction SilentlyContinue | Select-String -Pattern 'provenance|trace|WARN|ERROR|panick' | Select-Object -Last 40 | Out-String"), flush=True)
        stop()
        vm(UNINSTALL + " | ForEach-Object { if ($_.PSChildName -like '{*}') { Start-Process msiexec.exe -ArgumentList '/x', $_.PSChildName, '/qn', '/norestart' -Wait } "
           "else { $u = $_.QuietUninstallString; if (-not $u) { $u = $_.UninstallString + ' /S' }; Start-Process cmd.exe -ArgumentList '/c', ('\"' + $u + '\"') -Wait } }")
        time.sleep(10)
        print("  left on the VM after cleanup:", installed() or "nothing", flush=True)
        vm(f'Remove-Item -Recurse -Force "{DIR}","{BIN}","C:/Users/lab/traces-run.log" -ErrorAction SilentlyContinue')
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed")
