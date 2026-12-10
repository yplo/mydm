# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: catalog apps approved by install origin on a Windows VM (docs/design/app-provenance-tracing.md,
"As built"), against the branch test server of lab-appctl-run.sh.

    python server/deploy/lab-win-origin-test.py <vm ip>

Runs a second agent copy (this branch's debug build) beside the VM's own, with its own state folder
and pipe, through an SSH reverse tunnel to 127.0.0.1:18781. An empty allow list is enforced (App
Control for Business), then an app is added to the catalog: the server approves it, publishes the
list and moves the policy. The agent installs the app's unsigned MSI and its program runs; the same
program under the same name outside the app's folder is refused. The device's app list names the
feed and the catalog app. A second program the MSI puts outside Program Files runs because the
agent traced the install (allowed by its hash, compared with the hash Windows computes), and is
refused once it is changed. Without the approval the program is refused, approved again it runs.
Prints PASS / FAIL lines and a total, and always removes the policy, the app and its files.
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
LAB = os.path.join(ROOT, ".lab-appctl")
API = "http://127.0.0.1:18780"
DIR = r"C:\ProgramData\MDM-origin"
# App Control ignores folder rules where standard users can write, so the agent copy runs from
# Program Files, as an installed agent does.
BIN = r"C:\Program Files\MDM-origin"
PIPE = r"\\.\pipe\MyDM.Agent.Origin"
TOOL = r"C:\Program Files\MyDMOriginLab\origin-tool.exe"
COPY = r"C:\Users\lab\Downloads\origin-tool.exe"
OUTSIDE = r"C:\ProgramData\MyDMOriginTools\outside.exe"
CHANGED = r"C:\ProgramData\MyDMOriginTools\changed.exe"
POLICY_ID = "{6D79444D-4170-7043-6F6E-74726F6C0001}"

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


def scp(src, dst):
    subprocess.run(["scp", "-q", *OPTS, src, dst], check=True)


def call(path, data=None, method=None, kind="application/json"):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if data is not None else "GET"),
                                 data=data, headers={"Authorization": f"Bearer {admin}", "Content-Type": kind})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


def api(path, body=None, method=None):
    return call(path, json.dumps(body).encode() if body is not None else None, method)


def wait(what, check, minutes=4, every=10):
    end = time.time() + minutes * 60
    while time.time() < end:
        v = check()
        if v:
            return v
        time.sleep(every)
    print("  (timed out waiting for", what + ")", flush=True)
    return None


def run(path):
    return vm(f"try {{ & '{path}' --version 2>&1 | Out-Null; \"rc=$LASTEXITCODE\" }} catch {{ \"err=$($_.Exception.Message)\" }}")


def refused(path):
    return run(path).startswith("err=")


def policy_listed():
    return POLICY_ID.strip("{}").lower() in vm("CiTool.exe -lp -json 2>&1 | Out-String").lower()


def start():
    pipe = PIPE.replace("\\", "\\\\")
    return subprocess.Popen(SSH + [f"$env:MDM_AGENT_SOCKET='{pipe}'; $env:MDM_LOG='info,mdm_agent::app_control=debug'; "
                                   f'& "{BIN}\\mdm-agent.exe" --dir "{DIR}" run *>> C:/Users/lab/origin-run.log'],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def stop():
    vm(f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{BIN}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}; Start-Sleep 2")


def msi():
    """The app's MSI around an unsigned program unique to this run, built in a container."""
    out = os.path.join(LAB, "origin")
    os.makedirs(out, exist_ok=True)
    for name in ("tool.exe", "outside.exe"):
        with open(os.path.join(TARGET, "debug", "mydmctl.exe"), "rb") as f, open(os.path.join(out, name), "wb") as g:
            g.write(f.read() + os.urandom(64))

    def inside(p):
        return "/mnt/" + p[0].lower() + p[2:].replace("\\", "/")
    subprocess.run(["wsl.exe", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--", "podman", "run", "--rm",
                    "-v", inside(out) + ":/out", "-v", inside(HERE) + ":/deploy:ro",
                    "docker.io/library/debian:bookworm-slim", "sh", "/deploy/lab-origin-msi-build.sh"], check=True)
    return os.path.join(out, "origin-tool.msi"), os.path.join(out, "tool.exe")


package, tool = msi()
tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "18781:127.0.0.1:18781", f"lab@{ip}"])
run_id = str(int(time.time()))
try:
    time.sleep(3)
    vm(f'New-Item -ItemType Directory -Force "{DIR}","{BIN}","C:/Users/lab/Downloads" | Out-Null')
    scp(os.path.join(TARGET, "debug", "mdm-agent.exe"), f"lab@{ip}:C:/Users/lab/mdm-agent-origin.exe")
    scp(tool, f"lab@{ip}:C:/Users/lab/Downloads/origin-tool.exe")
    # Copied, not moved: a moved file keeps the user folder's permissions, and App Control then
    # ignores the folder rule for it.
    vm(f'Copy-Item C:/Users/lab/mdm-agent-origin.exe "{BIN}/mdm-agent.exe" -Force; Remove-Item C:/Users/lab/mdm-agent-origin.exe')
    ok(run(COPY) == "rc=0", "the program runs before app control")

    group = api("/device-groups", {"name": f"Origin {run_id}"})["id"]
    pol = api("/policies", {"name": f"Origin {run_id}"})["id"]
    lst = api("/app-lists", {"name": f"Origin {run_id}", "platform": "windows", "kind": "allow"})["id"]
    api(f"/app-lists/{lst}/publish", {})
    base = [{"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 60}},
            {"type": "desktop.app_control@1", "value": {"mode": "enforce", "list_kind": "allow", "lists": [{"id": lst}]}}]

    def assign(settings):
        v = api(f"/policies/{pol}/versions", {"settings": settings})["version"]
        api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": v, "priority": 10}]}, "PUT")

    def assigned():
        return api(f"/device-groups/{group}/policies")["assignments"][0]["version"]
    assign(base)
    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group})["token"]
    subprocess.run(SSH + [f'$t = [Console]::In.ReadLine(); Set-Content -LiteralPath "{DIR}/t.txt" -Value $t -NoNewline; '
                          f'& "{BIN}\\mdm-agent.exe" --dir "{DIR}" enroll --server http://127.0.0.1:18781 --token-file "{DIR}/t.txt" --allow-http 2>&1 | Select-Object -Last 2; '
                          f'Remove-Item "{DIR}/t.txt"'], input=token + "\n", text=True, timeout=300)
    dev = next(d["id"] for d in api(f"/devices?device_group_id={group}")["items"])
    start()
    ok(wait("enforcement", lambda: refused(COPY), minutes=6) is not None, "a program that is not approved is refused")

    # Adding the app approves it and moves the policy.
    feed = next(f for f in api("/app-feeds") if f["kind"] in ("nuget_v2", "winget_github"))
    before = assigned()
    app = api("/app-updates/sources", {"feed_id": feed["id"], "package_id": f"origin-tool-{run_id}", "name": "MyDM Origin Lab", "approval": "manual"})["app_id"]
    a = api(f"/apps/{app}")
    mine = [x for x in a["approved"] if x["list_id"] == lst]
    ok(len(mine) == 1 and mine[0]["published"] and assigned() > before,
       "adding the app approves it on the list and moves the policy")

    up = call("/apps/desktop", open(package, "rb").read(), kind="application/octet-stream")["setting"]
    up["mdm"]["app_id"] = app
    assign(base + [{"type": "desktop.applications@1", "value": up}])
    ok(wait("the install", lambda: vm(f"Test-Path '{TOOL}'") == "True", minutes=6) is not None, "the agent installs the unsigned MSI while the list is enforced")
    ok(wait("the program", lambda: run(TOOL) == "rc=0", minutes=6) is not None, "the installed program runs")
    ok(refused(COPY), "the same program outside the app's folder is refused")

    # Outside Program Files: only what the trace of the install names.
    t = vm(f'Get-Content -Raw "{DIR}/app-traces.json"')
    files = [f for a in json.loads(t).values() for f in a["files"]] if t.startswith("{") else []
    print("  traced:", [f["path"] for f in files], flush=True)
    ok(sorted(f["path"].lower() for f in files) == sorted([TOOL.lower(), OUTSIDE.lower()]), "the trace names the two programs the MSI wrote, and nothing else")
    theirs = vm(f"(Get-AppLockerFileInformation -Path '{OUTSIDE}').Hash.HashDataString").lower().removeprefix("0x")
    ours = next((f["authenticode"] for f in files if f["path"].lower() == OUTSIDE.lower()), "none")
    ok(theirs == ours, "Windows computes the same hash for the traced program")
    ok(wait("the traced program", lambda: run(OUTSIDE) == "rc=0", minutes=4) is not None, "the program outside Program Files runs")
    vm(f"Set-Content C:/ProgramData/MyDMOriginTools/more.txt 'changed' -Encoding ascii; "
       f"cmd.exe /c 'copy /b {OUTSIDE}+C:\\ProgramData\\MyDMOriginTools\\more.txt {CHANGED}'")
    ok(vm(f"Test-Path '{CHANGED}'") == "True" and refused(CHANGED), "changed, it is refused")

    # The chain in the device's app list: the inventory goes out again after a restart.
    stop()
    # Cmdlets only: an enforced App Control policy puts PowerShell into Constrained Language Mode.
    vm(f"Get-ChildItem '{DIR}\\*.json' | ForEach-Object {{ $t = Get-Content -Raw -LiteralPath $_.FullName; "
       "if ($t -match '\"inventory_at\"') { $t -replace '\"inventory_at\":\\s*\"[^\"]*\"', '\"inventory_at\": null' | "
       "Set-Content -LiteralPath $_.FullName -Encoding ascii -NoNewline } }")
    start()

    def listed():
        return next((x for x in api(f"/devices/{dev}/apps") if x["name"] == "MyDM Origin Lab" and x.get("origin")), None)
    row = wait("the app list", listed, minutes=6)
    ok(bool(row) and row["origin"] == "mdm" and row["catalog_app_id"] == app and row["feed_name"] == feed["name"],
       "the device's app list names MyDM, the catalog app and the feed")

    # Removed and approved again.
    api(f"/apps/{app}/approve", method="DELETE")
    ok(wait("the removal", lambda: refused(TOOL) and refused(OUTSIDE), minutes=6) is not None, "without the approval both programs are refused")
    api(f"/apps/{app}/approve", {})
    ok(wait("the approval", lambda: run(TOOL) == "rc=0" and run(OUTSIDE) == "rc=0", minutes=6) is not None, "approved again, both run")

    assign(base[:1])
    ok(wait("the end of enforcement", lambda: not policy_listed(), minutes=6) is not None, "the App Control policy goes with the setting")
finally:
    try:
        print(vm("Get-Content C:/Users/lab/origin-run.log -ErrorAction SilentlyContinue | Select-String -Pattern 'app control|App Control|origin|trace|WARN|ERROR|panick' | Select-Object -Last 40 | Out-String"), flush=True)
        stop()
        vm(f"CiTool.exe --remove-policy '{POLICY_ID}' -json 2>&1 | Out-Null; "
           f"Remove-Item -Force -ErrorAction SilentlyContinue \"$env:windir\\System32\\CodeIntegrity\\CiPolicies\\Active\\{POLICY_ID}.cip\"")
        print("  policy listed after cleanup:", policy_listed(), flush=True)
        vm("Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' | Where-Object DisplayName -eq 'MyDM Origin Lab' | "
           "ForEach-Object { Start-Process msiexec.exe -ArgumentList '/x', $_.PSChildName, '/qn', '/norestart' -Wait }")
        vm(f'Remove-Item -Recurse -Force "{DIR}","{BIN}","{COPY}","C:/ProgramData/MyDMOriginTools","C:/Users/lab/origin-run.log" -ErrorAction SilentlyContinue')
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed")
