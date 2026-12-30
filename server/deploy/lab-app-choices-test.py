# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: what a policy does with older, newer and uninstalled apps (docs/design/app-version-choices.md),
against the branch test server of `lab.sh up app-choices`.

    python server/deploy/lab-app-choices-test.py windows <vm ip> <mdm-agent.exe> <folder of lab-scope-packages-build.sh>
    python server/deploy/lab-app-choices-test.py linux <vm ip> <mdm-agent>

A second agent copy with its own state folder enrolls through an SSH reverse tunnel. Its test app comes in
three versions: an MSI on Windows, a .deb or .rpm made on the Linux VM. Also checks that a policy without a
change gets no new version. Prints PASS / FAIL lines and a total, and cleans up.
"""
import base64
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
KEY = os.path.abspath(os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519"))
API, DEV = "http://127.0.0.1:25940", 25941
osname, ip, agent = sys.argv[1:4]
WIN = osname == "windows"
admin = open(os.path.join(ROOT, ".lab-app-choices", "admin.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
GIT = r"C:\Program Files\Git\usr\bin"
SSH = [GIT + r"\ssh.exe", *OPTS, "-o", "ServerAliveInterval=15", f"lab@{ip}"]
UN = r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
DIR, BIN = (r"C:\ProgramData\MDM-choices", r"C:\Program Files\MDM-choices") if WIN else ("/var/lib/mdm-choices", "/opt/mdm-choices")
packages = tempfile.mkdtemp(prefix="mydm-choices-") if not WIN else sys.argv[4]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what, flush=True)
    return bool(cond)


def vm(cmd, stdin=None, timeout=900):
    r = subprocess.run(SSH + [cmd], input=stdin.encode() if stdin else None, stdin=None if stdin else subprocess.DEVNULL,
                       capture_output=True, timeout=timeout)
    return (r.stdout + r.stderr).decode("utf-8", "replace").replace("\r", "").strip()


def api(path, body=None, method=None, ctype="application/json"):
    """The answer's status and body; a refusal is an answer too."""
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"), data=data,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": ctype})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def get(path, body=None, method=None, ctype="application/json"):
    s, v = api(path, body, method, ctype)
    if s >= 300:
        raise RuntimeError(f"{path}: {s} {v}")
    return v


def as_system(cmd):
    """Windows: a PowerShell command as SYSTEM, like the service."""
    enc = base64.b64encode(f"& {{ {cmd} }} *>&1 | Out-String -Width 400 | Set-Content -Encoding utf8 C:\\Users\\Public\\choices-out.txt".encode("utf-16-le")).decode()
    return vm("Remove-Item C:\\Users\\Public\\choices-out.txt -ErrorAction SilentlyContinue; "
              "Register-ScheduledTask -Force -TaskName MyDMChoices -Principal (New-ScheduledTaskPrincipal -UserId SYSTEM -RunLevel Highest) "
              f"-Action (New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -EncodedCommand {enc}') | Out-Null; "
              "Start-ScheduledTask MyDMChoices; do { Start-Sleep 1 } while ((Get-ScheduledTask MyDMChoices).State -eq 'Running'); "
              "Get-Content C:\\Users\\Public\\choices-out.txt -ErrorAction SilentlyContinue; Unregister-ScheduledTask MyDMChoices -Confirm:$false; "
              "Remove-Item C:\\Users\\Public\\choices-out.txt -ErrorAction SilentlyContinue")


def agent_run(args):
    if WIN:
        return as_system(f"$env:MDM_AGENT_SOCKET='\\\\.\\pipe\\MyDM.Agent.Choices'; & '{BIN}\\mdm-agent.exe' --dir '{DIR}' {args}")
    return vm(f"sudo env MDM_AGENT_SOCKET=/run/mdm-choices.sock {BIN}/mdm-agent --dir {DIR} {args} 2>&1")


def there():
    """The version on the VM, or an empty text."""
    if WIN:
        return vm(f"Get-ItemProperty '{UN}\\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -eq 'MyDM Scope Test' | ForEach-Object {{ $_.DisplayVersion }}")
    if DEB:
        return vm("dpkg-query -W -f '${db:Status-Status} ${Version}' mydmtest 2>/dev/null | sed -n 's/^installed //p'")
    return vm("rpm -q --qf '%{VERSION}' mydmtest 2>/dev/null | grep -v 'not installed'")


def by_hand(version):
    """The version put on the VM by its administrator; None takes the app away the usual way."""
    if WIN:
        f = f"'/i','C:\\Users\\Public\\choices\\scope-{version}.msi'" if version else "'/x',$c"
        find = "" if version else f"$c = (Get-ItemProperty '{UN}\\*' | Where-Object DisplayName -eq 'MyDM Scope Test').PSChildName; "
        return as_system(f"{find}(Start-Process msiexec.exe -ArgumentList {f},'ALLUSERS=1','/qn','/norestart' -Wait -PassThru).ExitCode")
    if DEB:
        return vm(f"sudo apt-get install -y -q --allow-downgrades /tmp/choices/{version}.deb" if version else "sudo apt-get remove -y -q mydmtest")
    return vm(f"sudo rpm -U --oldpackage /tmp/choices/{version}.rpm" if version else "sudo dnf remove -y -q mydmtest")


def settings(version, **extra):
    return [{"type": "desktop.applications@1", "id": "choices-app", "value": {**apps[version], **extra}}]


def publish(version, **extra):
    v = get(f"/policies/{pol}/versions", {"settings": settings(version, **extra)})["version"]
    get(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": v, "priority": 10}]}, "PUT")


def sync(what):
    agent_run("sync")
    r = get(f"/devices/{dev}/reports?limit=1")
    r = (r["items"] if isinstance(r, dict) else r)[0]
    s = next((s for s in r["settings"] if s["id"] == "choices-app"), {})
    print(f"  {what}: {s.get('state')} {s.get('detail') or ''}; on the VM: {there() or '-'}", flush=True)
    return s.get("state"), s.get("detail") or ""


def linux_packages():
    """Three versions of a package with nothing in it, made on the VM."""
    if DEB:
        vm("mkdir -p /tmp/choices; cd /tmp/choices; for v in 1.0.0 2.0.0 3.0.0; do mkdir -p b/$v/DEBIAN; "
           "printf 'Package: mydmtest\\nVersion: %s\\nArchitecture: all\\nMaintainer: Lab <lab@example.org>\\nDescription: MyDM test\\n' $v > b/$v/DEBIAN/control; "
           "dpkg-deb -b b/$v $v.deb; done")
    else:
        vm("command -v rpmbuild || sudo dnf install -y -q rpm-build; mkdir -p /tmp/choices; cd /tmp/choices; for v in 1.0.0 2.0.0 3.0.0; do "
           "printf 'Name: mydmtest\\nVersion: %s\\nRelease: 1\\nSummary: MyDM test\\nLicense: MIT\\nBuildArch: noarch\\n%%%%description\\nMyDM test\\n%%%%files\\n' $v > $v.spec; "
           "rpmbuild -bb --define '_rpmdir /tmp/choices/r' $v.spec; mv r/noarch/mydmtest-$v-1.noarch.rpm $v.rpm; done")
    kind = "deb" if DEB else "rpm"
    subprocess.run([GIT + r"\scp.exe", "-q", *OPTS, *[f"lab@{ip}:/tmp/choices/{v}.{kind}" for v in ("1.0.0", "2.0.0", "3.0.0")], packages], check=True)
    return {v: os.path.join(packages, f"{v}.{kind}") for v in ("1.0.0", "2.0.0", "3.0.0")}


DEB = not WIN and "apt-get" in vm("command -v apt-get")
tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", f"{DEV}:127.0.0.1:{DEV}", SSH[-1]])
try:
    time.sleep(3)
    stamp = time.strftime("%d %H:%M:%S")
    group = get("/device-groups", {"name": f"Choices {osname} {stamp}"})["id"]
    pol = get("/policies", {"name": f"Choices {osname} {stamp}"})["id"]
    files = {v: os.path.join(packages, f"scope-{v}.msi") for v in ("1.0.0", "2.0.0", "3.0.0")} if WIN else linux_packages()
    apps = {v: get("/apps/desktop?scope=package", open(f, "rb").read(), ctype="application/octet-stream")["setting"] for v, f in files.items()}
    apps = {v: a.get("value", a) if "value" in a else a for v, a in apps.items()}
    if WIN:
        vm(f"New-Item -ItemType Directory -Force '{DIR}','{BIN}','C:\\Users\\Public\\choices' | Out-Null")
        subprocess.run([GIT + r"\scp.exe", "-q", *OPTS, agent, *files.values(), f"lab@{ip}:C:/Users/Public/choices/"], check=True)
        vm(f"Copy-Item -Force C:\\Users\\Public\\choices\\mdm-agent.exe '{BIN}\\mdm-agent.exe'")
    else:
        subprocess.run([GIT + r"\scp.exe", "-q", *OPTS, agent, f"lab@{ip}:/tmp/mdm-agent-choices"], check=True)
        vm(f"sudo mkdir -p {DIR} {BIN}; sudo install -m 755 /tmp/mdm-agent-choices {BIN}/mdm-agent; rm /tmp/mdm-agent-choices")
    ok(not there(), "the test app is not on the VM before")
    token = get("/enrollment-tokens", {"platform": osname, "device_group_id": group})["token"]
    if WIN:
        vm(f"$t = [Console]::In.ReadLine(); Set-Content -LiteralPath '{DIR}\\t.txt' -Value $t -NoNewline", token + "\n")
        agent_run(f"enroll --server http://127.0.0.1:{DEV} --allow-http --reenroll --token-file '{DIR}\\t.txt'")
        vm(f"Remove-Item '{DIR}\\t.txt' -ErrorAction SilentlyContinue")
    else:
        vm(f"sudo sh -c 'umask 077; cat > {DIR}/t.txt'", token)
        agent_run(f"enroll --server http://127.0.0.1:{DEV} --allow-http --reenroll --token-file {DIR}/t.txt")
        vm(f"sudo rm -f {DIR}/t.txt")
    dev = get(f"/devices?device_group_id={group}&hide_retired=true")["items"][0]["id"]

    # An older version.
    by_hand("1.0.0")
    publish("2.0.0", when_older="offer")
    state, detail = sync("older, people update it")
    ok(state == "compliant" and there() == "1.0.0" and "until someone updates it" in detail, "an older version stays until someone updates it, and meets the policy")
    publish("2.0.0", when_older="update")
    state, _ = sync("older, update automatically")
    ok(state in ("applied", "compliant") and there() == "2.0.0", "an older version is updated automatically")

    # A policy without a change.
    s, r = api(f"/policies/{pol}/versions", {"settings": settings("2.0.0", when_older="update")})
    ok(s == 409, f"the same policy isn't signed again ({s} {r.get('error', {}).get('message', '')})")
    ok(get(f"/policies/{pol}/unpublished")["reasons"] == [], "and the server says that nothing changed")

    # A newer version.
    by_hand("3.0.0")
    publish("2.0.0", when_newer="keep")
    state, detail = sync("newer, keep it")
    ok(state == "compliant" and there() == "3.0.0" and "3.0.0" in detail and " stays" in detail, "a newer version stays, and meets the policy")
    publish("2.0.0", when_newer="restore")
    state, detail = sync("newer, go back")
    if WIN:
        ok(state == "failed" and there() == "3.0.0", "this MSI refuses to go back: the newer version stays and the device says so")
        by_hand(None)
        by_hand("2.0.0")
    else:
        ok(state in ("applied", "compliant") and there() == "2.0.0", "a newer version goes back to the approved one")

    # Someone uninstalls it.
    publish("2.0.0", when_uninstalled="block")
    sync("block uninstalling")
    if WIN:
        n = f"(Get-ItemProperty '{UN}\\*' | Where-Object DisplayName -eq 'MyDM Scope Test').NoRemove"
        ok(vm(n) == "1", "the Uninstall button is gone")
        by_hand(None)
    else:
        by_hand(None)
        ok(there() == "2.0.0", "the package manager refuses to remove it")
        vm("sudo dpkg -r --force-all mydmtest" if DEB else "sudo rpm -e mydmtest")
    ok(not there(), "an administrator got round the block")
    sync("removed all the same")
    ok(there() == "2.0.0", "and MyDM installed it again")
    publish("3.0.0", when_uninstalled="block")
    sync("an update with the block on")
    ok(there() == "3.0.0", "MyDM still updates a blocked app")
    if WIN:
        ok(vm(n) == "1", "and the button is gone from the new version too")
    publish("3.0.0")
    sync("the block taken back")
    if WIN:
        ok(vm(n) == "", "the Uninstall button is back")
    by_hand(None)
    ok(not there(), "without the block it can be uninstalled")
    sync("removed without a block")
    ok(there() == "3.0.0", "and is installed again")

    # The app leaves the policy: a block must not stay behind.
    publish("3.0.0", when_uninstalled="block", uninstall_on_removal=False)
    sync("blocked once more")
    v = get(f"/policies/{pol}/versions", {"settings": [{"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 600}}]})["version"]
    get(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": v, "priority": 10}]}, "PUT")
    agent_run("sync")
    by_hand(None)
    ok(not there(), "an app that left the policy can be uninstalled")
except Exception as e:  # noqa: BLE001
    ok(False, f"the run stopped: {type(e).__name__}: {e}")
finally:
    try:
        if there():
            by_hand(None)
        if WIN:
            vm(f"Remove-Item -Recurse -Force '{DIR}','{BIN}','C:\\Users\\Public\\choices' -ErrorAction SilentlyContinue")
        else:
            vm(f"sudo rm -rf {DIR} {BIN} /run/mdm-choices.sock /tmp/choices /etc/apt/apt.conf.d/90mydm-protected-mydmtest /etc/dnf/protected.d/mydm-mydmtest.conf")
        print("  left:", there() or "-", flush=True)
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed", flush=True)
sys.exit(1 if failed else 0)
