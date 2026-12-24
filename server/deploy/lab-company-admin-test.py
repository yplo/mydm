# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the company administrator of the default policies
(docs/design/company-admin-and-default-sign-in.md), against the branch test server
`lab.sh up companyadmin` (with keys).

    python server/deploy/lab-company-admin-test.py windows <vm ip> <mydm-agent.exe>
    python server/deploy/lab-company-admin-test.py linux

windows: a second agent copy with its own state folder on a Windows VM, through an SSH reverse
tunnel to the lab's device port. linux: the branch's Linux agent (built into the lab's target
volume by `lab-company-admin-test.py build-linux`, run under the build lock) as root in a Debian
container in the Podman machine, on its host network.

Checks: publishing the decision through the upgrade review adds the settings to the default
policy; an account of that name that MyDM didn't make is refused and left as it was; on Linux the
network install's marker lets the agent take that account over; on Windows the account is made in
Administrators once the name is free, its password escrowed, and the built-in Administrator
disabled after it; dropping the setting enables the built-in Administrator again. The Windows run
enables the VM's built-in Administrator first and puts it back as it was. Prints PASS / FAIL lines
and a total.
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
LAB = os.path.join(ROOT, ".lab-companyadmin")
API = "http://127.0.0.1:23140"
DEVICE_PORT = 23141
NAME = "labco-admin"
WSL = ["wsl.exe", "-d", "podman-machine-default", "-u", "root", "--exec"]
VOLUME = "mydm-target-companyadmin"
CONTAINER = "mydm-companyadmin-linux"

mode = sys.argv[1]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what, flush=True)
    else:
        failed += 1
        print("FAIL:", what, flush=True)


def api(path, body=None, method=None):
    admin = open(os.path.join(LAB, "admin.txt")).read().strip()
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def podman(*args, check=False, timeout=1800):
    r = subprocess.run(WSL + ["podman", *args], capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise SystemExit(f"podman {' '.join(args[:3])}: {r.stderr.strip()}")
    return (r.stdout + r.stderr).strip()


if mode == "build-linux":
    # The Linux agent into the lab's target volume (mdm-agent is not part of `lab.sh build`).
    src = subprocess.run(["wsl.exe", "-d", "podman-machine-default", "-u", "root", "--exec", "wslpath", "-a",
                          ROOT.replace("\\", "/")], capture_output=True, text=True).stdout.strip()
    print(podman("run", "--rm", "-v", f"{src}:/src:ro", "-v", f"{VOLUME}:/target", "-v", "mydm-cargo:/usr/local/cargo/registry",
                 "-e", "CARGO_TARGET_DIR=/target", "-e", "CARGO_BUILD_JOBS=4", "-w", "/src/server",
                 "docker.io/library/rust:1-bookworm", "nice", "-n", "10", "cargo", "build", "--locked", "-p", "mdm-agent",
                 timeout=5400)[-600:])
    sys.exit(0)


def platform_policy(platform):
    s, r = api("/upgrade/company-admin")
    return next(p for p in r["policies"] if p["platform"] == platform)


def publish(platform):
    s, r = api("/upgrade/company-admin", {
        "name": NAME, "disable_builtin": platform == "windows",
        "platforms": [{"platform": platform, "admin": True, "signin": False}]})
    print("   publish:", s, json.dumps(r)[:300], flush=True)
    return s, r


def drop_setting(policy_id):
    """A new version of the policy without the company administrator, for every group on it."""
    s, p = api(f"/policies/{policy_id}")
    s, v = api(f"/policies/{policy_id}/versions/{p['latest_version']}")
    settings = [x for x in v["policy"]["settings"] if x.get("id") != "company-admin"]
    s, nv = api(f"/policies/{policy_id}/versions", {"settings": settings})
    ok(s in (200, 201), f"policy published without the administrator ({s})")
    s, groups = api("/device-groups")
    for g in groups:
        s, a = api(f"/device-groups/{g['id']}/policies")
        items = a.get("assignments", []) if isinstance(a, dict) else []
        if not any(x["policy_id"] == policy_id for x in items):
            continue
        new = [{"policy_id": x["policy_id"], "version": nv["version"] if x["policy_id"] == policy_id else x["version"],
                "priority": x["priority"]} for x in items if x["priority"] != -1000]
        s, _ = api(f"/device-groups/{g['id']}/policies", {"assignments": new}, method="PUT")
        ok(s == 200, f"group {g['name']} moved to the new version ({s})")


def vault_state(device_id):
    s, v = api(f"/devices/{device_id}/credentials")
    acc = next((a for a in v.get("accounts", []) if a["account"] == NAME), None) if isinstance(v, dict) else None
    applied = [x for x in v.get("versions", []) if x["account"] == NAME and x["status"] == "applied"] if isinstance(v, dict) else []
    return acc, applied


def newest_device(platform):
    devs = [d for d in api("/devices?hide_retired=true")[1]["items"] if d["platform"] == platform]
    return devs[-1] if devs else {}


s, r = api("/upgrade/company-admin")
ok(s == 200, f"upgrade review answers ({s}; decided before: {r.get('decided')})")
s, r = publish(mode)
ok(s in (200, 201), f"published into the default policy ({s}; versions {[p['version'] for p in r.get('policies', [])]}, none when it was there already)")
pol = platform_policy(mode)
ok(pol["admin"] == NAME, f"the review shows {pol['admin']} in the {mode} default policy")
s, r = api("/upgrade/company-admin")
ok((r.get("decided") or {}).get("name") == NAME, "decision recorded")

if mode == "linux":
    podman("rm", "-f", CONTAINER)
    podman("run", "-d", "--name", CONTAINER, "--network", "host", "-v", f"{VOLUME}:/target:ro",
           "docker.io/library/rust:1-bookworm", "sleep", "infinity", check=True)

    def sh(cmd):
        return podman("exec", CONTAINER, "sh", "-c", cmd)

    A = "/target/debug/mdm-agent --dir /var/lib/mydm-lab"
    try:
        print("   agent:", sh(f"{A} --version"), flush=True)
        s, t = api("/enrollment-tokens", {"platform": "linux"})
        sh(f"useradd -m -s /bin/sh {NAME} && echo '{NAME}:x-unchanged' | chpasswd")
        before = sh(f"getent shadow {NAME} | cut -d: -f2")
        sh(f"umask 077; printf '%s' '{t['token']}' > /root/token")
        print("  ", sh(f"{A} enroll --server http://127.0.0.1:{DEVICE_PORT} --token-file /root/token --allow-http 2>&1 | tail -2; rm -f /root/token"), flush=True)
        dev = newest_device("linux")
        ok(dev.get("device_group_id") is not None, "enrolled")
        out = sh(f"{A} sync 2>&1")
        print("  ", out[-1500:], flush=True)
        ok("[company-admin]: Failed" in out and "didn't make" in out, "an account MyDM didn't make is refused")
        ok(sh(f"getent shadow {NAME} | cut -d: -f2") == before, "its password was left as it was")
        acc, applied = vault_state(dev.get("id"))
        ok(not applied, "nothing escrowed for it")
        sh(f"mkdir -p /etc/mydm && echo {NAME} > /etc/mydm/installed-accounts && chmod 644 /etc/mydm/installed-accounts")
        out = sh(f"{A} sync 2>&1; {A} sync 2>&1")
        print("  ", out[-1500:], flush=True)
        ok("[company-admin]: Compliant" in out, "with the network install's marker it is taken over")
        ok(sh(f"getent shadow {NAME} | cut -d: -f2") != before, "its password was replaced")
        ok("sudo" in sh(f"id -nG {NAME}"), f"in sudo ({sh(f'id -nG {NAME}')})")
        acc, applied = vault_state(dev.get("id"))
        ok(len(applied) >= 1, f"escrowed in the vault ({len(applied)} applied)")
    finally:
        podman("rm", "-f", CONTAINER)

if mode == "windows":
    ip, agent = sys.argv[2], sys.argv[3]
    DIR = r"C:\ProgramData\MDM-companyadmin"
    SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
           "-o", "LogLevel=ERROR", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", f"lab@{ip}"]

    def vm(cmd, timeout=900):
        r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
        return (r.stdout.strip() or r.stderr.strip())

    A = rf'& "{DIR}\mydm-agent.exe" --dir "{DIR}"'
    BUILTIN = "(Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' })"
    was = vm(f"{BUILTIN}.Enabled")
    print("   built-in Administrator enabled before:", was, flush=True)
    tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", f"{DEVICE_PORT}:127.0.0.1:{DEVICE_PORT}", f"lab@{ip}"])
    try:
        time.sleep(3)
        vm(f'New-Item -ItemType Directory -Force "{DIR}" | Out-Null')
        subprocess.run(["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR",
                        "-o", "UserKnownHostsFile=/dev/null", agent, "lab@" + ip + ":C:/Users/lab/mdm-agent-ca.exe"], check=True)
        vm(f'Move-Item C:\\Users\\lab\\mdm-agent-ca.exe "{DIR}\\mydm-agent.exe" -Force')
        print("   agent:", vm(f"{A} --version"), flush=True)
        vm(f"{BUILTIN} | Enable-LocalUser")
        # Somebody's own account with the name, not an administrator.
        vm(f"$p = ConvertTo-SecureString 'Lab-Own-{int(time.time())}!' -AsPlainText -Force; "
           f"New-LocalUser -Name '{NAME}' -Password $p | Out-Null")
        before = vm(f"(Get-LocalUser '{NAME}').PasswordLastSet.Ticks")

        s, t = api("/enrollment-tokens", {"platform": "windows"})
        print("  ", vm(f"Set-Content -NoNewline -Path C:\\Users\\lab\\ca-token -Value '{t['token']}'; (Get-Item C:\\Users\\lab\\ca-token).Length"), flush=True)
        print("  ", vm(f"{A} enroll --server http://127.0.0.1:{DEVICE_PORT} --token-file C:\\Users\\lab\\ca-token --allow-http 2>&1 | Select-Object -Last 2"), flush=True)
        vm("Remove-Item C:\\Users\\lab\\ca-token")
        dev = newest_device("windows")
        ok(dev.get("device_group_id") is not None, "enrolled")

        out = vm(f'{A} sync *> "{DIR}\\sync.log"; Get-Content "{DIR}\\sync.log"')
        print("  ", out[-1500:], flush=True)
        ok("[company-admin]: Failed" in out and "didn't make" in out, "an account MyDM didn't make is refused")
        ok(vm(f"(Get-LocalUser '{NAME}').PasswordLastSet.Ticks") == before, "its password was left as it was")
        ok(vm(f"[bool](Get-LocalGroupMember -SID 'S-1-5-32-544' -Member '{NAME}' -ErrorAction SilentlyContinue)") == "False",
           "it was not made an administrator")
        ok(vm(f"{BUILTIN}.Enabled") == "True", "the built-in Administrator stays enabled meanwhile")

        vm(f"Remove-LocalUser '{NAME}'")
        out = vm(f'{A} sync *> "{DIR}\\sync.log"; {A} sync *>> "{DIR}\\sync.log"; Get-Content "{DIR}\\sync.log"')
        print("  ", out[-2500:], flush=True)
        ok("[company-admin]: Applied" in out or "[company-admin]: Compliant" in out,
           "once the name is free, the administrator is made")
        ok(vm(f"(Get-LocalUser '{NAME}').Enabled") == "True", "the account is enabled")
        ok(vm(f"[bool](Get-LocalGroupMember -SID 'S-1-5-32-544' -Member '{NAME}' -ErrorAction SilentlyContinue)") == "True",
           "in Administrators")
        acc, applied = vault_state(dev.get("id"))
        ok(len(applied) >= 1, f"its password escrowed in the vault ({len(applied)} applied)")
        ok(vm(f"{BUILTIN}.Enabled") == "False", "the built-in Administrator is disabled after it")
        s, inv = api(f"/devices/{dev.get('id')}/inventory")
        accts = (inv.get("sections", {}).get("local_accounts") or {}).get("data", {}).get("accounts", [])
        ok(any(a.get("builtin") and a.get("name") == "Administrator" for a in accts),
           "local_accounts names the built-in account")

        drop_setting(pol["policy_id"])
        out = vm(f'{A} sync *> "{DIR}\\sync.log"; Get-Content "{DIR}\\sync.log"')
        print("  ", out[-1500:], flush=True)
        ok(vm(f"{BUILTIN}.Enabled") == "True", "dropping the setting enables the built-in Administrator again")
    finally:
        vm(f"Remove-LocalUser '{NAME}' -ErrorAction SilentlyContinue")
        vm(f"{BUILTIN} | {'Enable' if was == 'True' else 'Disable'}-LocalUser")
        vm(f'Remove-Item -Recurse -Force "{DIR}" -ErrorAction SilentlyContinue')
        tunnel.terminate()

print(f"{passed} passed, {failed} failed", flush=True)
sys.exit(1 if failed else 0)
