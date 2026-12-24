# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: renaming a device on a Linux, FreeBSD or Windows VM (docs/contracts/v1.md §65), against
the branch test server `lab.sh up rename`.

    python server/deploy/lab-rename-test.py linux|freebsd|windows <vm ip> <agent binary>

Enrolls a second agent copy (own folder, no service: every round is a `sync` over SSH) through an SSH
reverse tunnel. Checks: a name in MyDM only leaves the computer alone and survives an inventory
report; the host name changes on the computer (on Windows after the restart the command asks for);
`/etc/hosts` follows and sudo still resolves the name; a name something else depends on is refused;
the reported name is shown again. At the end the computer has its old name back, also after a failure.
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
KEY = os.environ.get("LAB_KEY", os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519"))
API, PORT = "http://127.0.0.1:24240/api/v1", 24241
family, ip, agent = sys.argv[1:4]
win = family == "windows"
admin = open(os.path.join(ROOT, ".lab-rename", "admin.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3",
        "-o", "LogLevel=ERROR", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
if win:
    HOME, BIN = r"C:\ProgramData\MDM-rename", r"C:\ProgramData\MDM-rename\mdm-agent.exe"
    PRE = f"& '{BIN}' --dir '{HOME}\\state'"
else:
    HOME, BIN = "/usr/local/lib/mdm-rename", "/usr/local/lib/mdm-rename/mdm-agent"
    PRE = f"sudo {BIN} --dir {HOME}/state"
passed = failed = 0
tunnel = None


def check(cond, what):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def vm(cmd, stdin=None, timeout=300):
    # Bytes: on Windows a text pipe would turn "\n" into "\r\n".
    io = {"stdin": subprocess.DEVNULL} if stdin is None else {"input": stdin}
    try:
        r = subprocess.run(["ssh", *OPTS, f"lab@{ip}", cmd], capture_output=True, timeout=timeout, **io)
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    return r.stdout.decode(errors="replace").strip() or r.stderr.decode(errors="replace").strip()


def api(method, path, body=None):
    """The answer, or the HTTP status of a refusal."""
    req = urllib.request.Request(API + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + admin, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        print("  ", e.code, e.read()[:300].decode(errors="replace"), flush=True)
        return e.code


def connect():
    global tunnel
    if tunnel:
        tunnel.kill()
    tunnel = subprocess.Popen(["ssh", *OPTS, "-o", "ExitOnForwardFailure=yes", "-N", "-R", f"{PORT}:127.0.0.1:{PORT}", f"lab@{ip}"])
    time.sleep(3)


def sync():
    return vm(f"{PRE} sync 2>&1" + (" | Out-String" if win else ""))


def device():
    return api("GET", f"/devices/{dev}")


def command(cid):
    c = next(c for c in api("GET", f"/devices/{dev}/commands") if c["id"] == cid)
    return c["status"], c.get("result_detail") or ""


def host():
    """The name the running computer uses."""
    return vm("[Net.Dns]::GetHostName()" if win else "hostname")


def up_since():
    return vm("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToFileTimeUtc()")


def after_restart(before):
    """Wait until Windows has started again; the tunnel goes with the old start."""
    end = time.time() + 600
    while time.time() < end:
        time.sleep(10)
        now = up_since()
        if now.isdigit() and now != before:
            connect()
            return True
    return False


def put_back(name):
    if win:
        if host().lower() != name.lower() or vm("(Get-ItemProperty HKLM:/SYSTEM/CurrentControlSet/Control/ComputerName/ComputerName).ComputerName").lower() != name.lower():
            b = up_since()
            vm(f"Rename-Computer -NewName '{name}' -Force; shutdown /r /t 5")
            after_restart(b)
    elif family == "freebsd":
        vm(f"sudo sysrc hostname={name}; sudo hostname {name}")
    else:
        vm(f"sudo hostnamectl set-hostname {name}")


dev = None
if vm("echo ok") != "ok":
    sys.exit(f"no SSH to lab@{ip}: nothing tested")
old = host()
short, domain = (old.split(".", 1) + [""])[:2]
hosts_file = "" if win else vm("cat /etc/hosts")
print("==", family, ip, "is called", old, flush=True)
tag = time.strftime("%H%M%S")
new = "Lab-" + tag
try:
    connect()
    if win:
        vm(f"New-Item -ItemType Directory -Force '{HOME}' | Out-Null")
        subprocess.run(["scp", "-q", *OPTS, agent, f"lab@{ip}:C:/ProgramData/MDM-rename/mdm-agent.exe"], check=True)
    else:
        subprocess.run(["scp", "-q", *OPTS, agent, f"lab@{ip}:/tmp/mdm-agent-rename"], check=True)
        vm(f"sudo mkdir -p {HOME} && sudo install -m 0755 /tmp/mdm-agent-rename {BIN}; rm -f /tmp/mdm-agent-rename")
    group = api("POST", "/device-groups", {"name": f"rename-{family}-{tag}"})["id"]
    token = api("POST", "/enrollment-tokens", {"platform": family, "device_group_id": group})["token"]
    enroll = f"{PRE} enroll --server http://127.0.0.1:{PORT} --allow-http"
    if win:
        out = vm(f"{enroll} --token {token} 2>&1 | Out-String")
    else:
        out = vm(f"sudo sh -c 'umask 077; cat > {HOME}/token'; {enroll} --token-file {HOME}/token 2>&1; sudo rm -f {HOME}/token", stdin=token.encode())
    print("  ", out[-200:], flush=True)
    dev = next(d["id"] for d in api("GET", f"/devices?device_group_id={group}")["items"])
    sync()
    d = device()
    check(d["hostname"] == d.get("reported_hostname") and d["reported_hostname"].split(".")[0].lower() == short.lower(),
          f"enrolled under its host name ({d['hostname']!r}, the computer says {old!r})")

    # 1. In MyDM only
    r = api("POST", f"/devices/{dev}/rename", {"name": "Reception, front desk"})
    check(r["device"]["hostname"] == "Reception, front desk" and "command_id" not in r, "renamed in MyDM only")
    sync()
    d = device()
    check(d["hostname"] == "Reception, front desk" and d["reported_hostname"].split(".")[0].lower() == short.lower(),
          "the next round keeps the admin's name and the reported one")
    check(host() == old, "the computer keeps its host name")

    # 2. Names that can't be host names
    check(api("POST", f"/devices/{dev}/rename", {"name": "Front desk", "change_hostname": True}) == 400, "a host name with a space is refused")
    if win:
        check(api("POST", f"/devices/{dev}/rename", {"name": "a" * 16, "change_hostname": True}) == 400, "16 characters are refused for Windows")

    # 3. The computer's own name
    booted = up_since() if win else ""
    cid = api("POST", f"/devices/{dev}/rename", {"name": new, "change_hostname": True, "restart": win})["command_id"]
    print("  ", sync()[-400:], flush=True)
    status, text = command(cid)
    check(status == "done", f"the device carried it out ({text[-300:]})")
    if win:
        print("   before the restart MyDM shows as reported:", device().get("reported_hostname"), flush=True)
        check(after_restart(booted), "Windows restarted by itself")
        sync()
    want = new + ("." + domain if domain and not win else "")
    check(host().lower() == want.lower(), f"the computer is now called {host()!r}")
    d = device()
    check(d["hostname"] == new and d["reported_hostname"].split(".")[0].lower() == new.lower(), f"MyDM shows it, as reported too ({d['reported_hostname']!r})")
    if not win:
        kept = vm("cat /etc/hosts")
        named = any(l.split("#")[0].split()[0:1] in (["127.0.1.1"], ["127.0.0.1"], ["::1"]) and short.lower() in l.lower().replace(".", " ").split() for l in hosts_file.splitlines())
        check((new in kept) if named else kept == hosts_file, "/etc/hosts follows where it named the computer" if named else "/etc/hosts didn't name the computer and stays")
        t = time.time()
        out = vm("sudo true 2>&1; echo done")
        check(out == "done" and time.time() - t < 8, f"sudo works without a complaint ({out!r}, {time.time() - t:.1f} s)")
        saved = vm("sysrc -n hostname" if family == "freebsd" else "cat /etc/hostname")
        check(saved == want, f"the name is saved for the next start ({saved!r})")

        # 4. Something else depends on the name
        tab = "/etc/krb5.keytab"
        if vm(f"test -e {tab} && echo there") != "there":
            vm(f"sudo touch {tab}")
            cid = api("POST", f"/devices/{dev}/rename", {"name": new + "b", "change_hostname": True})["command_id"]
            sync()
            status, text = command(cid)
            vm(f"sudo rm -f {tab}")
            check(status == "failed" and "keytab" in text and host() == want, f"with a Kerberos keytab the name stays ({text[-250:]})")

    # 5. The reported name again
    r = api("POST", f"/devices/{dev}/rename", {"name": None})
    check(r["device"]["hostname"].split(".")[0].lower() == new.lower() and not r["device"].get("custom_name"), "without a name of its own the reported one is shown")
finally:
    try:
        if dev:
            api("POST", f"/devices/{dev}/commands", {"type": "unenroll", "params": {"keep_agent": True}})
            print("  ", sync()[-200:], flush=True)
        put_back(old)
        if not win:
            vm("sudo tee /etc/hosts >/dev/null", stdin=(hosts_file + "\n").encode())
        check(host() == old, f"the computer has its old name back ({host()!r})")
    finally:
        vm(f"Remove-Item -Recurse -Force '{HOME}' -ErrorAction SilentlyContinue" if win else f"sudo rm -rf {HOME}")
        if tunnel:
            tunnel.kill()
        print(f"== {family}: {passed} passed, {failed} failed", flush=True)
sys.exit(1 if failed else 0)
