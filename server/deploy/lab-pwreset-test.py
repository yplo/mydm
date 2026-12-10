# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: remote password reset (contract §40) on the Windows 11 or Ubuntu lab VM, with the branch
agent beside the VM's own (which is stopped) against a branch test server.

    BIN=<branch target>/debug sh server/deploy/lab-dirsignin-run.sh up     # any branch test server
    python server/deploy/lab-pwreset-test.py windows <vm ip> --agent <mdm-agent.exe>
    python server/deploy/lab-pwreset-test.py linux <vm ip> --agent <static Linux agent>

Take a snapshot of the VM first and revert it afterwards: the test makes two local accounts, `ana`
(a standard user) and `adminx` (an administrator), and leaves them.

What it checks: the accounts the device reports; the reset of ana by a Helpdesk admin with a second
factor; that the operating system takes the temporary password only to choose a new one, refuses
the old one and (Windows) unlocked the account; ana choosing a new password as a person does, the
server hearing of it and (Windows) "password never expires" put back; a reset of adminx waiting for
a second admin, who can't be the one who asked; the vault's and unknown accounts refused; and no
password in the agent's files, the test server's logs or the audit log.

Passwords reach the VM on standard input only.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
KEY = os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519")
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]


def arg(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


OS, ip = sys.argv[1], sys.argv[2]
WIN = OS == "windows"
AGENT = arg("--agent")
LAB = os.path.join(ROOT, arg("--lab", ".lab-dirsignin"))
PORT = int(arg("--port", "19381"))
API = arg("--api", "http://127.0.0.1:19380") + "/api/v1"
ADMIN = open(os.path.join(LAB, "admin.txt")).read().strip()
DIR = r"C:\ProgramData\MDM-pwreset" if WIN else "/var/lib/mdm-pwreset"
EXE = DIR + r"\mydm-agent.exe" if WIN else "/opt/mdm-pwreset/mydm-agent"
results = []
passwords = []


def check(ok, what):
    results.append(bool(ok))
    print(("PASS: " if ok else "FAIL: ") + what, flush=True)
    return ok


def new_password():
    p = "Lab-" + secrets.token_hex(8) + "-aB3"
    passwords.append(p)
    return p


# ---- the server ----

def call(method, path, body=None, token=ADMIN):
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = "Bearer " + token
    req = urllib.request.Request(API + path, method=method, headers=h,
                                 data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read()
            return r.status, json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def api(method, path, body=None):
    s, r = call(method, path, body)
    if s >= 300:
        raise SystemExit(f"{method} {path}: {s} {r}")
    return r


class Person:
    """A throwaway console account, signed in with a second factor."""

    def __init__(self, role):
        name, pw = "lab" + role + secrets.token_hex(3), secrets.token_urlsafe(18)
        api("POST", "/users", {"username": name, "role": role, "password": pw})
        s, r = call("POST", "/auth/login", {"username": name, "password": pw}, token=None)
        if s != 200:
            raise SystemExit(f"sign-in: {s} {r}")
        self.secret, self.last = r["enroll"]["secret"], None
        s, v = call("POST", "/auth/login/verify", {"challenge": r["challenge"], **self.factor()}, token=None)
        if s != 200:
            raise SystemExit(f"second factor: {s} {v}")
        self.token = v["token"]

    def factor(self):
        """The current code, once: codes are single-use, so this waits for the next window."""
        key = base64.b32decode(self.secret + "=" * (-len(self.secret) % 8))
        while True:
            h = hmac.new(key, struct.pack(">Q", int(time.time() // 30)), hashlib.sha1).digest()
            o = h[-1] & 15
            c = "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)
            if c != self.last:
                self.last = c
                return {"kind": "totp", "code": c}
            time.sleep(1)

    def call(self, method, path, body=None):
        return call(method, path, body, self.token)


# ---- the VM ----

def vm(script, stdin=None, timeout=600):
    """PowerShell (Windows) or root's shell (Linux). `stdin` is for what mustn't be an argument."""
    if WIN:
        cmd, data = script, stdin
    elif stdin is None:
        cmd, data = "sudo sh -s", script
    else:
        cmd, data = "sudo " + script, stdin
    r = subprocess.run(["ssh", *OPTS, "lab@" + ip, cmd], capture_output=True, timeout=timeout,
                       input=(data or "").encode())
    return (r.stdout + r.stderr).decode(errors="replace").replace("\r", "").strip()


def scp(src, dst):
    subprocess.run(["scp", "-q", *OPTS, src, f"lab@{ip}:{dst}"], check=True)


# One action per run, read as JSON from standard input. `logon` answers Windows' error number: 0 in,
# 1326 wrong password, 1907 the password must be changed first, 1909 locked out.
WIN_HELPER = r"""$q = [Console]::In.ReadToEnd() | ConvertFrom-Json
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class Lab {
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  static extern bool LogonUserW(string u, string d, string p, int type, int prov, out IntPtr t);
  [DllImport("netapi32.dll", CharSet=CharSet.Unicode)]
  static extern int NetUserChangePassword(string d, string u, string o, string n);
  public static int Logon(string u, string p) { IntPtr t; return LogonUserW(u, ".", p, 2, 0, out t) ? 0 : Marshal.GetLastWin32Error(); }
  public static int Change(string u, string o, string n) { return NetUserChangePassword(Environment.MachineName, u, o, n); }
}
'@
switch ($q.op) {
  'create' {
    New-LocalUser $q.user -Password (ConvertTo-SecureString $q.password -AsPlainText -Force) -PasswordNeverExpires | Out-Null
    $sid = if ($q.admin) { 'S-1-5-32-544' } else { 'S-1-5-32-545' }
    Add-LocalGroupMember -SID $sid -Member $q.user
    'created'
  }
  'logon' { [Lab]::Logon($q.user, $q.password) }
  'change' { [Lab]::Change($q.user, $q.password, $q.new) }
}
"""

# The same on Linux: `logon` and `change` go through su's PAM conversation on a terminal of their own.
LINUX_HELPER = r"""import json, os, pty, re, select, subprocess, sys, time
q = json.load(sys.stdin)
u = q["user"]
if q["op"] == "create":
    subprocess.run(["useradd", "-m", "-s", "/bin/bash", u], check=True)
    subprocess.run(["chpasswd"], input=f"{u}:{q['password']}\n", text=True, check=True)
    if q.get("admin"):
        subprocess.run(["usermod", "-aG", "sudo", u], check=True)
    print("created")
    sys.exit()
pid, fd = pty.fork()
if pid == 0:
    os.setgroups([]); os.setgid(65534); os.setuid(65534)   # root wouldn't be asked for a password
    os.execvp("su", ["su", u, "-c", "echo SIGNED-IN-$((40+2))"])
answers = {"current": q["password"], "new": q.get("new", "")}
seen, full, first, end = "", "", True, time.time() + 40
while time.time() < end:
    if not select.select([fd], [], [], 1)[0]:
        continue
    try:
        d = os.read(fd, 4096).decode(errors="replace")
    except OSError:
        break
    if not d:
        break
    seen += d; full += d
    if re.search(r"(?i)password:\s*$", seen):
        low = seen.lower()
        if "new" in low.rsplit("\n", 1)[-1]:
            if q["op"] == "logon":
                break
            a = answers["new"]
        else:
            a = answers["current"]
        seen = ""
        os.write(fd, (a + "\n").encode())
due = bool(re.search(r"(?i)(required|must|have) to change your password", full))
if "SIGNED-IN-42" in full:
    print("changed" if due else "0")
elif due:
    print("1907")
else:
    print("1326")
try:
    os.close(fd)
    os.kill(pid, 9)
except OSError:
    pass
"""


def helper(**q):
    if WIN:
        out = vm(r"powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\lab\pwreset-helper.ps1", json.dumps(q))
    else:
        out = vm("python3 /tmp/pwreset-helper.py", json.dumps(q))
    for p in passwords:
        out = out.replace(p, "***")
    return out


def logon(user, password):
    return helper(op="logon", user=user, password=password)


def start():
    if WIN:
        vm("Start-ScheduledTask -TaskName MyDMPwreset")
    else:
        vm("systemctl restart mdm-pwreset-lab")


def stop():
    if WIN:
        vm("Stop-ScheduledTask -TaskName MyDMPwreset; Get-Process mydm-agent -ErrorAction SilentlyContinue | "
           f"Where-Object Path -eq '{EXE}' | Stop-Process -Force; Start-Sleep 1")
    else:
        vm("systemctl stop mdm-pwreset-lab")


def round_():
    """Restart the branch agent: it syncs when it starts."""
    stop()
    start()


def wait(f, seconds):
    end = time.time() + seconds
    while time.time() < end:
        v = f()
        if v:
            return v
        time.sleep(4)
    return None


def copy_helper():
    path = os.path.join(LAB, "pwreset-helper")
    open(path, "w", newline="\r\n" if WIN else "\n").write(WIN_HELPER if WIN else LINUX_HELPER)
    scp(path, "C:/Users/lab/pwreset-helper.ps1" if WIN else "/tmp/pwreset-helper.py")


def setup():
    gid = api("POST", "/device-groups", {"name": f"Password reset {OS} {time.strftime('%H%M%S')}"})["id"]
    tok = api("POST", "/enrollment-tokens", {"device_group_id": gid, "platform": OS, "description": "reset lab"})["token"]
    if WIN:
        vm("Stop-Service MyDMAgent -Force -ErrorAction SilentlyContinue; "
           "Set-Service MyDMAgent -StartupType Disabled -ErrorAction SilentlyContinue; "
           f"New-Item -ItemType Directory -Force '{DIR}' | Out-Null")
        scp(AGENT, "C:/Users/lab/pwreset-agent.exe")
        vm(f"Move-Item C:\\Users\\lab\\pwreset-agent.exe '{EXE}' -Force; [IO.File]::WriteAllText('{DIR}\\token', [Console]::In.ReadToEnd().Trim())", tok)
        print("  ", vm(f"& '{EXE}' --dir '{DIR}' enroll --server http://127.0.0.1:{PORT} --token-file '{DIR}\\token' --allow-http --reenroll 2>&1 | Select-Object -Last 1; Remove-Item '{DIR}\\token'"))
        vm(f"$a = New-ScheduledTaskAction -Execute cmd.exe -Argument '/c \"\"{EXE}\" --dir \"{DIR}\" run >> \"{DIR}\\run.log\" 2>&1\"'; "
           "$p = New-ScheduledTaskPrincipal -UserId SYSTEM -RunLevel Highest; "
           "$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0; "
           "Register-ScheduledTask -TaskName MyDMPwreset -Action $a -Principal $p -Settings $s -Force | Out-Null")
    else:
        scp(AGENT, "/tmp/pwreset-agent")
        vm("systemctl stop mydm-agent 2>/dev/null; "
           f"mkdir -p /opt/mdm-pwreset {DIR}; install -m 0755 /tmp/pwreset-agent {EXE}; rm -f /tmp/pwreset-agent")
        vm("sh -c 'umask 077; cat > /root/pwreset-token'", tok)
        print("  ", vm(f"{EXE} --dir {DIR} enroll --server http://127.0.0.1:{PORT} --token-file /root/pwreset-token --allow-http --reenroll 2>&1 | tail -1; rm -f /root/pwreset-token"))
        vm(f"printf '[Service]\\nExecStart={EXE} --dir {DIR} run\\nStandardOutput=append:{DIR}/run.log\\nStandardError=append:{DIR}/run.log\\n' "
           "> /run/systemd/system/mdm-pwreset-lab.service; systemctl daemon-reload")
    items = api("GET", f"/devices?device_group_id={gid}")["items"]
    check(len(items) == 1, "the branch agent enrolled")
    return items[0]["id"] if items else None


def main():
    tunnel = subprocess.Popen(["ssh", *OPTS, "-o", "ExitOnForwardFailure=yes", "-N", "-R", f"{PORT}:127.0.0.1:{PORT}", "lab@" + ip],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(4)
    try:
        run()
    finally:
        tunnel.terminate()
    print(f"== remote password reset on {OS}: {sum(results)} of {len(results)} passed")
    sys.exit(0 if results and all(results) else 1)


def run():
    copy_helper()
    # Before the enrollment: the agent sends its inventory then, and after that every six hours.
    old = {"ana": new_password(), "adminx": new_password()}
    for u in old:
        out = helper(op="create", user=u, password=old[u], admin=u == "adminx")
        check(out.endswith("created"), f"local account {u} made ({out[-80:]})")
    check(logon("ana", old["ana"]) == "0", "ana signs in with their own password")
    dev = setup()
    if not dev:
        return
    url = f"/devices/{dev}/password-resets"
    round_()

    def accounts():
        a = {x["name"]: x for x in api("GET", url).get("accounts") or []}
        return a if "ana" in a and "adminx" in a else None

    a = wait(accounts, 120)
    if not check(a, "the device reports both accounts"):
        print("  ", json.dumps(api("GET", url))[:600])
        return
    check(a["ana"]["admin"] is False and a["adminx"]["admin"] is True, "ana is a standard user, adminx an administrator")
    if WIN:
        vm("net accounts /lockoutthreshold:3 | Out-Null")
        for _ in range(4):
            r = logon("ana", "wrong-" + secrets.token_hex(4))
        r = logon("ana", old["ana"])
        check(r == "1909", f"wrong passwords locked ana out ({r})")

    help_, boss = Person("helpdesk"), Person("admin")

    def state_of(rid):
        return next((x for x in api("GET", url)["resets"] if x["id"] == rid), {})

    s, r = help_.call("POST", url, {"account": "ana", "reason": "lab: forgot it"})
    check(s == 403, f"refused without the helpdesk's second factor ({s})")
    s, r = help_.call("POST", url, {"account": "nobody-here", "reason": "lab", "second_factor": help_.factor()})
    check(s == 409, f"an account the device doesn't have is refused ({s})")
    s, r = help_.call("POST", url, {"account": "ana", "reason": "lab: forgot it", "second_factor": help_.factor()})
    if not check(s == 201 and r.get("password"), f"the helpdesk resets ana and sees the temporary password once ({s})"):
        print("  ", r)
        return
    temp, rid = r["password"], r["reset"]["id"]
    passwords.append(temp)
    check("password" not in state_of(rid) and temp not in json.dumps(api("GET", url)), "the password is not shown again")
    round_()
    x = wait(lambda: state_of(rid) if state_of(rid).get("status") != "sent" else None, 120) or state_of(rid)
    check(x.get("status") == "set", f"the device set it ({x.get('status')}: {x.get('detail')})")
    r = logon("ana", temp)
    check(r == "1907", f"the temporary password is right, but has to be changed first ({r})")
    r = logon("ana", old["ana"])
    check(r == "1326", f"the old password no longer works ({r})")
    mine = new_password()
    r = helper(op="change", user="ana", password=temp, new=mine)
    check(r in ("0", "changed"), f"ana chooses a new password ({r[-120:]})")
    check(logon("ana", mine) == "0", "ana signs in with it")
    x = wait(lambda: state_of(rid) if state_of(rid).get("status") == "changed" else None, 180) or state_of(rid)
    check(x.get("status") == "changed", f"the server hears that ana chose their own ({x.get('status')})")
    if WIN:
        e = vm("(Get-LocalUser ana).PasswordExpires")
        check(e == "", f"'password never expires' is back ({e or 'never'})")

    # An administrator account: a second admin has to approve.
    s, r = help_.call("POST", url, {"account": "adminx", "reason": "lab: admin account"})
    check(s == 202 and r["reset"]["status"] == "awaiting_approval" and not r.get("password"),
          f"a reset of adminx waits for a second admin ({s})")
    rid = r["reset"]["id"]
    check(logon("adminx", old["adminx"]) == "0", "nothing changed on the device meanwhile")
    s, r = help_.call("POST", f"{url}/{rid}/approve", {"second_factor": help_.factor()})
    check(s in (403, 409), f"whoever asked can't approve it ({s})")
    s, r = boss.call("POST", f"{url}/{rid}/approve", {"second_factor": boss.factor()})
    check(s == 200, f"another admin approves with their second factor ({s})")
    s, r = help_.call("POST", url, {"request_id": rid, "second_factor": help_.factor()})
    if check(s == 201 and r.get("password"), f"then the helpdesk carries it out ({s})"):
        passwords.append(r["password"])
        temp = r["password"]
        round_()
        wait(lambda: state_of(rid).get("status") != "sent", 120)
        r = logon("adminx", temp)
        check(r == "1907", f"adminx has to change the temporary password ({r})")

    # No password anywhere it could be read later. The agent is stopped: it locks files while it works.
    stop()
    if WIN:
        files = vm(f"Get-ChildItem '{DIR}' -Recurse -File -Exclude *.exe,*.lock | ForEach-Object {{ try {{ $s = [IO.File]::Open($_.FullName,'Open','Read','ReadWrite'); "
                   "(New-Object IO.StreamReader($s)).ReadToEnd(); $s.Close() } catch { 'UNREADABLE ' + $_.Exception.Message } }")
        print("  ", [l for l in files.splitlines() if l.startswith("UNREADABLE")])
    else:
        files = vm(f"find {DIR} -type f -exec cat {{}} +; journalctl --no-pager --since -30min")
    check(len(files) > 500 and "UNREADABLE" not in files and not any(p in files for p in passwords),
          f"no password in the agent's files ({len(files)} characters read)")
    logs = subprocess.run(["sh", "server/deploy/lab.sh", "logs", os.path.basename(LAB).replace(".lab-", "")], cwd=ROOT, capture_output=True)
    server = (logs.stdout + logs.stderr).decode("utf-8", "replace")
    check(logs.returncode == 0 and len(server) > 500, f"the server's logs were read ({len(server)} characters)")
    audit = json.dumps(api("GET", "/audit?limit=300"))
    check("device.password_reset.sent" in audit and not any(p in audit + server for p in passwords),
          "the resets are in the audit log; no password there or in the server's logs")


main()
