#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the agent itself closing listening ports on Windows (docs/design/listening-ports.md),
against the branch test server of `lab.sh up ports`.

    python server/deploy/lab-win-ports-agent-test.py <vm ip> <mdm-agent.exe> <scripts.json> <out folder> [restart]

`scripts.json` comes from the ignored test `print_the_windows_scripts` (see lab-win-ports-test.py);
only its reading and opening scripts are used here. The caller claims the VM, takes a snapshot and
goes back to it.

A second agent copy runs as SYSTEM through an SSH reverse tunnel. Steps: training closes nothing;
the group's setting closes everything but the policy's exceptions, with SSH among them; a new
exception opens its port; back to training opens everything; closed again, the device is
unenrolled and must leave no rule and no changed setting behind. Should SSH be closed by mistake,
a task on the VM opens the ports again after six minutes without a command from here.

With `restart` the VM restarts while its ports are closed, and the agent starts only four minutes
after Windows: the ports must be closed from the start, by Windows alone. Then the agent takes a
new exception and opens everything when the setting is turned off.
"""
import base64
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
KEY = os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519")
API, PORT = "http://127.0.0.1:25640/api/v1", 25641
ip, agent, scripts, OUT = sys.argv[1:5]
RESTART = sys.argv[5:] == ["restart"]
S = json.load(open(scripts, encoding="utf-8"))
admin = open(os.path.join(ROOT, ".lab-ports", "admin.txt")).read().strip()
GIT = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Git", "usr", "bin")
os.environ["PATH"] = GIT + os.pathsep + os.environ["PATH"]
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR", "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=4", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
DIR, BIN, LOG = r"C:\ProgramData\MDM-ports", r"C:\ProgramData\MDM-ports-bin\mdm-agent.exe", r"C:\ProgramData\MDM-ports-bin\run.log"
passed = failed = 0


def ok(good, what):
    global passed, failed
    passed, failed = passed + bool(good), failed + (not good)
    print("ok  " if good else "FAIL", what, flush=True)
    return bool(good)


def ssh(cmd, data=None, timeout=300):
    r = subprocess.run(["ssh", *OPTS, f"lab@{ip}", cmd], capture_output=True, timeout=timeout,
                       **({"input": data} if data is not None else {"stdin": subprocess.DEVNULL}))
    return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace").replace("\r", "").strip()


def vm(script, timeout=300):
    """Runs a script on the VM. Sent in parts: Windows' sshd hands on 4096 characters of input at most."""
    text = "$ProgressPreference='SilentlyContinue'; Set-Content C:\\Users\\lab\\alive 1; " + script
    data = base64.b64encode(b"\xef\xbb\xbf" + text.encode()).decode()
    parts = [data[i:i + 3000] for i in range(0, len(data), 3000)]
    for n, part in enumerate(parts):
        put = "$f='C:\\Users\\lab\\ports-run'; $in=[Console]::In.ReadToEnd().Trim(); "
        put += '[IO.File]::%sAllText("$f.b64",$in)' % ("Write" if n == 0 else "Append")
        if n == len(parts) - 1:
            put += '; [IO.File]::WriteAllBytes("$f.ps1",[Convert]::FromBase64String([IO.File]::ReadAllText("$f.b64")))'
        code, out = ssh("powershell -NoProfile -EncodedCommand " + base64.b64encode(put.encode("utf-16-le")).decode(), part.encode(), 120)
        if code:
            raise RuntimeError(f"sending a script: {out[-300:]}")
    code, out = ssh("powershell -NoProfile -ExecutionPolicy Bypass -File C:\\Users\\lab\\ports-run.ps1", None, timeout)
    if code:
        raise RuntimeError(f"on the VM: {out[-600:]}")
    return out


# Every task also starts with Windows, for the run with a restart.
BOOT = "$g=New-ScheduledTaskTrigger -AtStartup; "


def task(name, script):
    """Starts a script as SYSTEM on its own: SSH ends what it started when it goes."""
    b = base64.b64encode(b"\xef\xbb\xbf" + script.encode()).decode()
    vm(f"[IO.File]::WriteAllBytes('C:\\Users\\lab\\{name}.ps1',[Convert]::FromBase64String('{b}')); "
       f"$a=New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\\Users\\lab\\{name}.ps1'; "
       f"$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries; {BOOT}"
       f"Register-ScheduledTask -Force -TaskName {name} -Trigger $g -Action $a -Settings $s -User SYSTEM -RunLevel Highest | Out-Null; Start-ScheduledTask {name}")


def api(method, path, body=None):
    req = urllib.request.Request(API + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + admin, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{method} {path}: {e.code} {e.read().decode('utf-8', 'replace')[:300]}") from None


def up(port):
    try:
        socket.create_connection((ip, port), 3).close()
        return True
    except OSError:
        return False


def ping():
    return "TTL=" in subprocess.run(["ping", "-n", "1", "-w", "2000", ip], capture_output=True, text=True).stdout


def login():
    try:
        return ssh("hostname", None, 60)[0] == 0
    except subprocess.TimeoutExpired:
        return False


def until(secs, cond):
    end = time.time() + secs
    while time.time() < end:
        try:
            if cond():
                return True
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            pass
        time.sleep(5)
    return False


def section():
    return ((api("GET", f"/devices/{dev}/inventory").get("sections") or {}).get("listening_ports") or {}).get("data") or {}


def ports():
    return {(p["protocol"], p["port"]): p for p in section().get("ports", [])}


def firewall():
    v = json.loads(vm(S["read"]))
    return {k: v[k] for k in ("policy", "logs", "mine", "active")}


def same(a, b):
    """Nothing of MyDM left, and every setting as it was."""
    return not b["mine"] and all(a[k] == b[k] for k in ("policy", "logs", "active"))


def tunnel():
    return subprocess.Popen(["ssh", *OPTS, "-o", "ExitOnForwardFailure=yes", "-N", "-R", f"{PORT}:127.0.0.1:{PORT}", f"lab@{ip}"], stdin=subprocess.DEVNULL)


def rule(name, **more):
    return {"name": name, "protocol": "tcp", **more}


dev, t = None, None
os.makedirs(OUT, exist_ok=True)
try:
    print("     agents already on the VM:", vm("@(Get-Service *MyDM*,*mdm-agent* -ErrorAction SilentlyContinue | ForEach-Object { \"$($_.Name) $($_.Status)\" }) -join ', '") or "none", flush=True)
    before = firewall()
    json.dump(before, open(os.path.join(OUT, "agent-before.json"), "w"), indent=1)
    if before["mine"]:
        raise RuntimeError("the VM already has MyDM's rules")
    listen = "$l=New-Object Net.Sockets.TcpListener([Net.IPAddress]::Any,%d); $l.Start(); while($true){$l.AcceptTcpClient().Close()}"
    for p in (9100, 9200):
        task(f"l{p}", listen % p)
        vm(f"New-NetFirewallRule -Name lab-{p} -DisplayName lab-{p} -Direction Inbound -Action Allow -Protocol TCP -LocalPort {p} | Out-Null")
    vm("New-NetFirewallRule -Name lab-ping -DisplayName lab-ping -Direction Inbound -Action Allow -Protocol ICMPv4 -IcmpType 8 | Out-Null")
    task("guard", "$a='C:\\Users\\lab\\alive'; while ($true) { Start-Sleep 5; if (((Get-Date)-(Get-Item $a).LastWriteTime).TotalSeconds -gt 360) { "
         "Stop-ScheduledTask MdmPortsLab; Get-Process mdm-agent -ErrorAction SilentlyContinue | Where-Object Path -eq '" + BIN + "' | Stop-Process -Force; "
         + S["open"] + "; Set-Content C:\\Users\\lab\\guard-opened 1; break } }")
    ok(until(30, lambda: up(9100) and up(9200) and ping()), "before: every port answers, and ping")

    t = tunnel()
    vm("New-Item -ItemType Directory -Force C:\\ProgramData\\MDM-ports-bin | Out-Null")
    subprocess.run(["scp", "-q", *OPTS, agent, f"lab@{ip}:C:/ProgramData/MDM-ports-bin/mdm-agent.exe"], check=True, timeout=600)
    run = int(time.time())
    api("PATCH", "/settings", {"values": {"agent.poll_interval_secs": 60, "devices.poll_secs": 60}})
    group = api("POST", "/device-groups", {"name": f"ports-{run}"})["id"]
    pol = api("POST", "/policies", {"name": f"ports-{run}"})["id"]

    def publish(rules):
        v = api("POST", f"/policies/{pol}/versions", {"settings": [{"type": "desktop.port_exceptions@1", "value": {"rules": rules}}]})["version"]
        api("PUT", f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": v, "priority": 10}]})

    def harden(mode):
        api("PATCH", f"/settings/groups/{group}", {"values": {"ports.hardening": mode}})

    # KeyIso runs in lsass.exe with other services and has no identity of its own: refused without ports.
    first = [rule("Remote access", ports=["22"], service="sshd"), rule("Web", ports=["9100"], program="powershell.exe"),
             rule("Shared", service="KeyIso")]
    publish(first)
    token = api("POST", "/enrollment-tokens", {"platform": "windows", "device_group_id": group})["token"]
    print("    ", vm(f"& '{BIN}' --dir '{DIR}' enroll --server http://127.0.0.1:{PORT} --token {token} --allow-http 2>&1 | Out-String")[-160:], flush=True)
    dev = next(d["id"] for d in api("GET", f"/devices?device_group_id={group}")["items"])
    vm(f"Set-Content C:\\ProgramData\\MDM-ports-bin\\run.cmd 'set RUST_LOG=info','\"{BIN}\" --dir \"{DIR}\" run > \"{LOG}\" 2>&1'; "
       "$a=New-ScheduledTaskAction -Execute cmd.exe -Argument '/c C:\\ProgramData\\MDM-ports-bin\\run.cmd'; "
       "$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries; " + BOOT + "$g.Delay='PT4M'; "
       "Register-ScheduledTask -Force -TaskName MdmPortsLab -Trigger $g -Action $a -Settings $s -User SYSTEM -RunLevel Highest | Out-Null; Start-ScheduledTask MdmPortsLab")
    ok(until(200, lambda: section().get("mode") == "train" and ("tcp", 9200) in ports()), "training: the server lists the device's ports")
    ok(up(9100) and up(9200) and ping(), "training: nothing is closed")

    def closed():
        return not up(9200) and not ping()

    began = time.time()
    harden("enforce")
    ok(until(300, closed), "closing: the port without an exception and ping stop answering")
    print(f"     closed {time.time() - began:.0f} s after the setting changed", flush=True)
    ok(login(), "closed: a new SSH sign-in works, by the exception for the service sshd")
    ok(up(9100), "closed: the port with an exception for its program answers")
    ok(until(200, lambda: section().get("mode") == "enforce"), "closed: the device reports it")
    s, p = section(), ports()
    ok(not s.get("problem"), f"closed: without a problem ({s.get('problem')})")
    ok(p.get(("tcp", 9200), {}).get("state") == "closed" and p.get(("tcp", 9100), {}).get("state") == "open" and p.get(("tcp", 22), {}).get("state") == "open",
       "closed: the server shows which ports are open and closed")
    w = s.get("warnings") or []
    ok(len(w) == 1 and "KeyIso" in w[0] and "lsass.exe" in w[0], f"closed: the exception for a shared program is refused, and said so ({w})")
    ok("lsass" not in vm("Get-NetFirewallRule -PolicyStore localhost -Name 'MyDM-ports-*' | Get-NetFirewallApplicationFilter | ForEach-Object Program | Out-String").lower(),
       "closed: no rule opens lsass.exe")
    ok(t.poll() is None, "closed: the connection made before goes on")

    if RESTART:
        started = "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('s')"
        was = vm(started)
        vm("shutdown.exe /r /f /t 5")
        time.sleep(5)
        t.terminate()
        # Tried all the way through: a port that opens for a few seconds at the start counts too.
        answered, end, back = set(), time.time() + 600, False
        while time.time() < end and not back:
            answered |= {what for what, there in (("9200", up(9200)), ("ping", ping())) if there}
            if up(22):
                try:
                    back = vm(started) != was
                except (RuntimeError, subprocess.SubprocessError):
                    pass
        ok(back, "restarted: a new SSH sign-in works, by its exception")
        here = ("$p=@(Get-NetTCPConnection -State Listen -LocalPort 9100,9200 -ErrorAction SilentlyContinue).LocalPort | Sort-Object -Unique; "
                "$a=@(Get-Process mdm-agent -ErrorAction SilentlyContinue).Count; \"$($p -join ',') agents=$a\"")
        seen = ""
        for _ in range(12):
            seen = vm(here)
            if seen.startswith("9100,9200"):
                break
            time.sleep(4)
        answered |= {what for what, there in (("9200", up(9200)), ("ping", ping())) if there}
        web, again = up(9100), vm(here)
        ok(seen == again == "9100,9200 agents=0", f"restarted: both programs listen, and the agent hasn't started yet ({again})")
        ok(not answered, f"restarted: the closed port and ping never answered, from the shutdown on ({', '.join(sorted(answered)) or 'none'})")
        ok(web, "restarted: the port with an exception for its program answers")
        t = tunnel()
        ok(until(400, lambda: vm(here).endswith("agents=1")), "restarted: the agent runs again")
        time.sleep(60)
        ok(closed() and login(), "and changes nothing: still closed, SSH still open")

    publish([*first, rule("Second", ports=["9200"])])
    ok(until(300, lambda: up(9200)), "a new exception in the policy opens its port")
    ok(not ping() and login(), "and nothing else")
    publish(first)
    ok(until(300, closed), "the exception taken out: closed again")

    harden("train")
    ok(until(300, lambda: up(9200) and ping()), "turned off: everything answers again")
    ok(until(200, lambda: section().get("mode") == "train"), "turned off: the device reports it")
    now = firewall()
    ok(not now["mine"] and now["policy"] == before["policy"], "turned off: no rule left, the policy as it was found")

    if RESTART:
        raise SystemExit
    harden("enforce")
    ok(until(300, closed), "closed once more, for the unenroll")
    api("POST", f"/devices/{dev}/commands", {"type": "unenroll", "params": {"keep_agent": True}})
    ok(until(400, lambda: up(9200) and ping()), "unenrolled while closed: everything answers again")
    ok(until(120, lambda: vm(f"Test-Path '{DIR}\\state.json'") == "False"), "the enrollment is forgotten")
    after = firewall()
    json.dump(after, open(os.path.join(OUT, "agent-after.json"), "w"), indent=1)
    ok(same(before, after), "unenrolled: no rule left, policy and log settings as they were found")
    ok(api("GET", f"/devices/{dev}")["status"] == "retired", "the server retired it")
    ok(vm("Test-Path C:\\Users\\lab\\guard-opened") == "False", "the VM never had to open its ports by itself")
except SystemExit:
    ok(vm("Test-Path C:\\Users\\lab\\guard-opened") == "False", "the VM never had to open its ports by itself")
except Exception as e:  # noqa: BLE001
    ok(False, f"stopped: {type(e).__name__} {e}")
    # Closed out: the VM opens again by itself, then says why.
    until(600, login)
finally:
    try:
        open(os.path.join(OUT, "agent.log"), "w", encoding="utf-8").write(vm(f"Get-Content '{LOG}' -Tail 400 -Encoding UTF8 -ErrorAction SilentlyContinue | Out-String -Width 400"))
        open(os.path.join(OUT, "agent-firewall.json"), "w").write(vm(S["read"]))
    except Exception as e:  # noqa: BLE001
        print("     no log:", e)
    if t:
        t.terminate()
    print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
