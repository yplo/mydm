#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: closing listening ports on Windows (docs/design/listening-ports.md) with the scripts the agent
runs, on the VM `mdm-win11`, which goes back to how it was found.

    cargo test -p mdm-agent --lib -- print_the_windows_scripts --ignored --nocapture | sed -n 's/^SCRIPTS //p' > scripts.json
    powershell -File scripts/with-build-lock.ps1 python server/deploy/lab-win-ports-test.py scripts.json out

Checks from this PC that a port with an exception answers while others don't, that the VM still gets
out, that a block rule made on the PC still blocks, that ping stops, and that everything is back
after opening again. The firewall's log goes to the folder `out`.
"""
import base64
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
LAB = os.environ.get("LAB") or os.path.join(ROOT, "..", "mydm", ".lab")
KEY = os.path.join(LAB, "vm_ed25519")
VMRUN = os.environ.get("VMRUN") or next(
    (p for p in (os.path.join(os.environ.get(v, ""), "VMware", "VMware Workstation", "vmrun.exe")
                 for v in ("ProgramFiles", "ProgramFiles(x86)")) if os.path.exists(p)), "vmrun")
VMS = os.environ.get("LAB_VMS", r"E:\VirtualMachines\mydm-lab")
VM = os.environ.get("VM", "mdm-win11")
VMX, CLAIM, SNAP = os.path.join(VMS, VM, VM + ".vmx"), os.path.join(VMS, VM + ".claim"), "ports-before"
OUT = sys.argv[2]
S = json.load(open(sys.argv[1], encoding="utf-8"))
# Git's ssh: Windows' own ignores the key file, which other accounts may read.
os.environ["PATH"] = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Git", "usr", "bin") + os.pathsep + os.environ["PATH"]
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
passed = failed = 0


def ok(good, what):
    global passed, failed
    passed, failed = passed + bool(good), failed + (not good)
    print("ok  " if good else "FAIL", what, flush=True)


def vmrun(*args, check=True):
    r = subprocess.run([VMRUN, "-T", "ws", *args], capture_output=True, text=True, timeout=600)
    if check and r.returncode:
        raise RuntimeError(f"vmrun {args[0]}: {(r.stdout + r.stderr).strip()}")
    return (r.stdout + r.stderr).strip()


def in_use():
    if VMX.lower() in vmrun("list").lower():
        return "it is running"
    for d, _, files in os.walk(os.path.dirname(VMX)):
        for f in (f for f in files if f.endswith(".lck")):
            m = re.search(r"(\d+)-\d+\(vm", open(os.path.join(d, f), "rb").read().decode("latin1"))
            if m and f'"{m.group(1)}"' in subprocess.run(["tasklist", "/fo", "csv", "/fi", f"PID eq {m.group(1)}"],
                                                         capture_output=True, text=True).stdout:
                return f"process {m.group(1)} holds it"
    return None


def address():
    mac = re.search(r'ethernet0\.(?:generatedAddress|address) = "([^"]+)"', open(VMX, encoding="utf-8", errors="replace").read()).group(1)
    leases = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "VMware", "vmnetdhcp.leases")
    for _ in range(60):
        found = [vmrun("getGuestIPAddress", VMX, check=False)]
        if os.path.exists(leases):
            text = open(leases, encoding="utf-8", errors="replace").read()
            found += [m.group(1) for m in re.finditer(r"lease ([\d.]+) \{(.*?)\n\}", text, re.S) if mac.lower() in m.group(2).lower()][::-1]
        for a in found:
            if re.fullmatch(r"[\d.]+", a) and subprocess.run(["ssh", *OPTS, f"lab@{a}", "hostname"], capture_output=True,
                                                             stdin=subprocess.DEVNULL, timeout=60).returncode == 0:
                return a
        time.sleep(10)
    raise RuntimeError("the VM didn't answer over SSH within ten minutes")


def vm(cmd, timeout=400):
    # Through a file: the scripts are longer than a command line may be once encoded.
    text = "$ProgressPreference='SilentlyContinue'; " + cmd
    # In parts: Windows' sshd hands a program no more than 4096 characters of input and then waits.
    data = base64.b64encode(b"\xef\xbb\xbf" + text.encode()).decode()
    parts = [data[i:i + 3000] for i in range(0, len(data), 3000)]
    for n, part in enumerate(parts):
        put = "$f='C:\\Users\\lab\\ports-run'; $in=[Console]::In.ReadToEnd().Trim(); "
        put += "[IO.File]::WriteAllText(\"$f.b64\",$in)" if n == 0 else "[IO.File]::AppendAllText(\"$f.b64\",$in)"
        if n == len(parts) - 1:
            put += "; [IO.File]::WriteAllBytes(\"$f.ps1\",[Convert]::FromBase64String([IO.File]::ReadAllText(\"$f.b64\")))"
        enc = base64.b64encode(put.encode("utf-16-le")).decode()
        subprocess.run(["ssh", *OPTS, f"lab@{IP}", "powershell -NoProfile -EncodedCommand " + enc], check=True, timeout=120,
                       capture_output=True, input=part.encode())
    r = subprocess.run(["ssh", *OPTS, f"lab@{IP}", "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\Users\\lab\\ports-run.ps1"],
                       capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout)
    out = r.stdout.decode("utf-8", "replace").strip()
    if r.returncode or r.stderr.strip():
        raise RuntimeError(f"on the VM: {out[-400:]} {r.stderr.decode('utf-8', 'replace')[-600:]}")
    return out


def up(port):
    try:
        socket.create_connection((IP, port), 3).close()
        return True
    except OSError:
        return False


def ping():
    return "TTL=" in subprocess.run(["ping", "-n", "1", "-w", "2000", IP], capture_output=True, text=True).stdout


OUTWARDS = ("$g=(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Select-Object -First 1).NextHop; $c=New-Object Net.Sockets.TcpClient; "
            "try { $c.ConnectAsync($g,%d).Wait(4000) } catch { $false }")

WHY = ("Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name,Enabled,DefaultInboundAction,AllowLocalFirewallRules | Format-Table | Out-String; "
       "Get-NetFirewallRule -PolicyStore ActiveStore -Name 'MyDM-ports-*','lab-9*' -ErrorAction SilentlyContinue | "
       "Select-Object Name,PolicyStoreSource,Enabled,Action,PrimaryStatus,EnforcementStatus | Format-Table | Out-String -Width 200; sc.exe qsidtype sshd")
started = snapped = False
why = in_use()
if why:
    sys.exit(f"{VM} is in use: {why}")
os.makedirs(OUT, exist_ok=True)
os.mkdir(CLAIM)  # fails when another job claimed the VM
open(os.path.join(CLAIM, "owner"), "w").write("feature/listening-ports: lab-win-ports-test.py\n")
try:
    vmrun("snapshot", VMX, SNAP)
    snapped = True
    vmrun("start", VMX, "nogui")
    started = True
    IP = address()
    listen = "$l=New-Object Net.Sockets.TcpListener([Net.IPAddress]::Any,%d); $l.Start(); while($true){$l.AcceptTcpClient().Close()}"
    for p in (9100, 9200):
        # Through a scheduled task: SSH ends what it started when it goes.
        vm(f"[IO.File]::WriteAllText('C:\\Users\\lab\\l{p}.ps1','{listen % p}'); $a=New-ScheduledTaskAction -Execute powershell.exe "
           f"-Argument '-NoProfile -ExecutionPolicy Bypass -File C:\\Users\\lab\\l{p}.ps1'; Register-ScheduledTask -Force -TaskName l{p} "
           f"-Action $a -User SYSTEM -RunLevel Highest | Out-Null; Start-ScheduledTask l{p}; New-NetFirewallRule -Name lab-{p} -DisplayName lab-{p} "
           f"-Direction Inbound -Action Allow -Protocol TCP -LocalPort {p} | Out-Null")
    vm("New-NetFirewallRule -Name lab-ping -DisplayName lab-ping -Direction Inbound -Action Allow -Protocol ICMPv4 -IcmpType 8 | Out-Null; "
       "New-NetFirewallRule -Name lab-out -DisplayName lab-out -Direction Outbound -Action Block -Protocol TCP -RemotePort 5353 | Out-Null")
    time.sleep(5)
    before = json.loads(vm(S["read"]))
    json.dump(before, open(os.path.join(OUT, "read.json"), "w"), indent=1)
    ports = {(x["protocol"], x["port"]): x for x in before["listeners"]}
    ok(("tcp", 9100) in ports and ports["tcp", 9100]["program"].lower() == "powershell.exe" and ports["tcp", 9100]["path"], "the program behind a port, with its path")
    ok("sshd" in ports["tcp", 22]["services"], "the service behind a port")
    vm(S["log_on"])
    ok(up(9100) and up(9200) and ping(), "training: every port answers, and ping")
    # What the agent does (ports::windows::by_program): a service without an identity of its own gets a
    # rule for its program.
    plain = {k.lower(): v for k, v in before["plain"].items()}.get("sshd")
    print("     sshd " + (f"has no service identity, so the rule names {plain}" if plain else "has a service identity"), flush=True)
    if plain:
        path = re.match(r'"([^"]+)"|(.*?\.exe)', plain, re.I)
        for k in ("close", "again"):
            S[k] = [s.replace(" -Service 'sshd'", f" -Program '{path.group(1) or path.group(2)}'") for s in S[k]]
    for i, s in enumerate(S["close"][:-1]):
        t = time.time()
        vm(s)
        print(f"     step {i + 1} of closing took {time.time() - t:.0f} s", flush=True)
    # The closing itself runs on its own: were the way in closed too, the VM opens again after four
    # minutes and says what the firewall held.
    guard = ("$d='C:\\Users\\lab'; Start-Transcript $d\\close.txt | Out-Null; $t=Get-Date; try { " + S["close"][-1] + " } catch { \"$_\" }; "
             "\"closing took $([int]((Get-Date)-$t).TotalSeconds) s\"; " + WHY + "; Stop-Transcript | Out-Null; 'done' | Set-Content $d\\closed; "
             "for ($i=0; $i -lt 48 -and -not (Test-Path $d\\keep); $i++) { Start-Sleep 5 }; "
             "if (-not (Test-Path $d\\keep)) { " + S["open"] + "; 'opened' | Set-Content $d\\opened }")
    vm("[IO.File]::WriteAllText('C:\\Users\\lab\\guard.ps1',[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"
       + base64.b64encode(guard.encode()).decode() + "'))); $a=New-ScheduledTaskAction -Execute powershell.exe -Argument "
       "'-NoProfile -ExecutionPolicy Bypass -File C:\\Users\\lab\\guard.ps1'; Register-ScheduledTask -Force -TaskName guard -Action $a "
       "-User SYSTEM -RunLevel Highest | Out-Null; Start-ScheduledTask guard")
    came, end = None, time.time() + 660
    while time.time() < end and not came:
        time.sleep(10)
        try:
            came = vm("if (Test-Path C:\\Users\\lab\\opened) { 'opened' } elseif (Test-Path C:\\Users\\lab\\closed) { "
                      "'x' | Set-Content C:\\Users\\lab\\keep; 'closed' }", 90)
        except Exception:  # noqa: BLE001
            pass
    text = vm("Get-Content C:\\Users\\lab\\close.txt | Out-String -Width 300")
    open(os.path.join(OUT, "close.txt"), "w", encoding="utf-8").write(text)
    print("     " + next((x for x in text.splitlines() if x.startswith("closing took")), "closing didn't end"), flush=True)
    if came != "closed":
        raise RuntimeError("the way in with an exception was closed too, see close.txt")
    now = json.loads(vm(S["read"]))["active"]
    ok(all(p["inbound"] == "Block" and p["local"] == "False" for p in now), "closed: Windows says the rules are in effect: "
       + ", ".join(f"{p['name']} {p['inbound']} local={p['local']}" for p in now))
    if up(9200):
        why = vm("gpresult /scope computer /r 2>&1 | Out-String; Get-NetFirewallProfile -PolicyStore RSOP | Out-String; " + WHY)
        open(os.path.join(OUT, "why-open.txt"), "w", encoding="utf-8").write(why)
    ok(up(9100), "closed: the port with an exception for its program answers")
    ok(not up(9200), "closed: the other port doesn't, although the PC has a rule of its own for it")
    ok(not ping(), "closed: no ping")
    ok(up(22), "closed: the exception for a service works")
    ok(vm(OUTWARDS % 53) == "True", "closed: the VM still gets out")
    copies = vm("@(Get-NetFirewallRule -PolicyStore localhost -Name 'MyDM-ports-1-copy-*' | ForEach-Object { \"$($_.DisplayName) $($_.Direction) $($_.Action)\" }) -join ';'")
    ok("lab-out Outbound Block" in copies, "closed: a block rule made on the PC is kept: " + copies[:200])
    vm("ipconfig /renew | Out-Null", 300)
    ok(up(22), "closed: DHCP still renews the address")
    for s in S["again"]:
        vm(s)
    left = vm("@(Get-NetFirewallRule -PolicyStore localhost -Name 'MyDM-ports-1-*' -ErrorAction SilentlyContinue).Count")
    ok(left == "0" and up(9100) and not up(9200), "new rules replace the old ones")
    after = json.loads(vm(S["read"]))
    json.dump(after, open(os.path.join(OUT, "closed.json"), "w"), indent=1)
    log = vm("Get-Content -Path \"$env:SystemRoot\\System32\\LogFiles\\Firewall\\pfirewall.log\" | Where-Object { $_ -like '#*' -or $_ -match ' (9100|9200) ' }")
    open(os.path.join(OUT, "pfirewall.log"), "w", encoding="utf-8").write(log)
    ok(re.search(r" ALLOW TCP .* 9100 .*RECEIVE", log) and re.search(r" DROP TCP .* 9200 .*RECEIVE", log), "the log has the used port and the dropped one")
    vm(S["open"])
    vm(S["log_off"])
    time.sleep(5)
    ok(up(9200) and ping(), "opened again: everything answers")
    end = json.loads(vm(S["read"]))
    ok(end["policy"] == before["policy"] and end["logs"] == before["logs"] and not end["mine"], "the firewall is as it was found")
except Exception as e:  # noqa: BLE001
    ok(False, f"stopped: {e}")
finally:
    if started:
        vmrun("stop", VMX, "hard", check=False)
        time.sleep(5)
    if snapped:
        vmrun("revertToSnapshot", VMX, SNAP, check=False)
        vmrun("deleteSnapshot", VMX, SNAP, check=False)
    shutil.rmtree(CLAIM, ignore_errors=True)
    print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
