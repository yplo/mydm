# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only (docs/design/app-elevation.md, "Tried on Windows 11"): can the agent give one program
administrator rights for a standard user without touching their groups, and does a redirect in
Image File Execution Options keep Windows' administrator prompt away?

    powershell -File scripts/with-build-lock.ps1 python agent/spikes/app-elevation/run.py

Claims mdm-win11, takes a snapshot, runs the trials and reverts. Prints what happened.
"""
import base64, os, re, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
KEY = r"F:\Development\mydm\.lab\vm_ed25519"
VMRUN = r"C:\Program Files\VMware\VMware Workstation\vmrun.exe"
VMS = r"E:\VirtualMachines\mydm-lab"
VMX, CLAIM, SNAP = VMS + r"\mdm-win11\mdm-win11.vmx", VMS + r"\mdm-win11.claim", "app-elevation-spike"
SSH = [r"C:\Program Files\Git\usr\bin\ssh.exe", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "LogLevel=ERROR",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
P = r"C:\Program Files\ElevSpike"
ip = ""


def vmrun(*a, check=True):
    r = subprocess.run([VMRUN, *a], capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"vmrun {a[0]}: {r.stdout}{r.stderr}")
    return r.stdout


def address():
    """The VM's address from VMware's DHCP leases, once it answers over SSH."""
    global ip
    mac = re.search(r'ethernet0\.generatedAddress = "([^"]+)"', open(VMX, encoding="utf-8", errors="replace").read()).group(1).lower()
    text = open(r"C:\ProgramData\VMware\vmnetdhcp.leases", encoding="utf-8", errors="replace").read()
    for a in dict.fromkeys([m.group(1) for m in re.finditer(r"lease ([\d.]+) \{(.*?)\n\}", text, re.S) if mac in m.group(2).lower()][::-1]):
        ip = a
        if "ready" in vm("'ready'", timeout=20):
            return True
    return False


def vm(cmd, stdin=None, timeout=120):
    enc = base64.b64encode(("$ProgressPreference='SilentlyContinue';" + cmd).encode("utf-16-le")).decode()
    r = subprocess.run(SSH + [f"lab@{ip}", "powershell -NoProfile -EncodedCommand " + enc], capture_output=True, timeout=timeout,
                       **({"input": stdin} if stdin else {"stdin": subprocess.DEVNULL}))
    return (r.stdout + r.stderr).decode("utf-8", "replace").replace("\r", "").strip()


def wait(what, check, secs):
    end = time.time() + secs
    while time.time() < end:
        try:
            if v := check():
                return v
        except Exception:  # noqa: BLE001  the VM restarts
            pass
        time.sleep(4)
    raise RuntimeError("timed out: " + what)


def task(user, exe, args):
    who = "-UserId SYSTEM -RunLevel Highest" if user == "SYSTEM" else f"-UserId {user} -LogonType Interactive -RunLevel Limited"
    arg = f"-Argument '{args}'" if args else ""
    return vm(f"Register-ScheduledTask -Force -TaskName ElevSpike -Principal (New-ScheduledTaskPrincipal {who}) "
              f"-Action (New-ScheduledTaskAction -Execute '{exe}' {arg}) | Out-Null; Start-ScheduledTask ElevSpike; "
              "$c=0; 1..12 | % { Start-Sleep -Milliseconds 500; if (Get-Process consent -ErrorAction SilentlyContinue) { $c=1 } }; \"prompt shown: $c\"; "
              "Get-Process consent -ErrorAction SilentlyContinue | Stop-Process -Force; Unregister-ScheduledTask ElevSpike -Confirm:$false")


def out(name):
    return vm(f"Get-Content 'C:\\ElevSpike\\out\\{name}' -ErrorAction SilentlyContinue; Remove-Item 'C:\\ElevSpike\\out\\{name}' -ErrorAction SilentlyContinue") or "(nothing)"


def say(title, *texts):
    print(f"\n=== {title}", *texts, sep="\n", flush=True)


def trials():
    wait("ssh", address, 300)
    print(vm("(Get-ComputerInfo OsName,OsBuildNumber | Out-String).Trim(); 'ConsentPromptBehaviorUser=' + (Get-ItemProperty HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System).ConsentPromptBehaviorUser"))
    vm(f"New-Item -ItemType Directory -Force '{P}','C:\\ElevSpike\\out' | Out-Null; icacls C:\\ElevSpike\\out /grant '*S-1-1-0:(OI)(CI)M' | Out-Null")
    names = ("Target.cs", "Launch.cs", "Starter.cs", "admin.manifest")
    line = " ".join(base64.b64encode(open(os.path.join(HERE, f), "rb").read()).decode() for f in names)  # one line: waiting for the end of the input hangs
    vm("$b = [Console]::In.ReadLine().Split(' '); $i = 0; foreach ($f in '" + "','".join(names) + "') { [IO.File]::WriteAllBytes(\"C:\\ElevSpike\\$f\", [Convert]::FromBase64String($b[$i])); $i++ }",
       stdin=(line + "\n").encode())
    csc = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    print(vm(f"cd C:\\ElevSpike; & {csc} /nologo /target:winexe /win32manifest:admin.manifest '/out:{P}\\target.exe' Target.cs; "
             f"& {csc} /nologo /target:winexe '/out:{P}\\launch.exe' Launch.cs; & {csc} /nologo /platform:x64 '/out:{P}\\starter.exe' Starter.cs; "
             f"Copy-Item '{P}\\target.exe' C:\\Users\\Public\\target.exe; (Get-ChildItem '{P}').Name -join ', '"))
    # A standard user, signed in on the screen. The password lives only in the VM and goes with the snapshot.
    vm("$p = 'Aa1!' + [guid]::NewGuid(); New-LocalUser std -Password (ConvertTo-SecureString $p -AsPlainText -Force) | Out-Null; "
       "Add-LocalGroupMember -SID S-1-5-32-545 -Member std -ErrorAction SilentlyContinue; $w='HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon'; "
       "Set-ItemProperty $w AutoAdminLogon '1'; Set-ItemProperty $w DefaultUserName std; Set-ItemProperty $w DefaultDomainName $env:COMPUTERNAME; Set-ItemProperty $w DefaultPassword $p; "
       "Set-ItemProperty HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System EnableFirstLogonAnimation 0; shutdown /r /t 2")
    time.sleep(20)
    wait("std signed in", lambda: "std" in vm("(Get-Process explorer -IncludeUserName -ErrorAction SilentlyContinue).UserName", timeout=20), 300)
    time.sleep(10)
    task("std", "reg.exe", r"add HKCU\ElevSpikeMark /f")
    admins = "(Get-LocalGroupMember -SID S-1-5-32-544).Name -join ', '"
    say("administrators before", vm(admins))
    for tag, opts in (("plain", ""), ("nochild", "nochild"), ("less", "less")):
        task("SYSTEM", P + r"\starter.exe", f'"{P}\\target.exe" {tag} {opts}')
        say(f"started by SYSTEM as the standard user: {tag}", out(f"starter-{tag}.txt"), out(f"target-{tag}.txt"))
    say("administrators after", vm(admins))
    open_it = f"-NoProfile -Command \"Start-Process ''{P}\\target.exe'' click\""
    say("person opens it, no redirect", task("std", "powershell.exe", open_it), "launcher: " + out("launch.txt"), "program: " + out("target-click.txt"))
    k = r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\target.exe"
    vm(f"New-Item '{k}\\MyDM' -Force | Out-Null; Set-ItemProperty '{k}' UseFilter 1 -Type DWord; Set-ItemProperty '{k}\\MyDM' FilterFullPath '{P}\\target.exe'; Set-ItemProperty '{k}\\MyDM' Debugger '\"{P}\\launch.exe\"'")
    say("person opens it, with the redirect", task("std", "powershell.exe", open_it), "launcher: " + out("launch.txt"), "program: " + out("target-click.txt"))
    other = open_it.replace(P, r"C:\Users\Public")
    say("a copy in another folder, with the redirect", task("std", "powershell.exe", other), "launcher: " + out("launch.txt"), "program: " + out("target-click.txt"))
    for tag, opts in (("redirected", ""), ("debug", "debug nochild")):
        task("SYSTEM", P + r"\starter.exe", f'"{P}\\target.exe" {tag} {opts}')
        say(f"SYSTEM starts it while the redirect is on: {tag}", out(f"starter-{tag}.txt"), "launcher: " + out("launch.txt"), "program: " + out(f"target-{tag}.txt"))
    say("Defender", vm("Get-MpThreatDetection -ErrorAction SilentlyContinue | Select-Object -First 5 | Format-List Resources,ThreatID; 'end'"))


if VMX.lower() in vmrun("list").lower():
    sys.exit("mdm-win11 is running")
locks = [os.path.join(d, f) for d, _, fs in os.walk(os.path.dirname(VMX)) if d.endswith(".lck") for f in fs]
for f in locks:
    m = re.match(r"(\d+)-\d+\(", open(f, errors="replace").read() or "")
    if m and m.group(1) in subprocess.run(["tasklist", "/FI", f"PID eq {m.group(1)}", "/NH"], capture_output=True, text=True).stdout:
        sys.exit("mdm-win11 is open in " + f)
os.mkdir(CLAIM)  # fails when another job claimed the VM
open(os.path.join(CLAIM, "owner"), "w").write("feature/app-elevation: agent/spikes/app-elevation/run.py\n")
snapped = started = False
try:
    vmrun("snapshot", VMX, SNAP)
    snapped = True
    vmrun("start", VMX, "nogui")
    started = True
    trials()
finally:
    if started:
        vmrun("stop", VMX, "hard", check=False)
        time.sleep(5)
    if snapped:
        print(vmrun("revertToSnapshot", VMX, SNAP, check=False), vmrun("deleteSnapshot", VMX, SNAP, check=False))
    os.remove(os.path.join(CLAIM, "owner"))
    os.rmdir(CLAIM)
    print("cleaned up; snapshots:", vmrun("listSnapshots", VMX, check=False))
