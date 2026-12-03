#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the three Windows policy templates on the Windows 11 lab VM (schema/templates).

Uses its own server (default API http://127.0.0.1:8180, device API on :8181, e.g. lab-run.sh with
LAB=<worktree>/.lab, MDM_API_LISTEN=127.0.0.1:8180, MDM_DEVICE_LISTEN=0.0.0.0:8181 and its own
database) and a second agent instance on the VM with its own state directory
(C:\\ProgramData\\MDM-templates), run by hand with `sync`, so the VM's real enrollment, service
and vault state are not touched.

  1. creates a policy from each template the way the console does (create + publish v1) and
     assigns all three to a new group;
  2. records what is installed and set on the VM, copies the agent, enrolls the second instance
     and syncs;
  3. checks the Store apps and programs are gone (for all users and from the image), the
     OneDrive setup entry is out of the default profile, the policy values are in place and the
     telemetry services are disabled, and every setting reports applied or compliant;
  4. checks a second sync has nothing left to remove;
  5. unenrolls the second instance (--cleanup): policy values and services come back, removed
     apps stay removed.

OneDrive is installed per user: sign the lab user in on the VM first (an interactive session,
not SSH), or its removal stays pending. 24/24 on the Windows 11 VM, 29 Nov 2026.

--signin also restarts the VM with a temporary autologon for the lab user (password from
win-lab.pass, sent over standard input) and checks the Start and taskbar pins that user gets.

  python server/deploy/lab-win-templates-test.py [--vm 192.168.243.132] [--agent path\\to\\mdm-agent.exe] [--signin] [--cleanup]
"""
import argparse
import base64
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
p = argparse.ArgumentParser()
p.add_argument("--vm", default="192.168.243.132")
p.add_argument("--api", default="http://127.0.0.1:8180/api/v1")
p.add_argument("--server", default="http://127.0.0.1:18181", help="device API as the VM sees it; default: through ssh -R 18181:127.0.0.1:8181 lab@vm, since the host firewall only lets the main lab mdm-device in")
p.add_argument("--device-port", type=int, default=8181, help="this PC's port of the test server's device API (the tunnel's target)")
p.add_argument("--lab", default=os.path.join(ROOT, ".lab"))
p.add_argument("--key", default=None, help="SSH key for lab@vm (default <main repo>/.lab/vm_ed25519)")
p.add_argument("--agent", default=os.path.join(ROOT, "server", "target", "release", "mdm-agent.exe"))
p.add_argument("--cleanup", action="store_true", help="unenroll the test instance at the end")
p.add_argument("--signin", action="store_true", help="restart the VM, sign the lab user in and check their pins")
a = p.parse_args()

ADMIN = open(os.path.join(a.lab, "admin.txt")).read().strip()
KEY = a.key or os.path.join(ROOT, ".lab", "vm_ed25519")
if not os.path.exists(KEY):
    KEY = os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519")
DIR = r"C:\ProgramData\MDM-templates"
EXE = r"C:\Users\lab\mdm-agent-templates.exe"
passed = failed = 0


def ok(msg):
    global passed
    passed += 1
    print("PASS:", msg)


def bad(msg):
    global failed
    failed += 1
    print("FAIL:", msg)


def check(cond, msg):
    ok(msg) if cond else bad(msg)


def api(method, path, body=None):
    req = urllib.request.Request(a.api + path, method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + ADMIN, "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        t = r.read()
        return json.loads(t) if t else None


def ssh_args():
    return ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=no"]


def vm(script, timeout=1800):
    """Run PowerShell on the VM (default shell of lab@vm is PowerShell); returns stdout."""
    r = subprocess.run(["ssh", *ssh_args(), "lab@" + a.vm, script], capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip()


def vm_json(script):
    out = vm(script + " | ConvertTo-Json -Compress -Depth 4")
    v = json.loads(out or "null")
    return [] if v is None else (v if isinstance(v, list) else [v])


def appx_names(patterns):
    pats = ",".join("'%s'" % x for x in patterns)
    inst = vm_json("$p=@(%s); @(Get-AppxPackage -AllUsers | Where-Object { $n=$_.Name; -not $_.NonRemovable -and [string]$_.SignatureKind -ne 'System' -and ($p | Where-Object { $n -like $_ }) } | ForEach-Object Name)" % pats)
    prov = vm_json("$p=@(%s); @(Get-AppxProvisionedPackage -Online | Where-Object { $n=$_.DisplayName; $p | Where-Object { $n -like $_ } } | ForEach-Object DisplayName)" % pats)
    return sorted(set(inst)), sorted(set(prov))


def programs(patterns):
    pats = ",".join("'%s'" % x for x in patterns)
    return vm_json(
        "$p=@(%s); $r=@('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall','HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall') + "
        "@(Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-[0-9-]+$' } | ForEach-Object { 'Registry::HKEY_USERS\\' + $_.PSChildName + '\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall' }); "
        "@($r | ForEach-Object { Get-ChildItem $_ -ErrorAction SilentlyContinue } | ForEach-Object { (Get-ItemProperty $_.PSPath).DisplayName } | Where-Object { $n=$_; $n -and ($p | Where-Object { $n -like $_ }) })" % pats)


def reg(key, name):
    return vm("(Get-ItemProperty -Path 'Registry::HKEY_LOCAL_MACHINE\\%s' -Name '%s' -ErrorAction SilentlyContinue).'%s'" % (key, name, name))


def default_run():
    return vm("& reg.exe load HKU\\MyDM_T $env:SystemDrive\\Users\\Default\\NTUSER.DAT | Out-Null; "
              "$v = (Get-ItemProperty 'Registry::HKEY_USERS\\MyDM_T\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -ErrorAction SilentlyContinue).OneDriveSetup; "
              "[gc]::Collect(); & reg.exe unload HKU\\MyDM_T | Out-Null; $v")


# ---- 1. policies from the templates, assigned to a new group ----
templates = {t["id"]: t for t in api("GET", "/policy-templates")["items"]}
check(len(templates) >= 3, "server offers %d templates" % len(templates))
stamp = time.strftime("%H%M%S")
group = api("POST", "/device-groups", {"name": "Windows templates test " + stamp})
assignments = []
for prio, tid in enumerate(["windows-remove-preinstalled-apps", "windows-remove-onedrive-office-copilot", "windows-disable-telemetry"]):
    t = templates[tid]
    pol = api("POST", "/policies", {"name": t["name"] + " " + stamp, "description": t.get("description")})
    v = api("POST", "/policies/%s/versions" % pol["id"], {"settings": t["settings"]})
    assignments.append({"policy_id": pol["id"], "version": v["version"], "priority": prio})
    ok("policy from template %s published as v%s" % (tid, v["version"]))
api("PUT", "/device-groups/%s/policies" % group["id"], {"assignments": assignments})
tok = api("POST", "/enrollment-tokens", {"device_group_id": group["id"], "platform": "windows", "description": "templates lab test"})

apps = sorted({x for tid in templates for s in templates[tid]["settings"] if s["type"] == "windows.remove_apps@1"
               for x in s["value"].get("store_apps", [])})
progs = sorted({x for tid in templates for s in templates[tid]["settings"] if s["type"] == "windows.remove_apps@1"
                for x in s["value"].get("programs", [])})

# ---- 2. before ----
inst0, prov0 = appx_names(apps)
progs0 = programs(progs)
run0 = default_run()
print("before: installed", inst0)
print("before: provisioned", prov0)
print("before: programs", progs0, "| default-profile OneDriveSetup:", run0 or "-")
diag0 = reg(r"SYSTEM\CurrentControlSet\Services\DiagTrack", "Start")
print("before: DiagTrack Start =", diag0)

def tunnel():
    """Reverse tunnel from the VM's 127.0.0.1:<--server port> to this PC's --device-port, when
    --server is a loopback address on the VM (the host firewall only lets the main lab mdm-device in)."""
    host, _, port = a.server.split("//", 1)[-1].partition(":")
    if host != "127.0.0.1" or not port:
        return
    subprocess.Popen(["ssh", *ssh_args(), "-o", "ExitOnForwardFailure=yes", "-N", "-R",
                      "%s:127.0.0.1:%d" % (port.split("/")[0], a.device_port), "lab@" + a.vm],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(5)


def agent_sync():
    """One sync of the test instance as LocalSystem, like the real service (the MDM bridge that
    sets the Start pins only answers LocalSystem); returns its output."""
    log = r"C:\ProgramData\MDM-templates-sync.log"
    return vm("$a = New-ScheduledTaskAction -Execute cmd.exe -Argument '/c \"\"%s\" --dir \"%s\" sync > \"%s\" 2>&1\"'; "
              "Register-ScheduledTask -TaskName MyDMTemplatesSync -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null; "
              "Start-ScheduledTask MyDMTemplatesSync; Start-Sleep 2; "
              "while ((Get-ScheduledTask MyDMTemplatesSync).State -eq 'Running') { Start-Sleep 2 }; "
              "Unregister-ScheduledTask MyDMTemplatesSync -Confirm:$false; Get-Content '%s' -Raw; Remove-Item '%s'"
              % (EXE, DIR, log, log, log), timeout=3600)


tunnel()
subprocess.run(["scp", "-q", *ssh_args(), a.agent, "lab@%s:C:/Users/lab/mdm-agent-templates.exe" % a.vm], check=True)
out = vm("& '%s' --dir '%s' enroll --server %s --token %s --allow-http --reenroll 2>&1" % (EXE, DIR, a.server, tok["token"]))
check("nroll" in out or vm("Test-Path '%s\\state.json'" % DIR) == "True", "second agent instance enrolled: " + out.splitlines()[-1] if out else "enrolled")

t0 = time.time()
out = agent_sync()
print("sync took %.0f s" % (time.time() - t0))
print("\n".join(out.splitlines()[-30:]))

# ---- 3. after ----
inst1, prov1 = appx_names(apps)
check(not inst1, "Store apps removed for every user (left: %s)" % inst1)
check(not prov1, "Store apps removed from the image (left: %s)" % prov1)
progs1 = programs(progs)
check(not progs1, "desktop programs removed (before %s, left %s)" % (progs0, progs1))
check(not default_run(), "OneDrive no longer set up for new users (was %r)" % run0)
for key, name, want in [
    (r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", "0"),
    (r"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableWindowsConsumerFeatures", "1"),
    (r"SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot", "1"),
    (r"SOFTWARE\Policies\Microsoft\Windows\OneDrive", "DisableFileSyncNGSC", "1"),
    (r"SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo", "DisabledByGroupPolicy", "1"),
    (r"SYSTEM\CurrentControlSet\Services\DiagTrack", "Start", "4"),
    (r"SYSTEM\CurrentControlSet\Services\dmwappushservice", "Start", "4"),
    (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "SettingsPageVisibility", "hide:home"),
    (r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "DisableClickToDo", "1"),
    (r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableMmx", "0"),
    (r"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "EnableDynamicContentInWSB", "0"),
    (r"SOFTWARE\Policies\Microsoft\Edge", "ShowRecommendationsEnabled", "0"),
    (r"SOFTWARE\Classes\ms-gamingoverlay\shell\open\command", "(default)", r"%SystemRoot%\System32\systray.exe"),
]:
    got = reg(key, name)
    # REG_EXPAND_SZ comes back expanded.
    ok_ = got == want or (want.startswith("%") and got.lower().endswith(want.split("\\")[-1].lower()))
    check(ok_, "%s\\%s = %s (want %s)" % (key, name, got, want))
gp = vm("gpresult /scope computer /z 2>&1 | Select-String -Pattern 'AllowTelemetry' -SimpleMatch | Select-Object -First 1")
check("AllowTelemetry" in gp, "telemetry policy visible in gpresult")

devs = [d for d in api("GET", "/devices?limit=200")["items"]
        if d.get("device_group_id") == group["id"] and d.get("status") != "retired"]
check(len(devs) == 1, "test instance listed in the group")
reps = api("GET", "/devices/%s/reports" % devs[0]["id"]) if devs else []
settings = reps[0]["settings"] if reps else []
states = {"%s#%s" % (s.get("type"), s.get("id")): s.get("state") for s in settings}
print("reported:", json.dumps(states))
for s in settings:
    if s.get("detail"):
        print("  ", s.get("type"), s.get("id"), s.get("detail"))
nset = sum(len(templates[t]["settings"]) for t in templates)
check(len(states) == nset and all(v in ("applied", "compliant") for v in states.values()),
      "all %d settings reported applied or compliant" % nset)

# ---- 3b. Start and taskbar pins ----
pins = next(s["value"] for s in templates["windows-remove-preinstalled-apps"]["settings"]
            if s["type"] == "windows.pinned_apps@1")
EXPL = r"SOFTWARE\Policies\Microsoft\Windows\Explorer"
layout = reg(EXPL, "StartLayoutFile")
check(layout.lower().endswith("taskbar.xml") and vm("Test-Path '%s'" % layout) == "True",
      "taskbar layout policy points at %s" % layout)
check(reg(EXPL, "LockedStartLayout") == "1", "Start Layout policy on")
check(all(x in vm("Get-Content '%s' -Raw" % layout) for x in pins["taskbar"]), "taskbar layout lists the template's pins")

EMPTY_START = "2378A237691508B6BFE78AAE3B8C54D626F230D00BFC888213868C02EC81EE65"
START_REL = r"AppData\Local\Packages\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\LocalState\start2.bin"


def start_hash(profile):
    return vm("$f = Join-Path '%s' '%s'; if (Test-Path $f) { (Get-FileHash $f).Hash }" % (profile, START_REL))


if pins.get("clear_start"):
    default_profile = vm(r"[Environment]::ExpandEnvironmentVariables((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList').Default)")
    check(start_hash(default_profile) == EMPTY_START, "new users start with an empty Start (Default profile)")
    if vm(r"Test-Path C:\Users\lab") == "True":
        # Start reads the file and then saves it again in its own form, so check that the agent
        # wrote it; --signin checks what the user's Start really shows.
        st = vm("$t = Get-Content '%s\\state.json' -Raw; $i = $t.IndexOf('\"cleared\"'); if ($i -ge 0) { $t.Substring($i, 80) }" % DIR)
        check(re.search(r'"cleared":\s*\[[^\]]*Users\\\\lab"', st) is not None,
              "Start emptied for the existing lab user (agent record: %s)" % " ".join(st.split()))

PROBE = r"""
$o = 'C:\Users\Public\mydm-pins'
New-Item -ItemType Directory -Force $o | Out-Null
Export-StartLayout -Path "$o\start.json"
$f = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Taskband' -ErrorAction SilentlyContinue).Favorites
if ($f) { [Text.Encoding]::Unicode.GetString($f) | Set-Content "$o\taskband.txt" } else { '' | Set-Content "$o\taskband.txt" }
"""


def user_pins():
    """Start pins and taskbar pin data as the signed-in lab user has them (run in their session)."""
    enc = base64.b64encode(PROBE.encode("utf-16-le")).decode()
    vm("$a = New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -WindowStyle Hidden -EncodedCommand %s'; "
       "Register-ScheduledTask -TaskName MyDMPinsProbe -Action $a -Principal (New-ScheduledTaskPrincipal -UserId ($env:COMPUTERNAME + '\\lab') -LogonType Interactive) -Force | Out-Null; "
       "Start-ScheduledTask MyDMPinsProbe; Start-Sleep 15; Unregister-ScheduledTask MyDMPinsProbe -Confirm:$false" % enc)
    start = json.loads(vm(r"Get-Content C:\Users\Public\mydm-pins\start.json -Raw") or "{}")
    band = vm(r"Get-Content C:\Users\Public\mydm-pins\taskband.txt -Raw")
    vm(r"Remove-Item C:\Users\Public\mydm-pins -Recurse -Force")
    ids = [p.get("packagedAppId") or p.get("desktopAppId") or p.get("desktopAppLink") for p in start.get("pinnedList", [])]
    return ids, band


if a.signin:
    passfile = os.path.join(a.lab, "win-lab.pass")
    if not os.path.exists(passfile):
        passfile = os.path.join(ROOT, "..", "mydm", ".lab", "win-lab.pass")
    pw = open(passfile).read().strip()
    WL = r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    # The password goes over standard input, never on a command line.
    subprocess.run(["ssh", *ssh_args(), "lab@" + a.vm,
                    "$p = [Console]::In.ReadLine(); Set-ItemProperty '%s' AutoAdminLogon '1'; Set-ItemProperty '%s' DefaultUserName 'lab'; "
                    "Set-ItemProperty '%s' DefaultPassword $p; Restart-Computer -Force" % (WL, WL, WL)],
                   input=pw + "\n", text=True, capture_output=True, timeout=120)
    time.sleep(30)
    for _ in range(40):
        try:
            if "lab" in vm("(Get-Process explorer -IncludeUserName -ErrorAction SilentlyContinue).UserName", timeout=20):
                break
        except subprocess.TimeoutExpired:
            pass
        time.sleep(10)
    time.sleep(20)
    vm("Set-ItemProperty '%s' AutoAdminLogon '0'; Remove-ItemProperty '%s' -Name DefaultPassword -ErrorAction SilentlyContinue" % (WL, WL))
    # The restart dropped the reverse tunnel to the test server: open a new one.
    tunnel()
    sid = vm("(New-Object Security.Principal.NTAccount('lab')).Translate([Security.Principal.SecurityIdentifier]).Value")
    for key, name, want in [
        (r"Control Panel\Accessibility\StickyKeys", "Flags", "506"),
        (r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-338389Enabled", "0"),
        (r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Start_TrackProgs", "0"),
        (r"System\GameConfigStore", "GameDVR_Enabled", "0"),
    ]:
        got = vm("(Get-ItemProperty -Path 'Registry::HKEY_USERS\\%s\\%s' -Name '%s' -ErrorAction SilentlyContinue).'%s'" % (sid, key, name, name))
        check(got == want, "lab user: %s\\%s = %s (want %s)" % (key, name, got, want))
    ids, band = user_pins()
    print("start pins:", ids)
    removed = [x for x in apps if "*" not in x]
    in_start = [x for x in removed if any(i and i.startswith(x + "_") for i in ids)]
    if pins.get("clear_start"):
        check(not ids, "Start is empty for the signed-in user (left: %s)" % ids)
    else:
        check(ids and not in_start, "no removed app pinned to Start (left: %s)" % in_start)
    stale = [x for x in removed if x + "_" in band]
    check(not stale, "no removed app pinned to the taskbar (left: %s)" % stale)

# ---- 4. a second sync has nothing left to remove ----
out = agent_sync()
check("windows.remove_apps" not in out or "failed" not in out.lower(), "second sync: nothing failed")

# ---- 5. unenroll the test instance ----
if a.cleanup:
    # keep_agent: never let this instance run the agent's self-removal (it would uninstall the
    # VM's real agent package).
    api("POST", "/devices/%s/commands" % devs[0]["id"], {"type": "unenroll", "params": {"keep_agent": True}})
    out = agent_sync()
    vm("Remove-Item -Recurse -Force '%s' -ErrorAction SilentlyContinue" % DIR)
    print("\n".join(out.splitlines()[-10:]))
    check(reg(r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry") == "", "policy values removed after unenroll")
    check(reg(r"SYSTEM\CurrentControlSet\Services\DiagTrack", "Start") == diag0, "DiagTrack start type restored to %s" % diag0)
    check(default_run() == run0, "OneDrive setup for new users restored")
    check(reg(EXPL, "StartLayoutFile") == "", "taskbar layout policy removed after unenroll")
    if pins.get("clear_start"):
        check(start_hash(default_profile) != EMPTY_START, "Default profile's Start put back after unenroll")
    inst2, prov2 = appx_names(apps)
    check(not inst2 and not prov2, "removed apps stay removed")

print("== Windows templates: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
