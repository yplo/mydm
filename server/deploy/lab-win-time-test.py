# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: wrong clocks and signed server time on a Windows VM (docs/contracts/v1.md §33),
against the branch test server of lab-time-run.sh.

    python server/deploy/lab-win-time-test.py <vm ip> [<agent exe>]

Runs a second agent copy (this branch's Windows build, default CARGO_TARGET_DIR debug) beside the
VM's own, with its own state directory, through an SSH reverse tunnel to 127.0.0.1:18791, one
`sync` at a time. VMware Tools' time sync is turned off for the run. Steps: with the clock right
it is compared and reported and left alone; with the Windows Time service stopped and the clock set
to 2000 a sync still works and the agent sets the clock back (`SetSystemTime`, reason
`impossible`); with `set_clock: never` the clock stays in 2000 while syncs work on the signed time;
with `when_no_time_source` a clock two hours fast is corrected (reason `skew`); with Windows Time
syncing from a peer (when the VM reaches one) the agent leaves a skewed clock to it. Prints PASS /
FAIL / SKIP lines and a total, and always puts the clock, Windows Time and VMware Tools' time sync
back and removes the copy.
"""
import base64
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
LAB = os.path.join(ROOT, ".lab-time")
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
API = "http://127.0.0.1:18790"
DIR = r"C:\ProgramData\MDM-time"
TOOLBOX = r'& "C:\Program Files\VMware\VMware Tools\VMwareToolboxCmd.exe"'
tools_sync = w32 = None

ip = sys.argv[1]
agent = sys.argv[2] if len(sys.argv) > 2 else os.path.join(TARGET, "debug", "mdm-agent.exe")
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "-o", "LogLevel=ERROR",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", f"lab@{ip}"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what, flush=True)
    else:
        failed += 1
        print("FAIL:", what, flush=True)


def vm(cmd, timeout=600, stdin=None):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout, input=stdin)
    return (r.stdout.strip() or r.stderr.strip())


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


A = rf'& "{DIR}\mdm-agent.exe" --dir "{DIR}"'
STATE = rf"{DIR}\state.json"


def sync():
    return vm(f'{A} sync *> "{DIR}\\sync.log"; "rc=$LASTEXITCODE"; Get-Content "{DIR}\\sync.log" -Tail 3')


def state():
    try:
        return json.loads(vm(f'Get-Content "{STATE}" -Raw'))
    except ValueError:
        return {}


def forget_last_ask():
    """A sane clock is compared once a day: drop the mark so the next round compares it."""
    s = state()
    s.pop("time_asked_mono", None)
    b64 = base64.b64encode(json.dumps(s).encode()).decode()
    vm(f'[IO.File]::WriteAllText("{STATE}", [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("{b64}")))')


def vm_epoch():
    return int(vm("[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()"))


def set_vm_clock(epoch):
    vm(f"Set-Date -Date ([DateTimeOffset]::FromUnixTimeSeconds({epoch}).LocalDateTime) | Out-Null")


def vm_year():
    return vm("(Get-Date).ToUniversalTime().Year")


def assign(group, pol, settings):
    r = api(f"/policies/{pol}/versions", {"settings": settings})
    api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": r["version"], "priority": 10}]}, "PUT")


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "18791:127.0.0.1:18791", f"lab@{ip}"])
try:
    time.sleep(3)
    subprocess.run(["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR",
                    "-o", "UserKnownHostsFile=/dev/null", agent, "lab@" + ip + ":C:/Users/lab/mdm-agent-time.exe"], check=True)
    vm(f'New-Item -ItemType Directory -Force "{DIR}" | Out-Null; '
       f'Move-Item C:\\Users\\lab\\mdm-agent-time.exe "{DIR}\\mdm-agent.exe" -Force')
    tools_sync = vm(f"{TOOLBOX} timesync status")
    w32 = vm("$p = Get-ItemProperty HKLM:/SYSTEM/CurrentControlSet/Services/W32Time/Parameters; \"$($p.NtpServer)|$($p.Type)\"")
    print("   VMware Tools time sync:", tools_sync, "-> off; Windows Time:", w32, flush=True)
    vm(f"{TOOLBOX} timesync disable")
    vm("Set-Service w32time -StartupType Manual; Start-Service w32time; w32tm /resync /force | Out-Null")
    # Each `mdm-agent sync` is a new process, and a new process compares the clock once: allow
    # more asks than the default 6 per device and hour.
    api("/settings", {"values": {"time.max_per_device_hour": 60}}, "PATCH")
    group = next((g for g in api("/device-groups") if g["name"] == "Clock lab"), None) \
        or api("/device-groups", {"name": "Clock lab"})
    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group["id"]})["token"]
    print("  ", vm(f"{A} enroll --server http://127.0.0.1:18791 --token {token} --allow-http 2>&1 | Select-Object -Last 2"), flush=True)
    dev = next(d["id"] for d in api("/devices?hide_retired=true")["items"] if d["platform"] == "windows")
    pol = next((p for p in api("/policies") if p["name"] == "Clock lab"), None) or api("/policies", {"name": "Clock lab"})
    assign(group["id"], pol["id"], [{"type": "mdm.signed_time@1", "value": {"set_clock": "impossible_only"}}])

    # 1. A right clock: compared and reported, never set.
    set_vm_clock(int(time.time()))
    out = sync()
    ok(out.startswith("rc=0"), f"a sync with a right clock ({out.splitlines()[0]})")
    c = state().get("clock") or {}
    print("   clock:", c, "| w32tm:", vm("w32tm /query /status | Select-String Source"), flush=True)
    ok(c.get("time_source") in ("w32time", "none", "unknown") and abs(c.get("skew_seconds", 99)) < 30,
       "the clock is reported within 30 s of the server")
    ok("last_correction" not in c, "a right clock is not set")
    data = (api(f"/devices/{dev}/inventory").get("sections", {}).get("os") or {}).get("data") or {}
    ok(isinstance(data, dict) and "clock" in data, "os.clock reaches the server's inventory")

    # 2. Windows Time stopped, clock in 2000: impossible; the sync works and the clock is set.
    vm("Stop-Service w32time -Force")
    set_vm_clock(946684800)
    ok(vm_year() == "2000", "the VM's clock is now in 2000")
    out = sync()
    ok(out.startswith("rc=0"), f"a sync with the clock in 2000 still works ({out.splitlines()[0]})")
    ok(abs(vm_epoch() - int(time.time())) < 60, "the agent set the clock back to the server's time (SetSystemTime)")
    c = state().get("clock") or {}
    print("   clock:", c, flush=True)
    ok((c.get("last_correction") or {}).get("reason") == "impossible", "the correction is reported as impossible")
    ok(c.get("synced") is not True, "the time source is reported as not synchronised")

    # 3. set_clock: never: the clock stays wrong, syncs still work on the signed time.
    assign(group["id"], pol["id"], [{"type": "mdm.signed_time@1", "value": {"set_clock": "never"}}])
    sync()  # takes the new policy
    set_vm_clock(946684800)
    out = sync()
    ok(out.startswith("rc=0"), f"with set_clock never a sync in 2000 still works ({out.splitlines()[0]})")
    year = vm_year()
    ok(year == "2000", f"with set_clock never the clock is left alone (year {year})")
    lg = state().get("last_good_time", "")
    ok(lg[:4] == time.strftime("%Y", time.gmtime()), f"the agent ran on the signed time (last good {lg[:19]})")
    set_vm_clock(int(time.time()))

    # 4. when_no_time_source: two hours fast is corrected.
    assign(group["id"], pol["id"], [{"type": "mdm.signed_time@1", "value": {"set_clock": "when_no_time_source", "max_skew_seconds": 300}}])
    sync()
    set_vm_clock(int(time.time()) + 7200)
    forget_last_ask()
    out = sync()
    ok(out.startswith("rc=0"), f"a sync two hours fast ({out.splitlines()[0]})")
    ok(abs(vm_epoch() - int(time.time())) < 60, "a clock two hours fast is corrected with when_no_time_source")
    ok(((state().get("clock") or {}).get("last_correction") or {}).get("reason") == "skew", "the correction is reported as skew")

    # 5. Windows Time syncing from a peer: a skewed clock is left to it.
    vm("Start-Service w32time; w32tm /config /manualpeerlist:time.windows.com /syncfromflags:manual /update | Out-Null; "
       "w32tm /resync /force | Out-Null; Start-Sleep 5")
    source = vm("w32tm /query /status | Select-String Source")
    if "CMOS" in source or "Free-running" in source or "Source" not in source:
        print("SKIP: Windows Time has no peer here (", source, ")", flush=True)
    else:
        set_vm_clock(int(time.time()) + 7200)
        before = (state().get("clock") or {}).get("last_correction")
        forget_last_ask()
        out = sync()
        after = state().get("clock") or {}
        print("   clock:", after, flush=True)
        ok(out.startswith("rc=0") and after.get("time_source") == "w32time" and after.get("last_correction") == before,
           "with Windows Time syncing from a peer the agent doesn't set the clock")
finally:
    try:
        set_vm_clock(int(time.time()))
        if w32 and "|" in w32:
            server, kind = w32.split("|", 1)
            vm("$k = 'HKLM:/SYSTEM/CurrentControlSet/Services/W32Time/Parameters'; "
               f"Set-ItemProperty $k NtpServer '{server}'; Set-ItemProperty $k Type '{kind}'; "
               "Start-Service w32time; w32tm /config /update | Out-Null")
        if tools_sync and "Enabled" in tools_sync:
            vm(f"{TOOLBOX} timesync enable")
        print(vm(f'Select-String -Path "{DIR}\\sync.log" -Pattern "clock|signed time|panick|error" | Select-Object -Last 10'), flush=True)
        vm(f'Remove-Item -Recurse -Force "{DIR}"')
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed")
