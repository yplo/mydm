# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: wrong clocks and signed server time on a Linux VM (docs/contracts/v1.md §33), against
the branch test server of lab-time-run.sh.

    python server/deploy/lab-linux-time-test.py <vm ip> <linux agent binary>

Runs a second agent copy (this branch's build for Linux) beside the VM's own, with its own state
directory, through an SSH reverse tunnel to 127.0.0.1:18791, one `sync` at a time. Steps: with NTP
on the clock is compared and reported (`ntp`, synced) and left alone; with NTP off and the clock set
to 2000 a sync still succeeds and the agent sets the clock back to the server's time (reason
`impossible`); with `set_clock: never` the clock stays in 2000 while syncs keep working on the signed
time; with `when_no_time_source` a clock two hours fast is corrected (reason `skew`); `os.clock` reaches
the server's inventory. Prints PASS / FAIL lines and a total, and always puts the VM's clock and NTP
back and removes the copy.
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
LAB = os.path.join(ROOT, ".lab-time")
API = "http://127.0.0.1:18790"
DIR = "/var/lib/mdm-time"
BIN = "/opt/mdm-time/mdm-agent"

ip, agent = sys.argv[1], sys.argv[2]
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


def vm(cmd, timeout=600):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
    return (r.stdout.strip() or r.stderr.strip())


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


A = f"sudo {BIN} --dir {DIR}"


def sync():
    return vm(f"{A} sync > /tmp/time-sync.log 2>&1; echo rc=$?; tail -3 /tmp/time-sync.log")


def state():
    try:
        return json.loads(vm(f"sudo cat {DIR}/state.json"))
    except ValueError:
        return {}


def vm_epoch():
    return int(vm("date -u +%s"))


def assign(group, pol, settings):
    r = api(f"/policies/{pol}/versions", {"settings": settings})
    api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": r["version"], "priority": 10}]}, "PUT")


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "18791:127.0.0.1:18791", f"lab@{ip}"])
try:
    time.sleep(3)
    subprocess.run(["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR",
                    "-o", "UserKnownHostsFile=/dev/null", agent, f"lab@{ip}:/tmp/mdm-agent-time"], check=True)
    vm(f"sudo mkdir -p /opt/mdm-time && sudo install -m 0755 /tmp/mdm-agent-time {BIN} && rm -f /tmp/mdm-agent-time; "
       "sudo timedatectl set-ntp true")
    # Each `mdm-agent sync` is a new process, and a new process compares the clock once: allow
    # more asks than the default 6 per device and hour.
    api("/settings", {"values": {"time.max_per_device_hour": 60}}, "PATCH")
    group = next((g for g in api("/device-groups") if g["name"] == "Clock lab"), None) \
        or api("/device-groups", {"name": "Clock lab"})
    token = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group["id"]})["token"]
    print("  ", vm(f"{A} enroll --server http://127.0.0.1:18791 --token {token} --allow-http 2>&1 | tail -2"), flush=True)
    dev = next(d["id"] for d in api("/devices?hide_retired=true")["items"] if d["platform"] == "linux")
    pol = next((p for p in api("/policies") if p["name"] == "Clock lab"), None) or api("/policies", {"name": "Clock lab"})
    assign(group["id"], pol["id"], [{"type": "mdm.signed_time@1", "value": {"set_clock": "impossible_only"}}])

    # 1. NTP on: compared and reported, never set. (VMware hands the guest an RTC in the host's
    # local time, so a VM can start hours off until NTP steps it: wait for that.)
    for _ in range(30):
        if abs(vm_epoch() - int(time.time())) < 5:
            break
        time.sleep(2)
    out = sync()
    ok(out.startswith("rc=0"), f"a sync with a sane clock ({out.splitlines()[0]})")
    c = state().get("clock") or {}
    print("   clock:", c, flush=True)
    ok(c.get("time_source") == "ntp" and c.get("synced") is True and abs(c.get("skew_seconds", 99)) < 30,
       "the clock is reported as synchronised by NTP, within 30 s of the server")
    ok("last_correction" not in c, "a synchronised clock is not set")
    data = (api(f"/devices/{dev}/inventory").get("sections", {}).get("os") or {}).get("data") or {}
    ok(isinstance(data, dict) and data.get("clock", {}).get("time_source") == "ntp", "os.clock reaches the server's inventory")

    # 2. NTP off, clock in 2000: impossible; the sync works and the clock is set.
    vm("sudo timedatectl set-ntp false; sudo date -u -s '2000-01-01 00:00:00' >/dev/null")
    ok(vm("date -u +%Y") == "2000", "the VM's clock is now in 2000")
    out = sync()
    ok(out.startswith("rc=0"), f"a sync with the clock in 2000 still works ({out.splitlines()[0]})")
    ok(abs(vm_epoch() - int(time.time())) < 60, "the agent set the clock back to the server's time")
    c = state().get("clock") or {}
    print("   clock:", c, flush=True)
    ok((c.get("last_correction") or {}).get("reason") == "impossible", "the correction is reported as impossible")
    ok(c.get("time_source") in ("none", "ntp") and c.get("synced") is False, "the time source is reported as not synchronised")

    # 3. set_clock: never: the clock stays wrong, syncs still work on the signed time.
    assign(group["id"], pol["id"], [{"type": "mdm.signed_time@1", "value": {"set_clock": "never"}}])
    sync()  # takes the new policy
    vm("sudo date -u -s '2000-01-01 00:00:00' >/dev/null")
    out = sync()
    ok(out.startswith("rc=0"), f"with set_clock never a sync in 2000 still works ({out.splitlines()[0]})")
    year = vm("date -u +%Y")
    ok(year == "2000", f"with set_clock never the clock is left alone (year {year})")
    if year != "2000":
        print(vm("grep -iE 'clock|signed|policy' /tmp/time-sync.log | cut -c1-300"), flush=True)
    st = state()
    lg = st.get("last_good_time", "")
    ok(lg[:4] == time.strftime("%Y", time.gmtime()), f"the agent ran on the signed time (last good {lg[:19]})")
    vm(f"sudo date -u -s @{int(time.time())} >/dev/null")

    # 4. when_no_time_source: two hours fast is corrected.
    assign(group["id"], pol["id"], [{"type": "mdm.signed_time@1", "value": {"set_clock": "when_no_time_source", "max_skew_seconds": 300}}])
    sync()
    vm(f"sudo date -u -s @{int(time.time()) + 7200} >/dev/null")
    # A sane clock is compared once a day: forget the last ask so this round compares it.
    vm(f"sudo python3 -c \"import json; p='{DIR}/state.json'; s=json.load(open(p)); s.pop('time_asked_mono', None); "
       f"json.dump(s, open(p, 'w'))\"")
    out = sync()
    ok(out.startswith("rc=0"), f"a sync two hours fast ({out.splitlines()[0]})")
    ok(abs(vm_epoch() - int(time.time())) < 60, "a clock two hours fast is corrected with when_no_time_source")
    c = state().get("clock") or {}
    ok((c.get("last_correction") or {}).get("reason") == "skew", "the correction is reported as skew")
    ok(vm("test -x /usr/sbin/hwclock && sudo hwclock --show --utc 2>/dev/null | cut -c1-4") in (time.strftime("%Y", time.gmtime()), ""),
       "the hardware clock was written too (where there is one)")

    # 5. NTP on again: a skewed clock is left to NTP.
    vm("sudo timedatectl set-ntp true; sleep 5")
    before = (state().get("clock") or {}).get("last_correction")
    out = sync()
    after = state().get("clock") or {}
    ok(out.startswith("rc=0") and after.get("last_correction") == before, "with NTP on the agent doesn't set the clock")
finally:
    try:
        vm(f"sudo date -u -s @{int(time.time())} >/dev/null; sudo timedatectl set-ntp true")
        print(vm("grep -iE 'clock|signed time|panick|error' /tmp/time-sync.log | tail -10"), flush=True)
        vm(f"sudo rm -rf {DIR} /opt/mdm-time /tmp/time-sync.log")
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed")
