# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: Replace device on Windows and Linux (docs/contracts/v1.md §43), against the branch test
server of `IMAGE=<ready image> sh server/deploy/lab.sh up replace`.

    python server/deploy/lab-replace-test.py <part> <agents dir>

<agents dir> holds a release's agent packages (`mydm-agent-<v>-linux-x86_64.deb`
and `.rpm`, `mydm-agent-<v>-windows-x86_64.msi`, the static `mydm-agent-<v>-linux-x86_64`).
No agent change is needed for a replacement, so any recent release does. Parts, run one at a time
(at most two lab VMs at once):

- `linux`: the old PC is the lab VM mdm-ubuntu, enrolled for real with the console's one-liner
  and shut down before its replacement, mdm-rocky, enrolls. First by serial (two waiting serial
  replacements: the one naming rocky's serial links, the other doesn't), then by the replacement
  token's one-liner, replacing the ubuntu record.
- `windows`: the replacement is mdm-win11, by serial and then by the token's one-liner. The old
  PCs are device records enrolled by this script over the device API with a key and CSR of its own
  (there is no second lab Windows VM that takes SSH); their agent never runs.
- `server`: the moment each wipe choice queues the signed `wipe` (wipe_now at the start,
  wipe_on_contact after the replacement enrolled, overlap once its days are over), with old
  devices whose agent isn't running; the wipe's acknowledgement retiring the old record and
  closing the replacement (pending, enrolled, done); cancel; and the real agent receiving the
  wipe, in a throwaway container only.

Every VM gets a snapshot while it is off, is started, used and shut down, and is put back to the
snapshot, which is then deleted: agents a VM already has are left as they were. No wipe ever
reaches a VM (they use `retire_old: retire`). Prints PASS / FAIL lines and a total.
"""
import base64
import datetime
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-replace")
API_PORT, DEVICE_PORT, TLS_PORT = 21640, 21641, 21643
DB = "mdm_replace_lab"
VMRUN = r"C:\Program Files\VMware\VMware Workstation\vmrun.exe"
VMS = r"E:\VirtualMachines\mydm-lab"
SNAP = "before-replace-lab"
LEASES = r"C:\ProgramData\VMware\vmnetdhcp.leases"
PODMAN = ["wsl.exe", "-d", "podman-machine-default", "-u", "root", "--exec", "podman"]
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ServerAliveInterval=15"]

part, agents = sys.argv[1], sys.argv[2]
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
passed = failed = 0
RUN = uuid.uuid4().hex[:6]  # tells this run's names from an earlier run's


def ok(cond, what, more=None):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what, flush=True)
    if not cond and more is not None:
        print("      ", str(more)[:1500], flush=True)
    return bool(cond)


def agent_file(suffix):
    return os.path.join(agents, next(f for f in sorted(os.listdir(agents))
                                     if f.startswith("mydm-agent-") and not f.startswith("mydm-agent-desktop-")
                                     and f.endswith(suffix)))


# ---- server ----------------------------------------------------------------------------------

def api(path, body=None, method=None, ctype="application/json", expect_error=False):
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{API_PORT}/api/v1{path}", data=data,
                                 method=method or ("POST" if body is not None else "GET"),
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": ctype})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        if not expect_error:
            raise RuntimeError(f"{method or 'GET/POST'} {path}: {e.code} {e.read()[:500]!r}") from None
        return {"http_error": e.code, "body": e.read().decode("utf-8", "replace")[:500]}


def sql(q):
    r = subprocess.run(PODMAN + ["exec", "mdm-db", "psql", "-U", "mdm", "-d", DB, "-tAc", q],
                       capture_output=True, text=True, stdin=subprocess.DEVNULL)
    return r.stdout.strip()


def device(did):
    return api(f"/devices/{did}")


def replacement(rid):
    return next(r for r in api("/replacements?limit=200")["items"] if r["id"] == rid)


def commands(did):
    r = api(f"/devices/{did}/commands")
    return r["items"] if isinstance(r, dict) else r


def wipes(did):
    return [c for c in commands(did) if c.get("command_type", c.get("type")) == "wipe"]


def audit_actions(target):
    r = api("/audit?limit=500")
    items = r["items"] if isinstance(r, dict) else r
    return [a for a in items if a.get("target") == target]


def timeline(did):
    r = api(f"/devices/{did}/timeline?limit=100")
    return r["items"] if isinstance(r, dict) else r


def wait(pred, secs, step=10):
    end = time.time() + secs
    while True:
        v = pred()
        if v or time.time() > end:
            return v
        time.sleep(step)


def setup(platform, settings):
    """Two groups (the old PC's, and another one new hardware enrolls into by an ordinary token),
    a policy with `settings` on the first, and a device user."""
    groups = {}
    for name in (f"Replace {platform}", f"Replace {platform} (other)"):
        groups[name] = next((g for g in api("/device-groups") if g["name"] == name), None) \
            or api("/device-groups", {"name": name})
    g = groups[f"Replace {platform}"]
    pol = next((p for p in api("/policies") if p["name"] == f"Replace {platform}"), None) \
        or api("/policies", {"name": f"Replace {platform}"})
    v = api(f"/policies/{pol['id']}/versions", {"settings": [
        {"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 60}}, *settings]})
    api(f"/device-groups/{g['id']}/policies",
        {"assignments": [{"policy_id": pol["id"], "version": v["version"], "priority": 10}]}, "PUT")
    user = api("/end-users", {"username": f"replace.{platform}.{RUN}", "display_name": f"Replace {platform} {RUN}"})
    return g, groups[f"Replace {platform} (other)"], user


def token(platform, group):
    return api("/enrollment-tokens", {"platform": platform, "device_group_id": group["id"]})["token"]


def releases():
    """The release's packages as this server's current agents, and unsigned MSIs allowed (a
    release built without a signing provider; contract §14)."""
    for suffix, ctype in (("-linux-x86_64.deb", "application/vnd.debian.binary-package"),
                          ("-linux-x86_64.rpm", "application/x-rpm"), ("-windows-x86_64.msi", "application/octet-stream")):
        api("/agent-releases/desktop", open(agent_file(suffix), "rb").read(), ctype=ctype)
    api("/settings", {"values": {"enrollment.allow_unsigned_windows_agent": True}}, "PATCH")


# ---- a device the script itself enrolls (its agent never runs) --------------------------------

def synthetic(platform, tok, serial, hostname):
    d = tempfile.mkdtemp(dir=LAB, prefix="dev-")
    keyf, csrf = os.path.join(d, "key.pem"), os.path.join(d, "csr.pem")
    subprocess.run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", keyf, "-subj", "/CN=replace-lab", "-out", csrf], check=True, capture_output=True)
    r = enroll_raw({"token": tok, "platform": platform, "hostname": hostname, "serial": serial,
                    "os_version": "lab", "agent_version": "26.12.19", "csr": open(csrf).read()})
    assert "device_id" in r, r
    certf = os.path.join(d, "cert.pem")
    open(certf, "w").write("".join(r["certificate_chain"]))
    return {"id": r["device_id"], "credential": r["device_credential"], "cert": certf, "key": keyf,
            "cert_pem": r["certificate_chain"][0], "offline_secret": r.get("offline_secret"), "serial": serial}


def enroll_raw(body):
    req = urllib.request.Request(f"http://127.0.0.1:{DEVICE_PORT}/device/v1/enroll", data=json.dumps(body).encode(),
                                 method="POST", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return {"http_error": e.code}


def as_device(creds, path, body=None, ways=("tls", "bearer")):
    """Status of a device API call with the device's certificate over TLS (mTLS), and with its
    bearer credential over plain HTTP."""
    out = []
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # the lab root isn't what's tested
    ctx.load_cert_chain(creds["cert"], creds["key"])
    for way, base, headers, c in (("tls", f"https://127.0.0.1:{TLS_PORT}", {}, ctx),
                                  ("bearer", f"http://127.0.0.1:{DEVICE_PORT}", {"Authorization": f"Bearer {creds['credential']}"}, None)):
        if way not in ways:
            continue
        req = urllib.request.Request(base + path, data=None if body is None else json.dumps(body).encode(),
                                     method="GET" if body is None else "POST",
                                     headers={"Content-Type": "application/json", **headers})
        try:
            with urllib.request.urlopen(req, timeout=60, context=c) as r:
                out.append(r.status)
        except urllib.error.HTTPError as e:
            out.append(e.code)
        except (ssl.SSLError, ConnectionError, urllib.error.URLError) as e:
            out.append(f"tls:{type(e).__name__}")
    return out


def ack(creds, command_id, status="done"):
    return as_device(creds, "/device/v1/acks", {"results": [{"command_id": command_id, "status": status}]}, ways=("tls",))[0]


# ---- VMs -------------------------------------------------------------------------------------

def vmx(name):
    return os.path.join(VMS, name, name + ".vmx")


def vmrun(*args, check=True):
    r = subprocess.run([VMRUN, "-T", "ws", *args], capture_output=True, text=True, timeout=1800)
    if check and r.returncode:
        raise RuntimeError(f"vmrun {args}: {r.stdout}{r.stderr}")
    return r.stdout.strip()


def vm_address(name, started):
    """The VM's address from VMware Tools, or from a DHCP lease given to it since it started."""
    o = vmrun("getGuestIPAddress", vmx(name), check=False)
    if o.count(".") == 3 and " " not in o:
        return o
    mac = re.search(r'ethernet0\.generatedAddress = "([^"]+)"', open(vmx(name), encoding="utf-8").read())
    leases = open(LEASES, encoding="utf-8", errors="replace").read()
    for ip, body in reversed(re.findall(r"lease ([\d.]+) \{(.*?)\n\}", leases, re.S)):
        since = re.search(r"starts \d ([\d/]+ [\d:]+);", body)
        if mac and since and f"hardware ethernet {mac[1]};" in body:
            at = datetime.datetime.strptime(since[1], "%Y/%m/%d %H:%M:%S").replace(tzinfo=datetime.timezone.utc)
            if at >= started:
                return ip
    return None


def vm_up(name, windows):
    """Snapshot the VM while it is off, start it and wait for SSH; returns its address."""
    running = vmrun("list")
    assert vmx(name) not in running, f"{name} is running already: someone uses it"
    # At most two lab VMs at once on this PC (AGENTS.md "Lab queue"): wait for another thread's run.
    others = [l for l in running.splitlines() if l.lower().startswith(VMS.lower())]
    assert len(others) < 2, f"two lab VMs are running ({', '.join(others)}): wait for one to finish"
    if SNAP not in vmrun("listSnapshots", vmx(name)):
        vmrun("snapshot", vmx(name), SNAP)
    started = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=5)
    vmrun("start", vmx(name), "nogui")
    try:
        # mdm-win11 has no VMware Tools, so its address comes from VMware's DHCP leases. A VM with
        # pending updates installs them first (VM_WAIT seconds).
        limit = int(os.environ.get("VM_WAIT", "900"))
        ip = wait(lambda: vm_address(name, started), limit, 15)
        assert ip, f"{name} has no address after {limit // 60} minutes"
    except BaseException:
        vm_down(name)
        raise
    for _ in range(60):
        if ssh(ip, "echo up", windows, timeout=30).strip().endswith("up"):
            break
        time.sleep(10)
    print(f"   {name} is up at {ip}", flush=True)
    return ip


def vm_down(name):
    """Shut it down and put it back as it was."""
    vmrun("stop", vmx(name), "soft", check=False)
    if vmx(name) in vmrun("list"):
        vmrun("stop", vmx(name), "hard", check=False)
    vmrun("revertToSnapshot", vmx(name), SNAP)
    vmrun("deleteSnapshot", vmx(name), SNAP)
    print(f"   {name} is off and back to its snapshot (deleted)", flush=True)


def ssh(ip, cmd, windows=False, stdin=None, timeout=1200):
    try:
        r = subprocess.run(["ssh", *OPTS, f"lab@{ip}", cmd], input=stdin, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "timeout"
    return (r.stdout + r.stderr).decode("utf-8", "replace").strip()


def tunnel(ip):
    return subprocess.Popen(["ssh", *OPTS, "-N", "-R", f"{DEVICE_PORT}:127.0.0.1:{DEVICE_PORT}",
                             "-R", f"{TLS_PORT}:127.0.0.1:{TLS_PORT}", f"lab@{ip}"])


class Linux:
    windows = False
    STATE = "/var/lib/mydm/state.json"

    def __init__(self, ip):
        self.ip = ip

    def run(self, cmd, stdin=None):
        return ssh(self.ip, cmd, stdin=stdin)

    def serial(self):
        return self.run("sudo cat /sys/class/dmi/id/product_serial").strip()

    def one_liner(self, line):
        return " ".join(self.run(f"{line} 2>&1 | tail -5; echo exit=$?").split())

    def state(self):
        try:
            return json.loads(self.run(f"sudo cat {self.STATE}"))
        except ValueError:
            return {}

    def uninstall(self):
        self.run("sudo systemctl stop mydm-agent 2>/dev/null; (sudo apt-get -y purge mydm-agent || sudo dnf -y remove mydm-agent) "
                 ">/dev/null 2>&1; sudo rm -rf /var/lib/mydm /etc/mydm /tmp/mdm-install.sh")

    def sync(self):
        return self.run("sudo mydm-agent sync 2>&1 | tail -2")


class Windows(Linux):
    windows = True
    STATE = r"C:\ProgramData\MyDM\state.json"
    AGENT = "& 'C:\\Program Files\\MyDM\\mydm-agent.exe'"

    def serial(self):
        return self.run("(Get-CimInstance Win32_BIOS).SerialNumber").strip()

    def one_liner(self, line):
        # As a person pastes it into an elevated PowerShell 5.1 (lab-win-unsigned-msi-test.py).
        out = self.run("powershell -NoProfile -Command 'iex ([Console]::In.ReadToEnd()); exit $LASTEXITCODE'; "
                       "'exit=' + $LASTEXITCODE", stdin=line.encode())
        return " ".join(out.split())[-700:]

    def state(self):
        try:
            return json.loads(self.run(f"Get-Content '{self.STATE}' -Raw"))
        except ValueError:
            return {}

    def uninstall(self):
        self.run("Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | "
                 "Where-Object { $_.DisplayName -like 'MyDM Agent*' -and $_.PSChildName -like '{*' } | ForEach-Object { "
                 "Start-Process msiexec.exe -ArgumentList '/x', $_.PSChildName, '/qn', '/norestart' -Wait }; "
                 "Remove-Item 'C:\\ProgramData\\MyDM' -Recurse -Force -ErrorAction SilentlyContinue")

    def sync(self):
        return self.run(f"{self.AGENT} sync 2>&1 | Select-Object -Last 2 | Out-String")

    def quiet_updates(self):
        # A VM that was off for days starts installing Windows updates, which stalls a slow disk.
        self.run("foreach ($s in 'wuauserv', 'UsoSvc', 'WaaSMedicSvc') { Set-Service $s -StartupType Disabled "
                 "-ErrorAction SilentlyContinue; Stop-Service $s -Force -ErrorAction SilentlyContinue }")


def creds_of(st, where):
    """What a real agent holds, written out for as_device()."""
    d = tempfile.mkdtemp(dir=LAB, prefix=where)
    certf, keyf = os.path.join(d, "cert.pem"), os.path.join(d, "key.pem")
    open(certf, "w").write("".join(st.get("cert_chain") or []))
    open(keyf, "w").write(st.get("device_key") or "")
    return {"id": st.get("device_id"), "credential": st.get("credential"), "cert": certf, "key": keyf,
            "cert_pem": (st.get("cert_chain") or [""])[0], "offline_secret": st.get("offline_secret")}


def new_device_after(before, platform):
    def look():
        now = {d["id"]: d for d in api("/devices?hide_retired=true&limit=500")["items"] if d["platform"] == platform}
        fresh = [d for i, d in now.items() if i not in before]
        return fresh[0] if fresh else None
    return wait(look, 300, 5)


def active_ids(platform):
    return {d["id"] for d in api("/devices?hide_retired=true&limit=500")["items"] if d["platform"] == platform}


def check_replacement(what, rid, old, new_id, group, user, old_creds, new_state, applied):
    """The checks every linked replacement must pass (contract §43.3)."""
    r = replacement(rid)
    ok(r["new_device_id"] == new_id, f"{what}: the replacement names the new record", r)
    ok(r["status"] == "done" and r.get("enrolled_at") and r.get("completed_at"),
       f"{what}: retire_old retire: pending, then enrolled and done in the enrollment ({r['status']})", r)
    n = device(new_id)
    ok(n.get("device_group_id") == group["id"], f"{what}: the new record has the old one's group", n.get("device_group_id"))
    ok(n.get("primary_user_id") == user["id"], f"{what}: and its primary user", n.get("primary_user_id"))
    ok(n.get("hostname") and n.get("serial") != old.get("serial"),
       f"{what}: the new record keeps its own name and serial ({n.get('hostname')}, {n.get('serial')})")
    o = device(old["id"])
    ok(o.get("status") == "retired", f"{what}: the old record is retired ({o.get('status')})")
    ret = [a for a in audit_actions(f"device:{old['id']}") if a.get("action") == "device.retire"]
    det = (ret[0].get("detail") if ret else None) or {}
    ok(det.get("replaced_by") == new_id and det.get("reason") == "replaced",
       f"{what}: retired with replaced_by the new record", ret[:1])
    ok(new_state.get("cert_chain") and new_state["cert_chain"][0] != old_creds["cert_pem"],
       f"{what}: the new device has a certificate of its own")
    ok(new_state.get("offline_secret") and new_state["offline_secret"] != old_creds.get("offline_secret"),
       f"{what}: and a new offline secret")
    refused = as_device(old_creds, "/device/v1/sync")
    ok(all(s != 200 for s in refused), f"{what}: the old certificate and credential are refused now ({refused})")
    acts = {a.get("action") for a in audit_actions(f"device:{old['id']}")}
    ok({"device.replace", "device.replaced", "device.retire"} <= acts, f"{what}: audit has device.replace, device.replaced, device.retire",
       sorted(a for a in acts if a))
    rows = json.dumps(timeline(new_id))
    ok(old_creds_serial(old) in rows, f"{what}: the new device's timeline names the old hardware", rows[:600])
    ok(wait(lambda: device(new_id).get("compliance") == "compliant", 420, 15),
       f"{what}: the new device reports compliant ({device(new_id).get('compliance')})")
    ok(applied(), f"{what}: the group's policy is applied on the new hardware")


def old_creds_serial(old):
    return old.get("serial") or "?"


# ---- parts -----------------------------------------------------------------------------------

def run_desktop(platform, old_vm, new_vm, settings, applied_on):
    cls = Windows if platform == "windows" else Linux
    # A clean slate: replacements an earlier, broken run left waiting would take this hardware
    # (the oldest waiting match wins).
    for r in api("/replacements?status=pending&limit=200")["items"]:
        api(f"/replacements/{r['id']}", method="DELETE")
    g, other, user = setup(platform, settings)
    releases()

    # The old PC: the real VM (Linux), or a record enrolled here (Windows).
    if old_vm:
        ip = vm_up(old_vm, False)
        t = tunnel(ip)
        try:
            time.sleep(3)
            v = cls(ip)
            before = active_ids(platform)
            out = v.one_liner(one_liner(platform, g))
            print("  ", out[-300:], flush=True)
            od = new_device_after(before, platform)
            ok(od is not None, f"the old PC {old_vm} enrolled with the one-liner", out)
            old = device(od["id"])
            api(f"/devices/{old['id']}", {"primary_user_id": user["id"]}, "PATCH")
            ok(wait(lambda: device(old["id"]).get("compliance") == "compliant", 420, 15), "the old PC reports compliant")
            old_creds = creds_of(v.state(), "old-")
            ok(as_device(old_creds, "/device/v1/sync") == [200, 200], "its certificate and credential work before the replacement")
        finally:
            t.terminate()
            vm_down(old_vm)
    else:
        old_creds = synthetic(platform, token(platform, g), f"LAB-OLD-{RUN}", f"LAB-OLD-{RUN}")
        old = device(old_creds["id"])
        api(f"/devices/{old['id']}", {"primary_user_id": user["id"]}, "PATCH")
        ok(as_device(old_creds, "/device/v1/sync") == [200, 200], "the old record's certificate and credential work")
    old = device(old["id"])

    p = api(f"/devices/{old['id']}/replace/preview")
    ok(p["carries"]["device_group_id"] == g["id"] and p["carries"]["primary_user_id"] == user["id"],
       "preview: the group and the primary user carry over", p["carries"])
    ok(set(p["retire_old"]) == {"wipe_now", "wipe_on_contact", "retire", "overlap"} and
       {"certificates", "offline_secret"} <= set(p["never_carried"]), "preview: retire choices, and what never carries", p)

    ip = vm_up(new_vm, platform == "windows")
    t = tunnel(ip)
    try:
        time.sleep(3)
        v = cls(ip)
        if platform == "windows":
            v.quiet_updates()
        v.uninstall()
        serial = v.serial()
        print(f"   {new_vm} serial: {serial}", flush=True)

        # 1. By serial: two old records wait, one for another serial, one for this hardware's.
        s_other = synthetic(platform, token(platform, g), f"LAB-OTHER-{RUN}", f"LAB-OTHER-{RUN}")
        s_this = synthetic(platform, token(platform, g), f"LAB-SER-{RUN}", f"LAB-SER-{RUN}")
        # Another person, so the token step below is reused hardware that brings a user of its own.
        user_b = api("/end-users", {"username": f"replace.{platform}.b.{RUN}", "display_name": f"Spare {platform} {RUN}"})
        api(f"/devices/{s_this['id']}", {"primary_user_id": user_b["id"]}, "PATCH")
        r_other = api(f"/devices/{s_other['id']}/replace", {"method": "serial", "serial": f"NOT-{serial}", "retire_old": "retire"})
        r_this = api(f"/devices/{s_this['id']}/replace", {"method": "serial", "serial": serial, "retire_old": "retire"})
        ok(not r_this.get("token") and not r_this.get("commands"), "serial method: no token, no command")
        before = active_ids(platform)
        out = v.one_liner(one_liner(platform, other))
        print("  ", out[-300:], flush=True)
        nd = new_device_after(before, platform)
        if not ok(nd is not None, f"{new_vm} enrolled with an ordinary token of another group", out):
            return
        st1 = v.state()
        check_replacement("serial", r_this["replacement_id"], device(s_this["id"]), nd["id"], g, user_b,
                          s_this, st1, lambda: applied_on(v))
        ro = replacement(r_other["replacement_id"])
        ok(ro["status"] == "pending" and not ro["new_device_id"] and device(s_other["id"])["status"] == "active",
           "serial method: the replacement for another serial still waits, its old record stays active", ro)
        api(f"/replacements/{r_other['replacement_id']}", method="DELETE")
        ok(replacement(r_other["replacement_id"])["status"] == "cancelled", "the waiting serial replacement is cancelled")

        # 2. By the replacement token's one-liner, replacing the first old PC.
        r = api(f"/devices/{old['id']}/replace", {"method": "token", "retire_old": "retire"})
        cmd = (r.get("commands") or {}).get("windows_powershell" if platform == "windows" else "linux_bash")
        ok(r.get("token") and cmd and r["token"] in cmd, "token method: a one-use token and its one-liner", r.keys())
        ok(replacement(r["replacement_id"])["status"] == "pending", "the replacement waits (pending)")
        v.uninstall()
        before = active_ids(platform)
        out = v.one_liner(cmd)
        print("  ", out[-300:], flush=True)
        nd2 = new_device_after(before, platform)
        if not ok(nd2 is not None, f"{new_vm} enrolled with the replacement's one-liner", out):
            return
        st2 = v.state()
        check_replacement("token", r["replacement_id"], old, nd2["id"], g, user, old_creds, st2, lambda: applied_on(v))
        ok(device(nd["id"])["status"] == "retired", "the hardware's earlier record (from the serial step) is retired")
        again = enroll_raw({"token": r["token"], "platform": platform, "hostname": "again", "serial": f"AGAIN-{RUN}"})
        ok("http_error" in again, f"the replacement token can't be used twice ({again})")
        v.uninstall()
    finally:
        t.terminate()
        vm_down(new_vm)


def one_liner(platform, group):
    r = api("/enrollment/one-liners", {"platform": platform, "device_group_id": group["id"]})
    return r["commands"]["windows_powershell" if platform == "windows" else "linux_bash"]


def run_server():
    g, _, user = setup("server", [])
    synth = lambda name: synthetic("linux", token("linux", g), f"LAB-{name}-{RUN}", f"LAB-{name}-{RUN}")
    round_wait = 400  # mdm-api's replacement step runs every 5 minutes

    print("1. wipe_now: the signed wipe is queued when the replacement starts")
    a = synth("WNOW")
    r = api(f"/devices/{a['id']}/replace", {"method": "token", "retire_old": "wipe_now"})
    w = wipes(a["id"])
    ok(len(w) == 1 and r["replacement"]["wipe_command_id"] == w[0].get("id", w[0].get("command_id")),
       "a wipe for the old device is queued at once", w)
    ok(device(a["id"])["status"] == "active", "the old record stays active until the wipe is done")

    print("2. wipe_on_contact and overlap: nothing before the replacement enrolls")
    b, c = synth("WOC"), synth("OVL")
    rb = api(f"/devices/{b['id']}/replace", {"method": "token", "retire_old": "wipe_on_contact"})
    rc = api(f"/devices/{c['id']}/replace", {"method": "token", "retire_old": "overlap", "overlap_days": 1})
    ok(not wipes(b["id"]) and not wipes(c["id"]), "no wipe queued at the start")
    nb = synthetic("linux", rb["token"], f"LAB-WOC-NEW-{RUN}", f"LAB-WOC-NEW-{RUN}")
    nc = synthetic("linux", rc["token"], f"LAB-OVL-NEW-{RUN}", f"LAB-OVL-NEW-{RUN}")
    ok(replacement(rb["replacement_id"])["status"] == "enrolled" and replacement(rc["replacement_id"])["status"] == "enrolled",
       "both replacements enrolled; the old records stay active",
       [replacement(rb["replacement_id"]), replacement(rc["replacement_id"])])
    ok(wait(lambda: wipes(b["id"]), round_wait), "wipe_on_contact: the replacement step queues the wipe after the enrollment")
    ok(not wipes(c["id"]), "overlap: no wipe while the overlap lasts")
    sql(f"UPDATE device_replacements SET enrolled_at = enrolled_at - interval '2 days' WHERE id = '{rc['replacement_id']}'")
    ok(wait(lambda: wipes(c["id"]), round_wait), "overlap: the wipe is queued once its days are over (enrolled_at moved back 2 days)")

    print("3. The wipe's acknowledgement retires the old record; the replacement is done")
    cid = replacement(rb["replacement_id"])["wipe_command_id"]
    st = ack(b, cid)
    ok(st in (200, 204), f"the old device acknowledges the wipe ({st})")
    ok(device(b["id"])["status"] == "retired", "the old record is retired by the done wipe")
    ok(wait(lambda: replacement(rb["replacement_id"])["status"] == "done", round_wait),
       "the replacement went pending, enrolled, done")
    acts = {x.get("action") for x in audit_actions(f"device:{b['id']}")}
    ok({"device.replace", "device.replaced", "device.replace_done"} <= acts, "audit: device.replace, device.replaced, device.replace_done", acts)

    print("4. Cancel makes the token unusable")
    d = synth("CANCEL")
    rd = api(f"/devices/{d['id']}/replace", {"method": "token", "retire_old": "retire"})
    api(f"/replacements/{rd['replacement_id']}", method="DELETE")
    ok(replacement(rd["replacement_id"])["status"] == "cancelled", "the replacement is cancelled")
    e = enroll_raw({"token": rd["token"], "platform": "linux", "hostname": "x", "serial": f"LAB-CNEW-{RUN}"})
    ok("http_error" in e, f"its token no longer enrolls ({e})")
    ok(device(d["id"])["status"] == "active", "the old record stays active")
    ok("device.replace_cancelled" in {x.get("action") for x in audit_actions(f"device:{d['id']}")} or
       any("cancel" in (x.get("action") or "") for x in audit_actions(f"device:{d['id']}")), "audit records the cancel")
    ok(api(f"/devices/{d['id']}/replace", {"method": "token", "retire_old": "retire"}, expect_error=True).get("replacement_id"),
       "a new replacement can be started after the cancel")

    print("5. The real Linux agent receives the wipe (in a throwaway container, never on a VM)")
    contained_wipe(g)


def contained_wipe(group):
    """The static agent enrolled from a container on the Podman machine's host network, replaced
    with wipe_now, then one sync: what does the agent do with the signed wipe?"""
    static = os.path.abspath(agent_file("-linux-x86_64"))
    mount = subprocess.run(["wsl.exe", "-d", "podman-machine-default", "-u", "root", "--exec", "wslpath", "-u",
                            os.path.dirname(static)], capture_output=True, text=True).stdout.strip()
    name = f"mydm-replace-wipe-{RUN}"
    tok = token("linux", group)
    base = PODMAN + ["run", "--rm", "--name", name, "--network", "host", "-v", f"{mount}:/a:ro",
                     "--entrypoint", "sh", "docker.io/library/postgres:17", "-c"]
    agent = f"/a/{os.path.basename(static)} --dir /s"
    script = (f"mkdir -p /s && printf '%s' {tok} > /s/t && {agent} enroll --server http://127.0.0.1:{DEVICE_PORT} "
              f"--token-file /s/t --allow-http >/dev/null 2>&1; cat /s/state.json | head -c 0; "
              f"while [ ! -f /tmp/go ]; do sleep 1; done; {agent} sync 2>&1 | tail -3; echo; "
              f"{agent} status 2>&1 | head -3")
    before = active_ids("linux")
    p = subprocess.Popen(base + [script], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    x = wait(lambda: [d for d in api("/devices?hide_retired=true&limit=500")["items"]
                      if d["platform"] == "linux" and d["id"] not in before], 120, 3)
    if not ok(x, "the agent in the container enrolled"):
        subprocess.run(PODMAN + ["rm", "-f", name], capture_output=True)
        print("  ", p.communicate(timeout=60)[0][-800:], flush=True)
        return
    xid = x[0]["id"]
    r = api(f"/devices/{xid}/replace", {"method": "token", "retire_old": "wipe_now"})
    cid = r["replacement"]["wipe_command_id"]
    subprocess.run(PODMAN + ["exec", name, "touch", "/tmp/go"], capture_output=True)
    out, _ = p.communicate(timeout=300)
    print("  ", " ".join(out.split())[-500:], flush=True)
    c = next((c for c in commands(xid) if c.get("id", c.get("command_id")) == cid), {})
    print("   wipe command:", {k: c.get(k) for k in ("status", "detail", "result") if k in c}, flush=True)
    ok(c.get("status") == "unsupported", f"the desktop agent answers the wipe `unsupported` and erases nothing ({c.get('status')})", c)
    ok(device(xid)["status"] == "active", "the old record stays active: an unsupported wipe retires nothing")
    print("   NOTE: with a wipe choice, a Windows or Linux replacement therefore stays `enrolled` until the old record is retired by hand",
          flush=True)


if part == "linux":
    run_desktop("linux", "mdm-ubuntu", "mdm-rocky",
                [{"type": "linux.sysctl@1", "value": {"values": {"vm.swappiness": "37"}}}],
                lambda v: v.run("cat /proc/sys/vm/swappiness").strip() == "37")
elif part == "windows":
    run_desktop("windows", None, "mdm-win11",
                [{"type": "windows.registry@1", "value": {"values": [
                    {"key": "HKLM\\SOFTWARE\\MyDMLab", "name": "Replace", "type": "dword", "data": 43}]}}],
                lambda v: v.run("(Get-ItemProperty HKLM:\\SOFTWARE\\MyDMLab -ErrorAction SilentlyContinue).Replace").strip() == "43")
elif part == "server":
    run_server()
elif part == "wipe":  # only the container step of `server`
    contained_wipe(setup("server", [])[0])
else:
    sys.exit("part: linux, windows or server")
print(f"{passed} of {passed + failed} passed")
sys.exit(1 if failed else 0)
