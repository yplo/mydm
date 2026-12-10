# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: network quarantine through FreeRADIUS (docs/WEB-ADMIN.md "Compliance actions and
network quarantine", docs/design/compliance-configuration.md), end to end with the real binaries.

    python server/deploy/lab-radius-test.py build          # Linux binaries in a rust container
    python server/deploy/lab-radius-test.py                # the run
    python server/deploy/lab-radius-test.py --down

`build` compiles mdm-api, mdm-device, mdm-keytool and mdm-agent for Linux in
docker.io/library/rust:1-bookworm (target in the podman volume mydm-radius-target, 4 jobs at
nice 10: a heavy job, one at a time). The run starts a debian:bookworm container (podman, host
network) with FreeRADIUS 3 from Debian, a branch test server (mdm-api 127.0.0.1:18880, mdm-device
:18881, database mdm_radius_lab) and an enrolled agent. FreeRADIUS gets the guide's `exec` module
and script word for word, except the server address (plain HTTP in the lab) and the CA option.
radclient then authenticates a test user with the agent's MAC as Calling-Station-Id:

1. not quarantined: Access-Accept without VLAN attributes;
2. quarantined by hand with a VLAN: the reply carries that VLAN;
3. released: no VLAN again;
4. a compliance action plan quarantines the device by itself once a failing setting makes it
   non-compliant (no VLAN named: the guide's default `quarantine`), and releases it when the
   setting is dropped;
5. an unknown MAC and an unreachable MyDM: Access-Accept without VLAN (the script adds nothing).

Prints PASS / FAIL lines and a total; removes the container and database at the end.
"""
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
LAB = os.path.join(ROOT, ".lab-radius")
API = "http://127.0.0.1:18880"
DB = "mdm_radius_lab"
CT = "mydm-radius"
VOL = "mydm-radius-target"
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def wsl(cmd, timeout=900):
    r = subprocess.run(["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--", "sh", "-c", cmd],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    return (r.stdout + r.stderr).strip()


def ct(cmd, timeout=900):
    """A shell command in the test container."""
    return wsl(f"podman exec {CT} sh -c {json.dumps(cmd)}", timeout)


def wslpath(p):
    p = os.path.abspath(p).replace("\\", "/")
    return "/mnt/" + p[0].lower() + p[2:]


def build():
    cmd = (f"nice -n 10 podman run --rm -e CARGO_BUILD_JOBS=4 -e CARGO_TARGET_DIR=/target "
           f"-v {wslpath(ROOT)}:/src -v mydm-cargo:/usr/local/cargo/registry -v {VOL}:/target "
           f"-w /src/server docker.io/library/rust:1-bookworm "
           f"sh -c 'cargo build -p mdm-api -p mdm-device -p mdm-keytool -p mdm-agent --bins 2>&1 | tail -5'")
    print(wsl(cmd, timeout=7200))


def down():
    wsl(f"podman rm -f {CT} >/dev/null 2>&1; podman exec mdm-db psql -U mdm -d mdm -c 'DROP DATABASE IF EXISTS {DB} WITH (FORCE)'")


def api(path, body=None, method=None, token=None):
    token = token or open(os.path.join(LAB, "admin.txt")).read().strip()
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read()
            return json.loads(t) if t else {}
    except urllib.error.HTTPError as e:
        return {"http_error": e.code, "body": e.read().decode(errors="replace")[:300]}


def wait(what, f, seconds=180, every=5):
    end = time.time() + seconds
    while time.time() < end:
        r = f()
        if r:
            return r
        time.sleep(every)
    print("  (timed out waiting for " + what + ")", flush=True)
    return None


def radius(mac):
    """radclient's answer for the test user from `mac` (code line and reply attributes)."""
    return ct(f"printf 'User-Name = \"alice\"\\nUser-Password = \"lab-pass\"\\nCalling-Station-Id = \"{mac}\"\\n' "
              f"| radclient -x -r 1 -t 10 127.0.0.1:1812 auth testing123 2>&1")


def vlan_of(answer):
    m = re.search(r'Tunnel-Private-Group-Id(?::0)? = "([^"]*)"', answer)
    return m.group(1) if m else None


def section(text, start, end):
    """The text of the guide between `start` and the next `end` (a fenced block's body)."""
    i = text.index(start) + len(start)
    return text[i:text.index(end, i)]


if len(sys.argv) > 1 and sys.argv[1] == "build":
    build()
    sys.exit(0)
if len(sys.argv) > 1 and sys.argv[1] == "--down":
    down()
    sys.exit(0)

os.makedirs(LAB, exist_ok=True)
if not os.path.exists(os.path.join(LAB, "admin.txt")):
    open(os.path.join(LAB, "admin.txt"), "w").write(os.urandom(32).hex())
admin = open(os.path.join(LAB, "admin.txt")).read().strip()

# The guide's FreeRADIUS module and script, taken from the guide itself.
guide = open(os.path.join(ROOT, "docs", "WEB-ADMIN.md"), encoding="utf-8").read()
module = section(guide, "```\n# mods-enabled/mydm_nac\n", "```")
module = "\n".join(l for l in module.splitlines() if not l.startswith("#"))
script = section(guide, "```sh\n#!/bin/sh\n# /etc/freeradius/mydm-nac.sh", "```")
script = "#!/bin/sh\n# /etc/freeradius/mydm-nac.sh" + script
lab_script = (script.replace("https://mdm.example", API)
              .replace(" --cacert /etc/freeradius/mydm-ca.pem", ""))
ok("https://mdm.example" not in lab_script and "--cacert" not in lab_script,
   "the guide's script, pointed at the lab server")
open(os.path.join(LAB, "mydm-nac.sh"), "w", newline="\n").write(lab_script)
open(os.path.join(LAB, "mydm_nac"), "w", newline="\n").write(module.strip() + "\n")

try:
    down()
    wsl(f"podman exec mdm-db psql -U mdm -d mdm -c 'CREATE DATABASE {DB} OWNER mdm'")
    wsl(f"podman run -d --name {CT} --network host -v {VOL}:/target:ro -v {wslpath(ROOT)}:/src "
        f"docker.io/library/debian:bookworm sleep infinity")
    ct("apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q "
       "freeradius freeradius-utils curl python3 >/dev/null 2>&1; "
       "mkdir -p /opt/r && cp /target/debug/mdm-api /target/debug/mdm-device /target/debug/mdm-keytool "
       "/target/debug/mdm-agent /opt/r/", timeout=1800)
    ok("FreeRADIUS Version 3" in ct("freeradius -v | head -1"), "FreeRADIUS 3 from Debian in the container")

    kek = "kek-1:" + __import__("base64").urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    env = f"MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:{os.environ.get('MYDM_DB_PORT', '5432')}/{DB} MDM_KEK={kek} MDM_CONTENT_DIR=/tmp/content RUST_LOG=info"
    ct(f"mkdir -p /tmp/content && {env} MDM_API_LISTEN=127.0.0.1:18880 MDM_ADMIN_TOKENS={admin} "
       f"MDM_APP_UPDATES_TICK_SECS=0 MDM_PUBLIC_URL=http://127.0.0.1:18881 nohup /opt/r/mdm-api > /tmp/api.log 2>&1 &")
    ct(f"{env} MDM_DEVICE_LISTEN=127.0.0.1:18881 nohup /opt/r/mdm-device > /tmp/device.log 2>&1 &")
    ok(wait("the API", lambda: "v1" in ct("curl -fsS http://127.0.0.1:18880/api/versions"), seconds=120),
       "branch test server up")
    print("  " + ct(f"cd /src && API={API} ADMIN={admin} LAB=.lab-radius KEYTOOL=/opt/r/mdm-keytool "
                    f"sh server/deploy/lab-setup.sh 2>&1 | tail -1"))

    # The device: an enrolled agent in the same container, reporting its network interfaces.
    g = api("/device-groups", {"name": "RADIUS lab"})
    gid = g["id"]
    t = api("/enrollment-tokens", {"platform": "linux", "device_group_id": gid})
    print("  " + ct(f"/opt/r/mdm-agent --dir /var/lib/r enroll --server http://127.0.0.1:18881 --token {t['token']} "
                    f"--allow-http 2>&1 | tail -1"))
    ct("cd /tmp && nohup /opt/r/mdm-agent --dir /var/lib/r run > /tmp/agent.log 2>&1 &")
    dev = ct("sed -n 's/.*\"device_id\": *\"\\([^\"]*\\)\".*/\\1/p' /var/lib/r/state.json | head -1")
    ok(len(dev) == 36, f"agent enrolled ({dev})")

    def mac_reported():
        inv = api(f"/devices/{dev}/inventory")
        net = json.dumps(inv)
        macs = [m for m in re.findall(r'"mac":\s*"([0-9A-Fa-f:.-]{12,17})"', net)
                if re.sub(r"[^0-9a-fA-F]", "", m) not in ("000000000000",)]
        return macs[0] if macs else None
    mac = wait("the network inventory", mac_reported, seconds=120)
    ok(mac is not None, f"the agent reported a MAC address ({mac})")
    mac = mac or "02:00:00:00:00:01"
    dashed = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
    dashed = "-".join(dashed[i:i + 2] for i in range(0, 12, 2))

    # The NAC's API token: Read-only, as the guide says.
    tok = api("/api-tokens", {"name": "FreeRADIUS lab", "role": "read_only", "ttl_days": 1})
    ok("token" in tok, f"Read-only API token for the RADIUS server ({tok.get('http_error', 'ok')})")
    look = api(f"/nac/lookup?mac={mac}", token=tok.get("token"))
    ok(look.get("access") == "allow", f"Read-only token may look a device up ({look.get('access')})")

    # FreeRADIUS as the guide sets it up (Debian keeps its configuration in /etc/freeradius/3.0).
    ct("cp /src/.lab-radius/mydm-nac.sh /etc/freeradius/mydm-nac.sh && chmod 755 /etc/freeradius/mydm-nac.sh && "
       "cp /src/.lab-radius/mydm_nac /etc/freeradius/3.0/mods-enabled/mydm_nac && "
       "sed -i 's/^post-auth {/post-auth {\\n\\tmydm_nac/' /etc/freeradius/3.0/sites-enabled/default && "
       "printf 'alice Cleartext-Password := \"lab-pass\"\\n' >> /etc/freeradius/3.0/mods-config/files/authorize")
    ct(f"printf '%s' '{tok.get('token', '')}' > /etc/freeradius/mydm-token && chown freerad /etc/freeradius/mydm-token "
       "&& chmod 400 /etc/freeradius/mydm-token")
    ok("Configuration appears to be OK" in ct("freeradius -XC 2>&1 | tail -3"), "FreeRADIUS accepts the guide's module")
    ct("nohup freeradius -X > /tmp/radius.log 2>&1 &")
    wait("FreeRADIUS", lambda: "Ready to process requests" in ct("grep -a Ready /tmp/radius.log"), seconds=30, every=2)

    a = radius(dashed)
    ok("Access-Accept" in a and vlan_of(a) is None, "not quarantined: Access-Accept without a VLAN")

    q = api(f"/devices/{dev}/quarantine", {"vlan": "99", "reason": "RADIUS lab"})
    ok("http_error" not in q, f"quarantined by hand with VLAN 99 ({q.get('http_error', 'ok')})")
    a = radius(dashed)
    ok("Access-Accept" in a and vlan_of(a) == "99" and "Tunnel-Type" in a,
       f"quarantined: the reply puts the device on VLAN 99 ({vlan_of(a)})")
    a = radius(mac.lower())
    ok(vlan_of(a) == "99", "the MAC in another notation is matched too")
    listed = api("/nac/quarantined", token=tok.get("token"))
    ok(dev in json.dumps(listed), "the device is in the quarantined list for list-syncing NACs")

    r = api(f"/devices/{dev}/quarantine", method="DELETE")
    ok("http_error" not in r, "released by hand")
    a = radius(dashed)
    ok("Access-Accept" in a and vlan_of(a) is None, "released: no VLAN again")

    # A plan quarantines by itself: a sysctl the container can't write makes the device non-compliant.
    p = api("/policies", {"name": "RADIUS lab failing setting"})
    v = api(f"/policies/{p['id']}/versions", {"settings": [{"type": "linux.sysctl@1", "value": {
        "values": {"kernel.mydm_lab_missing": "1"}}}]})
    ok("http_error" not in v, f"policy with a setting the device can't apply ({v.get('http_error', 'ok')})")
    api(f"/device-groups/{gid}/policies", {"assignments": [{"policy_id": p["id"], "version": 1, "priority": 10}]}, "PUT")
    plan = api(f"/device-groups/{gid}/compliance-actions", {"steps": [{"after_hours": 0, "action": "quarantine"}]}, "PUT")
    ok("http_error" not in plan, f"compliance action plan: quarantine at once ({plan.get('http_error', 'ok')})")
    ct("pkill -f '/opt/r/mdm-agent' ; sleep 1; cd /tmp && nohup /opt/r/mdm-agent --dir /var/lib/r run >> /tmp/agent.log 2>&1 &")

    def noncompliant():
        d = api(f"/devices/{dev}")
        return d if d.get("compliance") == "non_compliant" else None
    ok(wait("a non-compliant report", noncompliant, seconds=240) is not None, "the device reported non-compliant")
    api("/compliance/actions/run", {})
    a = radius(dashed)
    ok(vlan_of(a) == "quarantine", f"the plan quarantined it: the guide's default VLAN ({vlan_of(a)})")

    api(f"/device-groups/{gid}/policies", {"assignments": []}, "PUT")
    ct("pkill -f '/opt/r/mdm-agent' ; sleep 1; cd /tmp && nohup /opt/r/mdm-agent --dir /var/lib/r run >> /tmp/agent.log 2>&1 &")

    def compliant():
        d = api(f"/devices/{dev}")
        return d if d.get("compliance") == "compliant" else None
    ok(wait("a compliant report", compliant, seconds=240) is not None, "the device is compliant again")
    api("/compliance/actions/run", {})
    a = radius(dashed)
    ok("Access-Accept" in a and vlan_of(a) is None, "compliant again: the plan's quarantine ended")

    audit = json.dumps(api("/audit?limit=300"))
    ok("device.quarantined" in audit and "device.quarantine_released" in audit and "compliance.action" in audit,
       "quarantines, releases and the plan's step are in the audit log")
    a = radius("02-00-5E-10-20-30")
    ok("Access-Accept" in a and vlan_of(a) is None, "an unknown MAC: no VLAN (the RADIUS server's own rule)")
    ct("pkill -f /opt/r/mdm-api; sleep 1")
    a = radius(dashed)
    ok("Access-Accept" in a and vlan_of(a) is None, "MyDM unreachable: the script adds nothing")
except Exception as e:
    ok(False, f"the run stopped: {e!r}")
finally:
    try:
        print("--- radius log tail ---\n" + ct("grep -aiE 'mydm_nac|Tunnel-' /tmp/radius.log | tail -n 8"))
    except Exception:
        pass
    down()
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
