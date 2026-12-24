# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the FreeBSD agent end to end on a FreeBSD VM (docs/design/freebsd-agent.md), against
the branch test server of lab-freebsd-run.sh.

    python server/deploy/lab-freebsd-test.py <vm ip> <mydm-agent-<v>-freebsd-x86_64.pkg> <version> \
        [<newer package> <its version> [<broken package> <its version>]]

Uploads the package as the current pkg-x86_64 agent release, pastes the FreeBSD one-liner into a
root shell on the VM (script and package hash-checked, pkg add, rc.d service, enrollment over
HTTPS pinned to the lab root through SSH reverse tunnels), then checks inventory, every FreeBSD
setting with drift and undo, credential rotation against master.passwd, a package from the
content store, scripts, a wrong clock, and unenroll with self-removal. With a newer package the
agent updates itself to it (a release signed offline with a lab key); with a broken one (built with
MDM_AGENT_LAB_FAIL_SYNC=1, and a version newer still) it goes back after the 10-minute health window. Prints PASS / FAIL lines and a total.
"""
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
# LAB_KEY: the lab VMs' SSH key, for a checkout that isn't beside the main one.
KEY = os.environ.get("LAB_KEY") or os.path.join(ROOT, ".lab", "vm_ed25519")
if not os.path.exists(KEY):  # a worktree: the key is in the main checkout
    KEY = os.path.join(ROOT, "..", "mydm", ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-freebsd")
API = "http://127.0.0.1:18970"

ip, pkgfile, version = sys.argv[1], sys.argv[2], sys.argv[3]
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
        "-o", "LogLevel=ERROR", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
SSH = ["ssh"] + OPTS + [f"lab@{ip}"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what, flush=True)
    else:
        failed += 1
        print("FAIL:", what, flush=True)


def vm(cmd, timeout=900, stdin=None):
    # Bytes, not text: on Windows a text pipe would turn "\n" into "\r\n", and sh then sees "\r".
    r = subprocess.run(SSH + [cmd], capture_output=True, timeout=timeout,
                       input=stdin.encode() if stdin is not None else None)
    out, err = r.stdout.decode(errors="replace").strip(), r.stderr.decode(errors="replace").strip()
    return out or err


def api(path, body=None, method=None, raw=None, ctype="application/json"):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if data is not None else "GET"),
                                 data=data, headers={"Authorization": f"Bearer {admin}", "Content-Type": ctype})
    try:
        with urllib.request.urlopen(req) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        print("  API", req.get_method(), path, e.code, e.read()[:500], flush=True)
        raise


def sync():
    return vm("sudo mydm-agent sync 2>&1 | tail -40")


def assign(group, pol, settings):
    r = api(f"/policies/{pol}/versions", {"settings": settings})
    api(f"/device-groups/{group}/policies",
        {"assignments": [{"policy_id": pol, "version": r["version"], "priority": 10}]}, "PUT")


def find(o, key):
    """Every item of every list called `key`, wherever it is in the answer."""
    if isinstance(o, dict):
        return (o[key] if isinstance(o.get(key), list) else []) + [x for v in o.values() for x in find(v, key)]
    return [x for v in o for x in find(v, key)] if isinstance(o, list) else []


def lab(*args):
    """mdm-keytool inside the lab server's container, where .lab-freebsd is /lab."""
    r = subprocess.run(["wsl.exe", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--exec", "podman", "exec",
                        "mydm-lab-freebsd", "/target/debug/mdm-keytool", *args], capture_output=True, text=True)
    if r.returncode:
        print("   keytool:", r.stderr.strip()[-400:], flush=True)
    return r.returncode == 0


def release_key():
    """An offline release key, registered, in a manifest signed with the lab's trust root, active."""
    path = os.path.join(LAB, "release-1.json")
    if not os.path.exists(path):
        lab("release-key-new", "--version", "1", "--out", "/lab/release-1.json")
    k = json.load(open(path))
    if any(x["kid"] == k["kid"] and x["status"] == "active" for x in api("/keys")):
        return
    api("/key-manifests/offline-keys", {"role": "release", "public_key": k["public_key"], "kid": k["kid"]})
    json.dump(api("/key-manifests/draft"), open(os.path.join(LAB, "draft.json"), "w"))
    lab("manifest-sign", "--key", "/lab/root-1.json", "--in", "/lab/draft.json", "--out", "/lab/signed.json")
    api("/key-manifests", {"envelope": json.load(open(os.path.join(LAB, "signed.json")))})
    api(f"/keys/{k['kid']}/activate", method="POST")
    sync()


def wait_version(want, seconds):
    got, end = "", time.time() + seconds
    while time.time() < end:
        got = (vm("mydm-agent --version 2>/dev/null").split() or [""])[-1]
        if got == want:
            break
        time.sleep(10)
    return got


def someone_sets_password(new):
    """A person without rights changes their own password with `passwd`: (whether it changed, what it said)."""
    old = "old" + secrets.token_hex(12)
    vm("sudo pw usermod mydmpwtest -h 0", stdin=old + "\n")
    field = "sudo grep '^mydmpwtest:' /etc/master.passwd | cut -d: -f2"
    was = vm(field)
    said = vm("sudo -u mydmpwtest passwd 2>&1", stdin=f"{old}\n{new}\n{new}\n", timeout=60)
    return was != vm(field), said


def state_of(out, ty):
    line = next((ln for ln in out.splitlines() if ty in ln), "")
    return line


# A clean start.
vm("sudo service mydm_agent onestop >/dev/null 2>&1; sudo pkg delete -y mydm-agent >/dev/null 2>&1; "
   "sudo rm -rf /var/db/mydm /var/log/mydm /usr/local/etc/rc.d/mydm_agent; sudo sysrc -x mydm_agent_enable >/dev/null 2>&1; true")
before = {
    "see_other_uids": vm("sysctl -n security.bsd.see_other_uids"),
    "login_conf": vm("sha256 -q /etc/login.conf"),
    "pam_passwd": vm("sha256 -q /etc/pam.d/passwd"),
    "nfs": vm("sysrc -n nfs_server_enable 2>/dev/null || echo unset"),
    "ntp_conf": vm("sha256 -q /etc/ntp.conf"),
    "pf_conf": vm("test -e /etc/pf.conf && sha256 -q /etc/pf.conf || echo none"),
    "clear_tmp": vm("sysrc -n clear_tmp_enable 2>/dev/null || echo unset"),
}
print("  before:", before, flush=True)

# A real package for freebsd.pkg_package@1: fetched on the VM from FreeBSD's repository.
vm("sudo rm -rf /tmp/mydm-pkgs && sudo pkg fetch -q -y -o /tmp/mydm-pkgs tree >/dev/null 2>&1; sudo chmod -R a+rX /tmp/mydm-pkgs; true")
# pkg names the cached file tree-<version>~<hash>.pkg, sometimes with a '$' in it: copy it to a plain name.
vm("cp \"$(find /tmp/mydm-pkgs -name 'tree-*.pkg' | head -1)\" /tmp/mydm-tree.pkg")
tree = "/tmp/mydm-tree.pkg"
tmp = tempfile.mkdtemp()
local_tree = os.path.join(tmp, "tree.pkg")
subprocess.run(["scp", "-q"] + OPTS + [f"lab@{ip}:{tree}", local_tree], check=True)
tree_version = vm(f"pkg query -F {tree} %v")
tree_sha = api("/content", raw=open(local_tree, "rb").read(), ctype="application/octet-stream")["sha256"]
ok(len(tree_sha) == 64, f"tree {tree_version} uploaded to the content store")

# The agent package as the current FreeBSD release.
rel = api(f"/agent-releases/desktop?package=pkg&arch=x86_64&version={version}", raw=open(pkgfile, "rb").read(),
          ctype="application/octet-stream")
ok(rel.get("platform") == "freebsd", f"agent package registered as pkg-x86_64 {version} for FreeBSD")

# A package that needs another one: the .pkg alone goes through MyDM, its dependency must come from
# the VM's own repositories.
vm("sudo pkg delete -y -q jq oniguruma >/dev/null 2>&1; sudo pkg fetch -q -y -o /tmp/mydm-pkgs jq >/dev/null 2>&1; sudo chmod -R a+rX /tmp/mydm-pkgs; true")
vm("cp \"$(find /tmp/mydm-pkgs -name 'jq-*.pkg' | head -1)\" /tmp/mydm-jq.pkg")
local_jq = os.path.join(tmp, "jq.pkg")
subprocess.run(["scp", "-q"] + OPTS + [f"lab@{ip}:/tmp/mydm-jq.pkg", local_jq], check=True)
jq_version = vm("pkg query -F /tmp/mydm-jq.pkg %v")
jq_sha = api("/content", raw=open(local_jq, "rb").read(), ctype="application/octet-stream")["sha256"]

# An encrypted filesystem (GELI on a memory disk) for the inventory; the key file is thrown away with it.
vm("sudo sh -c 'kldload -n geom_eli; mdconfig -a -t swap -s 64m -u 77 && dd if=/dev/random of=/tmp/mydm-geli.key bs=64 count=1 2>/dev/null && "
   "geli init -P -K /tmp/mydm-geli.key /dev/md77 && geli attach -p -k /tmp/mydm-geli.key /dev/md77 && newfs -U /dev/md77.eli && "
   "mkdir -p /mnt/mydm-geli && mount /dev/md77.eli /mnt/mydm-geli' >/dev/null 2>&1; true")

# Each `mydm-agent sync` is a new process, and a new process compares the clock once: allow
# more asks than the default 6 per device and hour (as lab-linux-time-test.py does).
api("/settings", {"values": {"time.max_per_device_hour": 60}}, "PATCH")
group = next((g for g in api("/device-groups") if g["name"] == "FreeBSD lab"), None) or api("/device-groups", {"name": "FreeBSD lab"})
pol = next((p for p in api("/policies") if p["name"] == "FreeBSD lab"), None) or api("/policies", {"name": "FreeBSD lab"})
assign(group["id"], pol["id"], [])
lines = api("/enrollment/one-liners", {"platform": "freebsd", "device_group_id": group["id"]})
cmd = lines["commands"].get("freebsd_sh", "")
ok(cmd.startswith("fetch -q -o /tmp/mdm-install.sh http://127.0.0.1:18971/mdm/install.sh && sha256 -q -c "),
   "the server offers a FreeBSD one-liner")

tunnel = subprocess.Popen(["ssh"] + OPTS + ["-N", "-R", "18971:127.0.0.1:18971", "-R", "18973:127.0.0.1:18973", f"lab@{ip}"])
try:
    time.sleep(3)
    # Pasted into a root shell, exactly as an admin would.
    secret = cmd.split("printf '%s\\n' ", 1)[1].split(" ", 1)[0] if "printf '%s\\n' " in cmd else "\0"
    print("   one-liner:", cmd.replace(secret, "<token>"), flush=True)
    out = vm("sudo sh -s 2>&1", stdin=cmd + "\n", timeout=600)
    print("  ", out.replace(secret, "<token>").replace("\n", "\n   "), flush=True)
    if "mydm: enrolled" not in out:
        sys.exit("the one-line install failed; stopping here")
    ok("mydm: enrolled" in out, "one-line install and enrollment")
    ok("pkg-x86_64 verified" in out, "the script checked the package's hash")
    ok("is running" in vm("sudo service mydm_agent status 2>&1"), "rc.d service mydm_agent running under daemon(8)")
    ok(vm("sysrc -n mydm_agent_enable") == "YES", "service enabled in rc.conf")
    ok("/var/log/mydm/agent.log" in vm("cat /usr/local/etc/newsyslog.conf.d/mydm-agent.conf"), "newsyslog rolls the service log")
    st = vm("sudo mydm-agent status 2>&1")
    print("  ", st.replace("\n", "\n   ")[:1500], flush=True)
    ok("certificate" in st, "device signs in with its certificate")
    dev = next((ln.split(":", 1)[1].strip() for ln in st.splitlines() if ln.startswith("device:")), "")
    ok(vm("sudo stat -f %Lp /var/db/mydm") == "700", "state folder /var/db/mydm is root only")

    # Inventory.
    sync()
    d = api(f"/devices/{dev}")
    ok(d.get("platform") == "freebsd", "the device is listed as FreeBSD")
    inv = api(f"/devices/{dev}/inventory")
    text = json.dumps(inv)
    ok("freebsd_version" in text and "14.5" in text, "inventory reports the FreeBSD version")
    ok('"pkg:' in text, "inventory lists pkg packages")
    ok("securelevel" in text, "inventory reports securelevel")

    sections = inv.get("sections", inv)
    vols = json.dumps((sections.get("security") or {}).get("data") or sections)
    ok('"/mnt/mydm-geli", "encrypted": true' in text.replace('"method": "geli", ', "") or
       any(v.get("mount") == "/mnt/mydm-geli" and v.get("encrypted") for v in find(inv, "volumes")),
       f"inventory: the GELI filesystem is reported as encrypted ({vols[:200]})")
    ok(any(v.get("mount") == "/" and v.get("encrypted") is False for v in find(inv, "volumes")), "inventory: / is reported as not encrypted")
    ok(ip in text, "inventory: the network section has the VM's address")

    # Settings.
    ca = vm("cd /tmp && openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null -subj '/CN=MyDM FreeBSD Lab CA' "
            "-addext basicConstraints=critical,CA:TRUE -days 2 2>/dev/null | grep -v -- -----")
    ca_b64 = "".join(ca.split())
    rules = "pass in quick proto tcp to port 22\npass out all keep state\npass in quick proto icmp"
    settings = [
        {"type": "freebsd.sysctl@1", "id": "lab", "value": {"values": {"security.bsd.see_other_uids": 0}}},
        {"type": "freebsd.rc_conf@1", "id": "lab", "value": {"variables": {"clear_tmp_enable": True},
                                                            "services": {"ftpd": {"enable": True}, "nfsd": {"enable": False}}}},
        {"type": "freebsd.pf@1", "id": "lab", "value": {"enable": True, "rules": rules}},
        {"type": "desktop.password@1", "value": {"min_length": 12, "complexity": True, "max_age_days": 90}},
        {"type": "desktop.time@1", "value": {"ntp_servers": ["0.freebsd.pool.ntp.org"], "timezone": "Asia/Singapore"}},
        {"type": "desktop.ca_certificates@1", "id": "lab", "value": {"certificates": [{"name": "MyDM FreeBSD Lab CA", "x509": ca_b64}]}},
        {"type": "desktop.credential_rotation@1", "value": {"account": "mydmadmin", "length": 24, "create_if_missing": True}},
        {"type": "freebsd.pkg_package@1", "id": "tree", "value": {"name": "tree", "package_name": "tree", "version": tree_version,
                                                                 "uninstall_on_removal": True, "mdm": {"sha256": tree_sha}}},
        {"type": "freebsd.pkg_package@1", "id": "jq", "value": {"name": "jq", "package_name": "jq", "version": jq_version,
                                                               "uninstall_on_removal": True, "mdm": {"sha256": jq_sha, "abi": "FreeBSD:14:amd64"}}},
        {"type": "freebsd.pkg_package@1", "id": "other-abi", "value": {"name": "jq for 15", "package_name": "mydm-other-abi", "version": "1",
                                                                      "mdm": {"sha256": jq_sha, "abi": "FreeBSD:15:aarch64"}}},
        {"type": "freebsd.updates@1", "value": {"base": "off", "packages": "notify", "check_hours": 1}},
        {"type": "mdm.update_schedule@1", "value": {"business_hours": [
            {"days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"], "start": "00:00", "end": "23:59"}]}},
        {"type": "mdm.signed_time@1", "value": {"set_clock": "impossible_only"}},
        # An edge that isn't there: downloads fall back to the server.
        {"type": "mdm.content_sources@1", "value": {"sources": [{"url": "http://127.0.0.1:9"}]}},
    ]
    assign(group["id"], pol["id"], settings)
    out = sync()
    out = sync()
    print("  ", out.replace("\n", "\n   "), flush=True)
    ok(vm("sysctl -n security.bsd.see_other_uids") == "0", "freebsd.sysctl: value set")
    ok(vm("ls /etc/sysctl.conf.d/mydm-*.conf 2>/dev/null") != "", "freebsd.sysctl: kept for the next boot")
    ok(vm("sysrc -n clear_tmp_enable") == "YES", "freebsd.rc_conf: variable set")
    # ftpd rather than ntpd: the lab clock is far from real time, so ntpd stops at its panic threshold.
    ok("is running" in vm("sudo service ftpd status 2>&1"), "freebsd.rc_conf: ftpd enabled and running")
    ok("port = ssh" in vm("sudo pfctl -a mydm -s rules 2>/dev/null") or "port = 22" in vm("sudo pfctl -a mydm -s rules 2>/dev/null"),
       "freebsd.pf: rules loaded in the anchor mydm")
    ok("anchor" in vm("sudo grep -A3 'BEGIN MyDM' /etc/pf.conf"), "freebsd.pf: anchor lines in /etc/pf.conf")
    ok(vm("true") == "", "SSH still reaches the VM with pf on")
    lc = vm("sed -n '/^default:/,/^[a-z]*:/p' /etc/login.conf")
    ok("minpasswordlen=12" in lc and "passwordtime=90d" in lc, "desktop.password: login.conf default class")
    # What `passwd` accepts from a person: 12 characters of at least three kinds.
    vm("sudo pw useradd mydmpwtest -m -s /bin/sh")
    body = secrets.token_hex(8)
    for new, want, what in [("m#R7k" + body[:3], False, "8 characters are refused"),
                            ("".join(chr(97 + int(c, 16)) for c in body), False, "16 lower case letters are refused"),
                            ("m#R7k" + body + "q", True, "22 mixed characters are accepted")]:
        done, said = someone_sets_password(new)
        ok(done == want, f"desktop.password: {what} by passwd" + ("" if done == want else f" ({said[-300:]!r})"))
    ok(vm("sysrc -n nfs_server_enable") == "NO" and "unknown" in vm("sysrc nfsd_enable 2>&1"),
       "freebsd.rc_conf: nfsd switched by nfs_server_enable, the variable its script reads")
    ok("0.freebsd.pool.ntp.org" in vm("grep '^server' /etc/ntp.conf"), "desktop.time: ntp.conf servers")
    ok("Singapore" in vm("cat /var/db/zoneinfo 2>/dev/null; date +%Z"), "desktop.time: time zone")
    ok(vm("ls /usr/local/share/certs/ | grep -i mydm") != "", "desktop.ca_certificates: certificate in the local trust folder")
    ok("MyDM FreeBSD Lab CA" in vm("certctl list 2>/dev/null"), "desktop.ca_certificates: trusted after certctl rehash")
    ok(vm("pkg query %v tree 2>/dev/null") == tree_version, "freebsd.pkg_package: tree installed from the content store")
    ok(vm("pkg query %k tree 2>/dev/null") == "1", "freebsd.pkg_package: locked against pkg upgrade")
    ok("freebsd.updates" in out, "freebsd.updates: reported")
    ok(vm("pkg query %v jq 2>/dev/null") == jq_version and vm("pkg info -e oniguruma && echo yes") == "yes",
       "freebsd.pkg_package: jq installed, its dependency from the VM's own repositories")
    st = vm("sudo mydm-agent status 2>&1")
    for ty in ["mdm.update_schedule", "mdm.signed_time", "mdm.content_sources"]:
        ok("unsupported" not in state_of(out, ty).lower() and "failed" not in state_of(out, ty).lower() and ty in out, f"{ty}: carried out ({state_of(out, ty).strip()})")
    ok("unsupported" in state_of(out, "other-abi").lower(), f"a package for another ABI is unsupported, not failed ({state_of(out, 'other-abi').strip()})")
    # Credential rotation: the escrowed password matches master.passwd.
    env = dict(os.environ, API=API + "/api/v1", MDM_LAB_DIR=LAB)
    pw = ""
    for _ in range(3):  # a TOTP code is single-use: a clash with the previous window is retried
        r = subprocess.run([sys.executable, os.path.join(HERE, "lab-vault-view.py"), dev, "mydmadmin"],
                           capture_output=True, text=True, env=env)
        pw = r.stdout.strip()
        if pw:
            break
        print("   vault view:", r.stderr.strip()[-300:], flush=True)
        time.sleep(31)
    h = vm("sudo grep '^mydmadmin:' /etc/master.passwd | cut -d: -f2")
    salt = h.split("$")[2] if h.count("$") >= 3 else ""
    # tr: Python on Windows writes text-mode stdin with CRLF line ends.
    calc = vm(f"tr -d '\\r' | openssl passwd -6 -salt {salt} -stdin", stdin=pw + "\n") if pw and salt else ""
    ok(pw != "" and calc == h, "desktop.credential_rotation: escrowed password matches master.passwd")

    if os.environ.get("KEEP"):
        print(f"KEEP: stopping with device {dev} enrolled", flush=True)
        raise SystemExit(0)

    # Drift: put back at the next round.
    vm("sudo sysctl security.bsd.see_other_uids=1 >/dev/null; sudo sysrc clear_tmp_enable=NO >/dev/null; "
       "sudo pfctl -a mydm -F rules 2>/dev/null; sudo pkg unlock -y -q tree; sudo pkg delete -y -q tree")
    sync()
    ok(vm("sysctl -n security.bsd.see_other_uids") == "0", "drift: sysctl put back")
    ok(vm("sysrc -n clear_tmp_enable") == "YES", "drift: rc.conf variable put back")
    ok(vm("sudo pfctl -a mydm -s rules 2>/dev/null") != "", "drift: pf anchor reloaded")
    ok(vm("pkg query %v tree 2>/dev/null") == tree_version, "drift: tree reinstalled")

    # Signed time: a clock in 2000 still syncs, and the agent puts it right.
    # ntpd too: right after the jump ntpq still lists its selected peer, and an agent that sees a
    # synchronised time source leaves the clock to it (contract §33.3).
    vm("sudo service mydm_agent stop >/dev/null 2>&1; sudo service vmware-guestd stop >/dev/null 2>&1; "
       "sudo service ntpd onestop >/dev/null 2>&1; sudo date -u 200001010000 >/dev/null")
    ok(vm("date -u +%Y") == "2000", "the VM's clock is in 2000")
    rc = vm("sudo mydm-agent sync >/tmp/mydm-clock.log 2>&1; echo rc=$?")
    now = int(vm("date -u +%s"))
    ok(rc == "rc=0", f"a sync with the clock in 2000 works ({rc}; {vm('tail -2 /tmp/mydm-clock.log')[-300:] if rc != 'rc=0' else 'ok'})")
    ok(abs(now - int(time.time())) < 60, "mdm.signed_time: the agent set the clock to the server's time")
    vm(f"sudo date -u -f %s {int(time.time())} >/dev/null; sudo service vmware-guestd start >/dev/null 2>&1; sudo service ntpd onestart >/dev/null 2>&1; sudo service mydm_agent start")

    # Scripts.
    sc = api("/scripts", {"name": f"FreeBSD lab {int(time.time())}", "platform": "freebsd", "interpreter": "sh",
                          "body": "uname -s\nid -u\necho \"$1\"\necho oops >&2\nexit 3\n"})["script"]["id"]
    run = api(f"/scripts/{sc}/run", {"device_id": dev, "args": ["a b;c"]})["runs"][0]["run_id"]
    slow = api("/scripts", {"name": f"FreeBSD slow {int(time.time())}", "platform": "freebsd", "interpreter": "sh",
                            "body": "sleep 300 &\nsleep 301\n", "timeout_secs": 10})["script"]["id"]
    slow = api(f"/scripts/{slow}/run", {"device_id": dev})["runs"][0]["run_id"]
    final = {"succeeded", "failed", "timed_out", "skipped", "expired", "rejected", "unsupported", "cancelled"}
    for _ in range(20):
        sync()
        a, b = api(f"/scripts/runs/{run}"), api(f"/scripts/runs/{slow}")
        if a["run"]["state"] in final and b["run"]["state"] in final:
            break
        time.sleep(5)
    ok(a["run"]["state"] == "failed" and a["run"].get("exit_code") == 3 and a.get("stdout") == "FreeBSD\n0\na b;c\n"
       and (a.get("stderr") or "").strip() == "oops", f"a script runs as root with its arguments ({a['run']['state']}, {a.get('stdout')!r})")
    ok(b["run"]["state"] == "timed_out" and vm("pgrep -f 'sleep 30[01]' | wc -l").strip() in ("0", "1") and
       vm("ps ax -o command | grep -c '^sleep 30[01]'") == "0", f"a script past its time limit is stopped with its children ({b['run']['state']})")

    # Commands.
    api(f"/devices/{dev}/commands", {"type": "message", "params": {"body": "MyDM FreeBSD lab"}})
    api(f"/devices/{dev}/commands", {"type": "lock"})
    sync()
    cmds = api(f"/devices/{dev}/commands")
    cmds = cmds.get("items", cmds) if isinstance(cmds, dict) else cmds
    by = {c["type"]: c for c in cmds}
    ok(by.get("message", {}).get("status") == "done", "message command done (wall)")
    ok(by.get("lock", {}).get("status") == "failed", "lock command failed with a reason, as designed")

    # Dropped from the policy: everything back as it was.
    assign(group["id"], pol["id"], [])
    sync()
    ok(vm("sysctl -n security.bsd.see_other_uids") == before["see_other_uids"], "undo: sysctl back")
    ok("is not running" in vm("sudo service ftpd status 2>&1") and vm("sysrc -n ftpd_enable") == "NO", "undo: ftpd stopped and disabled")
    ok(vm("ls /etc/sysctl.conf.d/mydm-*.conf 2>/dev/null") == "", "undo: sysctl file removed")
    ok((vm("sysrc -n clear_tmp_enable 2>/dev/null || echo unset") or "unset") == before["clear_tmp"], "undo: rc.conf variable back")
    ok(vm("sha256 -q /etc/login.conf") == before["login_conf"], "undo: login.conf as before")
    ok(vm("sha256 -q /etc/pam.d/passwd") == before["pam_passwd"], "undo: /etc/pam.d/passwd as before")
    ok(someone_sets_password("m#R7k" + secrets.token_hex(2))[0], "undo: passwd accepts 9 characters again")
    ok((vm("sysrc -n nfs_server_enable 2>/dev/null || echo unset") or "unset") == before["nfs"], "undo: nfs_server_enable as before")
    ok(vm("sha256 -q /etc/ntp.conf") == before["ntp_conf"], "undo: ntp.conf as before")
    ok(vm("test -e /etc/pf.conf && sha256 -q /etc/pf.conf || echo none") == before["pf_conf"], "undo: pf.conf as before")
    ok(vm("sudo pfctl -a mydm -s rules 2>/dev/null") == "", "undo: pf anchor empty")
    ok("MyDM FreeBSD Lab CA" not in vm("certctl list 2>/dev/null"), "undo: CA certificate removed")
    ok(vm("pkg query %v tree 2>/dev/null") == "", "undo: tree removed (uninstall_on_removal)")

    # Self-update: a release signed with an offline release key, then a broken one rolled back.
    updates = list(zip(sys.argv[4::2], sys.argv[5::2]))
    if updates:
        release_key()
    for n, (file, ver) in enumerate(updates):
        before_v = vm("mydm-agent --version").split()[-1]
        api(f"/agent-releases/desktop?package=pkg&arch=x86_64&version={ver}", raw=open(file, "rb").read(), ctype="application/octet-stream")
        shutil.copy(file, os.path.join(LAB, "release.pkg"))
        lab("release-sign", "--key", "/lab/release-1.json", "--tenant", "00000000-0000-0000-0000-000000000001", "--version", ver, "--days", "7",
            "--package", "pkg-x86_64=/lab/release.pkg", "--os", "pkg-x86_64=freebsd:14", "--headless-only", "--out", "/lab/release.json")
        api("/agent-releases/signed", {"envelope": json.load(open(os.path.join(LAB, "release.json")))})
        vm("sudo mydm-agent update 2>&1 | tail -3")
        got = wait_version(ver, 240)
        ok(got == ver, f"self-update: {before_v} -> {ver} installed ({got})")
        if n == 0:
            for _ in range(18):
                res = vm("sudo cat /var/db/mydm/update/result 2>/dev/null")
                if f"ok {ver}" in res:
                    break
                time.sleep(10)
            ok(f"ok {ver}" in res, f"self-update: confirmed after the new agent synced ({res})")
            ok("is running" in vm("sudo service mydm_agent status 2>&1"), "self-update: the service runs again")
        else:
            print("   waiting for the health window...", flush=True)
            got = wait_version(before_v, 900)
            ok(got == before_v, f"self-update: the broken {ver} was rolled back to {before_v} ({got})")
            sync()
            vm("sudo mydm-agent update 2>&1 | tail -3")
            time.sleep(20)
            ok(vm("mydm-agent --version").split()[-1] == before_v, f"self-update: {ver} is not tried again")

    # Unenroll: the agent removes its own package.
    api(f"/devices/{dev}/commands", {"type": "unenroll"})
    sync()
    gone = False
    for _ in range(30):
        if vm("pkg info -e mydm-agent && echo yes || echo no") == "no":
            gone = True
            break
        time.sleep(5)
    ok(gone, "unenroll: the agent removed its own package")
    ok(vm("test -e /usr/local/etc/rc.d/mydm_agent && echo yes || echo no") == "no", "unenroll: rc.d script gone")
    ok(vm("sysrc -n mydm_agent_enable 2>/dev/null || echo unset") == "unset", "unenroll: rc.conf entry gone")
finally:
    vm("sudo pw userdel mydmpwtest -r")
    vm("sudo umount /mnt/mydm-geli; sudo geli detach md77; sudo mdconfig -d -u 77; sudo rm -f /tmp/mydm-geli.key; true")
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed", flush=True)
