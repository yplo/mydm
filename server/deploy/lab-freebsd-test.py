# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the FreeBSD agent end to end on a FreeBSD VM (docs/design/freebsd-agent.md), against
the branch test server of lab-freebsd-run.sh.

    python server/deploy/lab-freebsd-test.py <vm ip> <mydm-agent-<v>-freebsd-x86_64.pkg> <version>

Uploads the package as the current pkg-x86_64 agent release, pastes the FreeBSD one-liner into a
root shell on the VM (script and package hash-checked, pkg add, rc.d service, enrollment over
HTTPS pinned to the lab root through SSH reverse tunnels), then checks inventory, every FreeBSD
setting with drift and undo, credential rotation against master.passwd, a package from the
content store, and unenroll with self-removal. Prints PASS / FAIL lines and a total.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
KEY = os.path.join(ROOT, ".lab", "vm_ed25519")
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
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout, input=stdin)
    return (r.stdout.strip() or r.stderr.strip())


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


def state_of(out, ty):
    line = next((ln for ln in out.splitlines() if ty in ln), "")
    return line


# A clean start.
vm("sudo service mydm_agent onestop >/dev/null 2>&1; sudo pkg delete -y mydm-agent >/dev/null 2>&1; "
   "sudo rm -rf /var/db/mydm /var/log/mydm /usr/local/etc/rc.d/mydm_agent; sudo sysrc -x mydm_agent_enable >/dev/null 2>&1; true")
before = {
    "see_other_uids": vm("sysctl -n security.bsd.see_other_uids"),
    "login_conf": vm("sha256 -q /etc/login.conf"),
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
    out = vm("sudo sh -s", stdin=cmd + "\n", timeout=600)
    print("  ", out.replace("\n", "\n   "), flush=True)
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

    # Settings.
    ca = vm("cd /tmp && openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null -subj '/CN=MyDM FreeBSD Lab CA' "
            "-addext basicConstraints=critical,CA:TRUE -days 2 2>/dev/null | grep -v -- -----")
    ca_b64 = "".join(ca.split())
    rules = "pass in quick proto tcp to port 22\npass out all keep state\npass in quick proto icmp"
    settings = [
        {"type": "freebsd.sysctl@1", "id": "lab", "value": {"values": {"security.bsd.see_other_uids": 0}}},
        {"type": "freebsd.rc_conf@1", "id": "lab", "value": {"variables": {"clear_tmp_enable": True},
                                                            "services": {"ftpd": {"enable": True}}}},
        {"type": "freebsd.pf@1", "id": "lab", "value": {"enable": True, "rules": rules}},
        {"type": "desktop.password@1", "value": {"min_length": 12, "complexity": True, "max_age_days": 90}},
        {"type": "desktop.time@1", "value": {"ntp_servers": ["0.freebsd.pool.ntp.org"], "timezone": "Asia/Singapore"}},
        {"type": "desktop.ca_certificates@1", "id": "lab", "value": {"certificates": [{"name": "MyDM FreeBSD Lab CA", "x509": ca_b64}]}},
        {"type": "desktop.credential_rotation@1", "value": {"account": "mydmadmin", "length": 24, "create_if_missing": True}},
        {"type": "freebsd.pkg_package@1", "id": "tree", "value": {"name": "tree", "package_name": "tree", "version": tree_version,
                                                                 "uninstall_on_removal": True, "mdm": {"sha256": tree_sha}}},
        {"type": "freebsd.updates@1", "value": {"base": "off", "packages": "notify", "check_hours": 1}},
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
    ok("0.freebsd.pool.ntp.org" in vm("grep '^server' /etc/ntp.conf"), "desktop.time: ntp.conf servers")
    ok("Singapore" in vm("cat /var/db/zoneinfo 2>/dev/null; date +%Z"), "desktop.time: time zone")
    ok(vm("ls /usr/local/share/certs/ | grep -i mydm") != "", "desktop.ca_certificates: certificate in the local trust folder")
    ok("MyDM FreeBSD Lab CA" in vm("certctl list 2>/dev/null"), "desktop.ca_certificates: trusted after certctl rehash")
    ok(vm("pkg query %v tree 2>/dev/null") == tree_version, "freebsd.pkg_package: tree installed from the content store")
    ok(vm("pkg query %k tree 2>/dev/null") == "1", "freebsd.pkg_package: locked against pkg upgrade")
    ok("freebsd.updates" in out, "freebsd.updates: reported")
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
    ok(vm("sha256 -q /etc/ntp.conf") == before["ntp_conf"], "undo: ntp.conf as before")
    ok(vm("test -e /etc/pf.conf && sha256 -q /etc/pf.conf || echo none") == before["pf_conf"], "undo: pf.conf as before")
    ok(vm("sudo pfctl -a mydm -s rules 2>/dev/null") == "", "undo: pf anchor empty")
    ok("MyDM FreeBSD Lab CA" not in vm("certctl list 2>/dev/null"), "undo: CA certificate removed")
    ok(vm("pkg query %v tree 2>/dev/null") == "", "undo: tree removed (uninstall_on_removal)")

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
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed", flush=True)
