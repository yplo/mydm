# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: driver packages on a Linux VM (docs/design/driver-updates-on-every-platform.md),
against the branch test server of `lab.sh up drvpkg`.

    python server/deploy/lab-linux-driverpkg-test.py <vm ip> <agent binary> [preset] [package]

Defaults: on a Rocky VM the EPEL 9 preset and `htop`; on an Ubuntu VM pass
`ubuntu-24.04-universe sl`; on a FreeBSD 14 VM (the agent binary from the FreeBSD .pkg) the
`freebsd-14-quarterly` preset and `sl`. A second agent copy on the VM (its own state directory, through an SSH
reverse tunnel to 127.0.0.1:22941) reports its PCI and USB hardware with the kernel module in use
and where it came from. The package, which declares no hardware of its own, is linked by hand to
the VM's display adapter (VMware SVGA, served by the kernel's own driver); the server then offers
it for the VM's platform only, and only for that hardware: a link to hardware no device has is
refused, and the other platform's list stays empty. Approved for the group, staging converts it and the group's Drivers
policy carries a desktop.driver_package@1 setting for Linux, which the agent installs. Blocked, the
package is held by the package manager; the block lifted, the hold goes. Rolled back, the agent
removes it, since MyDM installed it. Prints PASS / FAIL lines and a total, and always removes the
agent copy, its files, the package and any hold.
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-drvpkg")
API = "http://127.0.0.1:22940"
DEV_PORT = 22941
DIR = "/var/lib/mdm-drvpkg"
BIN = "/opt/mdm-drvpkg/mdm-agent"

ip, agent = sys.argv[1], sys.argv[2]
PRESET = sys.argv[3] if len(sys.argv) > 3 else "epel-9"
PKG = sys.argv[4] if len(sys.argv) > 4 else "htop"
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
       "-o", "LogLevel=ERROR", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", f"lab@{ip}"]
A = f"sudo {BIN} --dir {DIR}"
passed = failed = 0


def ok(cond, what):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what, flush=True)
    else:
        failed += 1
        print("FAIL:", what, flush=True)


def vm(cmd, timeout=900):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip() or r.stderr.strip()


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


def refused(path, body):
    try:
        api(path, body)
        return False
    except urllib.error.HTTPError as e:
        return 400 <= e.code < 500


def wait(what, check, minutes=5, every=10):
    end = time.time() + minutes * 60
    while time.time() < end:
        v = check()
        if v:
            return v
        time.sleep(every)
    print("  (timed out waiting for", what + ")", flush=True)
    return None


def find(v, key):
    """The first value named `key` anywhere in `v`."""
    if isinstance(v, dict):
        if key in v:
            return v[key]
        v = list(v.values())
    if isinstance(v, list):
        for x in v:
            r = find(x, key)
            if r is not None:
                return r
    return None


BSD = vm("uname -s") == "FreeBSD"
rpm = not BSD and vm("command -v rpm >/dev/null && ! command -v dpkg >/dev/null && echo yes") == "yes"
FMT = "pkg" if BSD else "rpm" if rpm else "deb"
PLAT, OTHER = ("freebsd", "linux") if BSD else ("linux", "freebsd")
if BSD and len(sys.argv) <= 3:
    PRESET, PKG = "freebsd-14-quarterly", "sl"


def installed():
    q = {"rpm": f"rpm -q {PKG}", "pkg": f"pkg info -e {PKG}",
         "deb": f"dpkg -s {PKG} 2>/dev/null | grep -q 'Status: install ok installed'"}[FMT]
    return vm(f"{q} >/dev/null 2>&1 && echo yes || echo no") == "yes"


def held():
    q = {"rpm": "sudo dnf -q versionlock list 2>/dev/null", "pkg": "pkg lock -l -q", "deb": "apt-mark showhold"}[FMT]
    return any(w == PKG or w.startswith(PKG + "-") or w.lstrip("!").startswith(PKG + "-0:") for w in vm(q).split())


def packages(platform, group=None):
    return api(f"/drivers/packages?platform={platform}" + (f"&group_id={group}" if group else ""))


def sync():
    return vm(f"{A} sync 2>&1 | grep -i 'driver_package' | tail -3")


ok(not installed(), f"{PKG} is not installed on the VM before the test")

tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", f"{DEV_PORT}:127.0.0.1:{DEV_PORT}", f"lab@{ip}"])
try:
    time.sleep(3)
    subprocess.run(["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR",
                    "-o", "UserKnownHostsFile=/dev/null", agent, f"lab@{ip}:/tmp/mdm-agent-drvpkg"], check=True)
    vm(f"sudo mkdir -p /opt/mdm-drvpkg && sudo install -m 0755 /tmp/mdm-agent-drvpkg {BIN} && rm -f /tmp/mdm-agent-drvpkg")
    group = next((g for g in api("/device-groups") if g["name"] == "driver packages lab"), None) \
        or api("/device-groups", {"name": "driver packages lab"})
    token = api("/enrollment-tokens", {"platform": PLAT, "device_group_id": group["id"]})["token"]
    print("  ", vm(f"{A} enroll --server http://127.0.0.1:{DEV_PORT} --token {token} --allow-http 2>&1 | tail -1"), flush=True)
    vm(f"{A} sync >/dev/null 2>&1")
    dev = next(d for d in api(f"/devices?device_group_id={group['id']}&hide_retired=true")["items"])

    # Hardware, as the agent reports it.
    inv = api(f"/devices/{dev['id']}/inventory")
    pnp = ((inv.get("sections") or {}).get("pnp_devices") or {}).get("data", {}).get("devices", [])
    pci = [d for d in pnp if d.get("bus") == "pci"]
    ok(len(pci) > 3, f"the agent reports the VM's PCI devices ({len(pci)}) in pnp_devices")
    ok(all(not h.startswith("PCI\\") for d in pci for h in d.get("hardware_ids", [])),
       "Linux hardware IDs are modaliases, never Windows IDs")
    svga = next((d for d in pci if any(h.startswith("pci:v000015AD") and "bc03" in h for h in d.get("hardware_ids", []))), None)
    ok(svga is not None and (svga.get("driver") or {}).get("module"), "the display adapter is reported with the kernel module it uses")
    if not svga:
        sys.exit(1)
    print("  ", svga["instance_id"], svga["hardware_ids"][:1], svga.get("driver"), flush=True)
    ok((svga.get("driver") or {}).get("origin") == "os", "that module counts as the operating system's own driver")
    modalias = next(h for h in svga["hardware_ids"] if h.startswith("pci:v"))
    pattern = modalias.split("sv")[0] + "*"

    # The feed and the link by hand.
    preset = next(p for p in api("/app-feeds/presets") if p["id"] == PRESET)
    feed = next((f for f in api("/app-feeds") if f["name"] == preset["name"]), None) \
        or api("/app-feeds", {"name": preset["name"], "kind": preset["kind"], "url": preset["url"], "options": preset["options"]})
    api(f"/app-feeds/{feed['id']}/refresh", {})
    page = wait("the feed's package list", lambda: (lambda p: p if (p.get("index") or {}).get("packages") else None)(
        api(f"/app-feeds/{feed['id']}/packages?q={PKG}")), minutes=15, every=15)
    ok(page is not None and any(p["id"] == PKG for p in page["packages"]), f"staging read {preset['name']} and finds {PKG}")
    ok(refused("/drivers/packages/links", {"platform": PLAT, "feed_id": feed["id"], "package_id": PKG,
                                           "hardware_id": "pci:v0000DEADd0000BEEF*"}),
       "a link to hardware no device of the platform reports is refused")
    ok(refused("/drivers/packages/links", {"platform": OTHER, "feed_id": feed["id"], "package_id": PKG,
                                           "hardware_id": pattern}),
       f"a {PLAT} feed can't be linked for {OTHER}")
    link = api("/drivers/packages/links", {"platform": PLAT, "feed_id": feed["id"], "package_id": PKG, "hardware_id": pattern})
    row = next((r for r in packages(PLAT)["packages"] if r["package_id"] == PKG), None)
    ok(row is not None and row["devices_with_hardware"] >= 1, f"{PKG} is offered for {PLAT}, for the VM's display adapter")
    ok(row is not None and row["devices_needing"] >= 1, "it counts as an update for the VM (no copy installed)")
    if row:
        print(f"   offer {row['package_id']} {row['version']} ({row['style']}, release {row.get('release')})", flush=True)
    ok(not any(r["package_id"] == PKG for r in packages(OTHER)["packages"]), f"{OTHER}'s list doesn't show it")
    if not row:
        sys.exit(1)

    # Approve for the group: tracked, converted, into the Drivers policy, installed.
    api("/drivers/packages/approve", {"feed_id": feed["id"], "package_id": PKG, "version": row["version"],
                                      "group_id": group["id"], "reason": "lab run"})

    def in_policy():
        for p in api("/policies"):
            if p["name"].startswith("Drivers:") and group["name"] in p["name"]:
                latest = api(f"/policies/{p['id']}")["latest_version"]
                v = api(f"/policies/{p['id']}/versions/{latest}")["policy"]
                s = [x for x in v.get("settings") or [] if x.get("type") == "desktop.driver_package@1"]
                if s:
                    return s
        return None

    def converted():
        src = next((x for x in api("/app-updates/sources") if x["feed_id"] == feed["id"] and x["package_id"] == PKG), None)
        vers = api(f"/app-updates/sources/{src['id']}")["versions"] if src else []
        print("   staging:", [(x["version"], x["status"], bool(x.get("setting"))) for x in vers][:3], flush=True)
        return in_policy()

    # Staging fetches and converts the package first: on a large index that takes a while.
    settings = wait("the Drivers policy to carry the package", converted, minutes=40, every=60)
    ok(settings is not None, "the group's Drivers policy carries desktop.driver_package@1 once staging converted it")
    if settings:
        s = settings[0]
        ok(s.get("platforms") == [PLAT], f"the setting is for {PLAT} only")
        ok(s["value"]["format"] == FMT and s["value"]["package_name"] == PKG, f"it names the {FMT} package {PKG}")
        ok(str(s["value"].get("mdm", {}).get("approval", "")).startswith("pkg:") and PKG in s["value"]["mdm"]["approval"],
           "it carries the approval install plans check")
        print("  ", sync(), flush=True)
        if not installed():
            print("  ", sync(), flush=True)
        ok(installed(), f"the agent installed {PKG} for the display adapter")
        out = sync()
        print("  ", out, flush=True)
        ok("Compliant" in out or "applied" in out.lower(), "the next round finds the setting compliant")

        # Block: held; lifted: released.
        block = api("/drivers/blocks", {"platform": PLAT, "package": PKG, "group_id": group["id"], "reason": "lab run"})
        wait("the hold in the policy", lambda: any(x["value"].get("action") == "hold" for x in (in_policy() or [])), minutes=3)
        out = sync()
        print("  ", out, flush=True)
        if FMT == "rpm" and vm("test -e /etc/dnf/plugins/versionlock.conf -o -e /usr/bin/dnf5 && echo yes || echo no") == "no":
            # dnf 4 without its versionlock plugin: the block says which recipe it needs, then
            # automatic setup adds the plugin for it.
            ok("dnf-versionlock" in out and not held(), "without dnf's versionlock plugin the block names the recipe it needs")
            setup = next((p["id"] for p in api("/policies") if p["name"] == "driver packages lab setup"), None) \
                or api("/policies", {"name": "driver packages lab setup"})["id"]
            v = api(f"/policies/{setup}/versions", {"settings": [{"type": "mdm.device_setup@1", "value": {"mode": "auto"}}]})
            current = [{"policy_id": a["policy_id"], "version": a["version"], "priority": a["priority"]}
                       for a in api(f"/device-groups/{group['id']}/policies").get("assignments", [])
                       if a["priority"] > -1000 and a["policy_id"] != setup]
            api(f"/device-groups/{group['id']}/policies",
                {"assignments": current + [{"policy_id": setup, "version": v["version"], "priority": 10}]}, "PUT")
            print("  ", sync(), flush=True)
            if not held():
                print("  ", sync(), flush=True)
            ok(vm("test -e /etc/dnf/plugins/versionlock.conf && echo yes || echo no") == "yes",
               "automatic setup installed python3-dnf-plugin-versionlock for the block")
        ok(held(), f"blocked, {PKG} is held by the package manager")
        api(f"/drivers/blocks/{block['id']}", method="DELETE")
        wait("the hold to leave the policy", lambda: not any(x["value"].get("action") == "hold" for x in (in_policy() or [])), minutes=3)
        print("  ", sync(), flush=True)
        ok(not held(), "the block lifted, the hold goes")

        # Roll back: removed, since MyDM installed it.
        api("/drivers/packages/approve", {"feed_id": feed["id"], "package_id": PKG, "version": row["version"],
                                          "group_id": group["id"], "action": "uninstall", "reason": "lab run"})
        wait("the remove action", lambda: any(x["value"].get("action") == "remove" for x in (in_policy() or [])), minutes=3)
        print("  ", sync(), flush=True)
        ok(not installed(), f"rolled back, the agent removed {PKG}")
    api(f"/drivers/packages/links/{link['id']}", method="DELETE")
finally:
    try:
        rm = {"rpm": f"sudo dnf versionlock delete {PKG} 2>/dev/null; rpm -q {PKG} >/dev/null 2>&1 && sudo dnf remove -y -q {PKG}",
              "pkg": f"sudo pkg unlock -y -q {PKG} 2>/dev/null; pkg info -e {PKG} && sudo pkg delete -y -q {PKG}",
              "deb": f"sudo apt-mark unhold {PKG} >/dev/null 2>&1; dpkg -s {PKG} >/dev/null 2>&1 && sudo apt-get remove -y -q {PKG}"}[FMT]
        vm(f"sudo rm -rf {DIR} /opt/mdm-drvpkg; {rm}; true")
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed")
