# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: a Linux app and the packages it needs, on a device without any repository
(docs/design/app-dependencies.md), against the branch test server of `lab.sh up appdeps`.

    python server/deploy/lab-linux-appdeps-test.py <static linux agent binary> [apt] [dnf]

Adds the distribution's feeds from their presets (Ubuntu 24.04 main and universe, Rocky 9 BaseOS
and AppStream), tracks an app, and checks the package set staging made of it. The device is a
container whose repository lists are deleted before the agent enrolls, so whatever is installed
came from MyDM. Checks one approval for the app and its set, the installation, that the packages
are marked as dependencies, drift, and an app whose set lacks a package (it fails with the package
manager's own words and is not left half installed). Prints PASS / FAIL lines and a total, and
always removes the container.
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
LAB = os.path.join(ROOT, ".lab-appdeps")
API = "http://127.0.0.1:19160"
DEVICE = "http://127.0.0.1:19161"
BIN = "/usr/local/bin/mydm-agent"
NAME = "mydm-appdeps-device"
ENV = dict(os.environ, MSYS_NO_PATHCONV="1")

# kind: feeds (the app's first), image, app, a library of its set, commands
KINDS = {
    "apt": {
        "feeds": ["ubuntu-24.04-universe", "ubuntu-24.04"], "image": "docker.io/library/ubuntu:24.04",
        "app": "mc", "release": "noble", "library": "libssh2-1t64",
        "cut": "rm -rf /etc/apt/sources.list /etc/apt/sources.list.d/* /var/lib/apt/lists/*",
        "has": "dpkg-query -W -f='${db:Status-Status}' %s 2>/dev/null | grep -qx installed",
        "auto": "apt-mark showauto | grep -qx %s", "manual": "apt-mark showmanual | grep -qx %s",
        "remove": "apt-get purge -y -q %s",
    },
    "dnf": {
        "feeds": ["rocky-9-appstream", "rocky-9-baseos"], "image": "docker.io/library/rockylinux:9",
        "app": "mc", "release": "el9", "library": "slang",
        "cut": "rm -f /etc/yum.repos.d/*; dnf clean all -q",
        "has": "rpm -q %s >/dev/null 2>&1",
        "auto": "", "manual": "",
        "remove": "rpm -e %s",
    },
}

agent = sys.argv[1]
wanted = sys.argv[2:] or list(KINDS)
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
passed = failed = 0


def ok(cond, what):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what, flush=True)
    else:
        failed += 1
        print("FAIL:", what, flush=True)
    return bool(cond)


def podman(*args, check=True):
    return subprocess.run(["podman", *args], capture_output=True, text=True, env=ENV, check=check, encoding="utf-8").stdout.strip()


def dev(cmd):
    r = subprocess.run(["podman", "exec", NAME, "sh", "-c", cmd], capture_output=True, text=True, env=ENV, encoding="utf-8")
    return r.returncode == 0, (r.stdout + r.stderr).strip()


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


def wait(what, check, minutes=10, every=10):
    end = time.time() + minutes * 60
    while time.time() < end:
        v = check()
        if v:
            return v
        time.sleep(every)
    print("  (timed out waiting for", what + ")", flush=True)
    return None


def run(kind):
    k = KINDS[kind]
    app, lib = k["app"], k["library"]
    print(f"== {kind}: {app} on {k['image']}", flush=True)
    feeds = []
    for pid in k["feeds"]:
        p = next(p for p in api("/app-feeds/presets") if p["id"] == pid)
        feeds.append(next((f for f in api("/app-feeds") if f["name"] == p["name"]), None)
                     or api("/app-feeds", {"name": p["name"], "kind": p["kind"], "url": p["url"], "options": p["options"]}))
    sid = next((s["id"] for s in api("/app-updates/sources") if s["feed_id"] == feeds[0]["id"] and s["package_id"] == app), None) \
        or api("/app-updates/sources", {"feed_id": feeds[0]["id"], "package_id": app, "name": f"{app} ({kind})", "approval": "manual"})["id"]
    v = wait("the converted version", lambda: next(
        (v for v in api(f"/app-updates/sources/{sid}")["versions"] if v.get("setting")), None), minutes=20)
    if not ok(v, f"staging downloaded {app}"):
        return
    if os.environ.get("REWORK") == "1":
        # As an admin does for a version from before: the same button.
        before = v["setting"]["mdm"].get("package_sets")
        api(f"/app-updates/sources/{sid}/versions/{v['version']}/packages", {})
        v = wait("the set worked out again", lambda: next(
            (x for x in api(f"/app-updates/sources/{sid}")["versions"]
             if x["version"] == v["version"] and x["setting"]["mdm"].get("package_sets") != before), None), minutes=20)
        if not ok(v, "Work out again made a new set"):
            return
    sets = v["setting"]["mdm"].get("package_sets") or []
    members = {p["name"]: p for s in sets for p in s["packages"]}
    print(f"   {app} {v['version']}: {len(members)} packages, {sum(p['size'] for p in members.values()) >> 20} MB:",
          " ".join(sorted(members))[:600], flush=True)
    ok([s["release"] for s in sets] == [k["release"]], f"its set is for {k['release']}")
    ok(lib in members, f"the set holds {lib}")
    print("   shown on the app's page:", json.dumps(api(f"/app-updates/sources/{sid}/dependencies"))[:700], flush=True)
    if v["status"] != "approved":
        api(f"/app-updates/sources/{sid}/versions/{v['version']}/approve", {"reason": "lab run"})

    podman("rm", "-f", NAME, check=False)
    podman("run", "-d", "--name", NAME, "--network", "host", k["image"], "sleep", "infinity")
    podman("cp", agent, f"{NAME}:{BIN}")
    # The Ubuntu image has no CA certificates, which every installed system has.
    if kind == "apt":
        dev("apt-get update -q && apt-get install -y -q ca-certificates")
    dev(f"chmod 0755 {BIN}; {k['cut']}")
    ok(not dev(f"apt-get update -q && apt-get install -y -q {app}" if kind == "apt" else f"dnf install -y -q {app}")[0],
       f"the device can't get {app} by itself: it has no repository")
    tag = f"appdeps {kind}"
    group = next((g for g in api("/device-groups") if g["name"] == tag), None) or api("/device-groups", {"name": tag})
    pol = next((p for p in api("/policies") if p["name"] == tag), None) or api("/policies", {"name": tag})

    def publish(settings):
        nv = api(f"/policies/{pol['id']}/versions", {"settings": settings})
        api(f"/device-groups/{group['id']}/policies",
            {"assignments": [{"policy_id": pol["id"], "version": nv["version"], "priority": 10}]}, "PUT")

    def setting(value):
        return [{"type": "desktop.applications@1", "id": "app", "value": value}]

    full = dict(v["setting"], action="install", uninstall_on_removal=True)
    token = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group["id"]})["token"]
    out = subprocess.run(["podman", "exec", "-i", NAME, BIN, "enroll", "--server", DEVICE, "--token-file", "/dev/stdin", "--allow-http"],
                         input=token, capture_output=True, text=True, env=ENV, encoding="utf-8")
    ok(out.returncode == 0, "the device enrolled")
    if out.returncode:
        print((out.stdout + out.stderr)[-800:])
        return

    # A set that lacks a library: the package manager refuses, nothing is left half installed.
    broken = json.loads(json.dumps(full))
    for s in broken["mdm"]["package_sets"]:
        s["packages"] = [p for p in s["packages"] if p["name"] != lib]
    publish(setting(broken))
    _, out = dev(f"{BIN} sync 2>&1")
    print("  ", "\n   ".join(line for line in out.splitlines() if "applications" in line)[:900], flush=True)
    ok(not dev(k["has"] % app)[0], f"without {lib} the app is not installed")
    ok(lib.split("-")[0] in out, f"and the report names {lib}")

    publish(setting(full))
    _, out = dev(f"{BIN} sync 2>&1")
    print("  ", "\n   ".join(out.splitlines()[-3:])[:900], flush=True)
    ok(dev(k["has"] % app)[0], f"{app} is installed, with every repository gone")
    ok(dev(k["has"] % lib)[0], f"{lib} came with it")
    good, ver = dev(f"{app} --version 2>&1 | head -1")
    ok(good and "ommander" in ver, f"it runs: {ver[:60]}")
    if k["auto"]:
        ok(dev(k["auto"] % lib)[0], f"{lib} is marked as a dependency (autoremove may take it)")
        ok(dev(k["manual"] % app)[0], f"{app} is marked as installed on purpose")
    _, out = dev(f"{BIN} sync 2>&1")
    ok("ompliant" in "".join(line for line in out.splitlines() if "applications" in line), "the next round finds it compliant")

    dev(k["remove"] % app)
    ok(not dev(k["has"] % app)[0], f"{app} removed by hand")
    dev(f"{BIN} sync 2>&1")
    ok(dev(k["has"] % app)[0], "it is put back at the next round")
    publish([])
    dev(f"{BIN} sync 2>&1")
    ok(not dev(k["has"] % app)[0], "dropping the setting removes it")


try:
    for kind in wanted:
        run(kind)
finally:
    if os.environ.get("KEEP") != "1":
        podman("rm", "-f", NAME, check=False)
    print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
