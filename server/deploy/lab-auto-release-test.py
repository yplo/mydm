# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: automatic agent releases (docs/design/automatic-agent-releases.md) on real devices.

    sh server/deploy/lab.sh build autorelease
    python server/deploy/lab-auto-release-test.py <base version> <new version> [linux] [windows]

agent/dist holds the packages of both versions, built from this branch with MDM_AGENT_VERSION
(agent/packaging/build.sh linux, and windows for the MSIs). The test makes index keys of its own
(Ed25519 and ML-DSA-65, both pinned on the server), publishes the base version as MyDM's release run does, and enrolls the VM with it. Then it allows
the key through the offline trust root, lists the new version and checks that the device waits,
updates by itself without a release signed by the tenant, and that the server never made one.
The VMs mdm-ubuntu and mdm-win11 are claimed, snapshot, reverted and stopped again. Prints
PASS / FAIL lines and a total.
"""
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-autorelease")
DIST = os.path.join(ROOT, "agent", "dist")
NAME = "mydm-lab-autorelease"
API_PORT, DEVICE_PORT, TLS_PORT = 25140, 25141, 25143
VMRUN = r"C:\Program Files\VMware\VMware Workstation\vmrun.exe"
VMS = r"E:\VirtualMachines\mydm-lab"
SNAP = "autorelease-before"
BASH = r"C:\Program Files\Git\bin\bash.exe"
os.environ["PATH"] = r"C:\Program Files\Git\usr\bin" + os.pathsep + os.environ["PATH"]
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
base, new = sys.argv[1:3]
which = sys.argv[3:] or ["linux", "windows"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what, flush=True)
    return bool(cond)


def run(cmd, check=True, stdin=None, timeout=900):
    r = subprocess.run(cmd, input=stdin, capture_output=True, timeout=timeout,
                       **({} if stdin is not None else {"stdin": subprocess.DEVNULL}))
    out = (r.stdout + r.stderr).decode("utf-8", "replace").strip()
    if check and r.returncode:
        raise RuntimeError(f"{os.path.basename(cmd[0])} ended with {r.returncode}: {out[-600:]}")
    return out


def lab_sh(cmd):
    return run([BASH, "server/deploy/lab.sh", cmd, "autorelease"], timeout=1800)


def keytool(*args, check=True):
    """The branch's own keytool, in the server's container; /lab is LAB."""
    return run(["wsl.exe", "-d", "podman-machine-default", "-u", "root", "--exec", "podman", "exec", NAME,
                "/target/debug/mdm-keytool", *args], check)


def api(path, body=None, method=None, ctype="application/json"):
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{API_PORT}/api/v1{path}", data=data,
                                 method=method or ("POST" if body is not None else "GET"),
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": ctype})
    try:
        with urllib.request.urlopen(req, timeout=600) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return {"status": e.code, "error": e.read().decode("utf-8", "replace")}


def settings(**values):
    return api("/settings", {"values": {k.replace("__", "."): v for k, v in values.items()}}, "PATCH")


def files(version):
    """The packages of one version for the VMs of this test."""
    want = [f"mydm-agent-{version}-linux-x86_64.deb", f"mydm-agent-desktop-{version}-linux-x86_64.deb"]
    want += [f"mydm-agent-{version}-windows-x86_64.msi"] if "windows" in which else []
    missing = [f for f in want if not os.path.exists(os.path.join(DIST, f))]
    if missing:
        sys.exit(f"not in agent/dist: {', '.join(missing)}")
    return want


def publish(version, serial, keys=("index-1.json", "index-pq-1.json")):
    """What MyDM's release run does: an index of the packages, signed. Uploaded as an offline bundle."""
    d = os.path.join(LAB, "bundle", version)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    for f in files(version):
        shutil.copy(os.path.join(DIST, f), d)
    prev = ["--prev", "/lab/agent-index.json"] if serial > 1 else []
    keytool("index-make", "--version", version, "--dir", f"/lab/bundle/{version}", "--base-url", "https://example.invalid/",
            "--serial", str(serial), *prev, "--out", "/lab/agent-index.json")
    names = ["agent-index.json", "agent-index.json.sig", "agent-index.json.pq.sig"][:1 + len(keys)]
    keytool("index-sign", *[a for k in keys for a in ("--key", f"/lab/{k}")], "--in", "/lab/agent-index.json")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for f in names:
            t.add(os.path.join(LAB, f), f)
        for f in files(version):
            t.add(os.path.join(d, f), f)
    return api("/agent-source/bundle", buf.getvalue(), ctype="application/octet-stream")


def release(version):
    return next((r for r in api("/agent-updates")["releases"] if r["version"] == version), None)


def engine():
    """The rollout engine works at every start and then every five minutes."""
    lab_sh("restart")
    for _ in range(60):
        try:
            if "releases" in api("/agent-updates"):
                break
        except OSError:
            pass
        time.sleep(2)
    time.sleep(15)


class Vm:
    def __init__(self, kind):
        self.windows = kind == "windows"
        self.name = "mdm-win11" if self.windows else "mdm-ubuntu"
        self.vmx = os.path.join(VMS, self.name, self.name + ".vmx")
        self.claim = os.path.join(VMS, self.name + ".claim")
        self.ip = self.tunnel = None

    def vmrun(self, cmd, *args, check=True):
        return run([VMRUN, "-T", "ws", cmd, self.vmx, *args], check)

    def in_use(self):
        if self.vmx.lower() in run([VMRUN, "list"]).lower():
            return "it is running"
        for d, _, names in os.walk(os.path.dirname(self.vmx)):
            for f in names:
                if f.endswith(".lck"):
                    m = re.search(r"(\d+)-\d+\(vm", open(os.path.join(d, f), "rb").read().decode("latin1"))
                    if m and f'"{m.group(1)}"' in run(["tasklist", "/fo", "csv", "/fi", f"PID eq {m.group(1)}"], check=False):
                        return f"process {m.group(1)} holds it"
        return None

    def addresses(self):
        """By the VM's network card, from the PC's neighbour table: vmrun can't always reach VMware Tools."""
        vmx = open(self.vmx, encoding="utf-8", errors="replace").read()
        mac = re.search(r'^ethernet0\.(?:generatedA|a)ddress\s*=\s*"([0-9a-fA-F:]{17})"', vmx, re.M)[1].lower().replace(":", "-")
        table = run(["arp", "-a"])
        for net in re.findall(r"Interface: (192\.168\.\d+)\.1 ", table):
            for p in [subprocess.Popen(["ping", "-n", "1", "-w", "500", f"{net}.{i}"], stdout=subprocess.DEVNULL) for i in range(2, 255)]:
                p.wait()
            found = re.findall(rf"^\s*({re.escape(net)}\.\d+)\s+{mac}\s", run(["arp", "-a"]), re.M)
            if found:
                return found
        return []

    def ssh(self, cmd, stdin=None, check=False):
        return run(["ssh", *OPTS, "-o", "ServerAliveInterval=15", f"lab@{self.ip}", cmd], check, stdin)

    def __enter__(self):
        why = self.in_use()
        if why:
            raise RuntimeError(f"{self.name} is in use: {why}")
        os.mkdir(self.claim)  # fails when another job claimed the VM
        with open(os.path.join(self.claim, "owner"), "w") as f:
            f.write("feature/auto-agent-release: lab-auto-release-test.py\n")
        self.snapped = False
        try:
            self.vmrun("snapshot", SNAP)
            self.snapped = True
            self.vmrun("start", "nogui")
            for _ in range(90):
                for self.ip in self.addresses():
                    if self.ssh("echo here") == "here":
                        break
                else:
                    time.sleep(10)
                    continue
                break
            else:
                raise RuntimeError(f"{self.name} didn't answer over SSH")
            self.tunnel = subprocess.Popen(["ssh", *OPTS, "-N", "-R", f"{DEVICE_PORT}:127.0.0.1:{DEVICE_PORT}",
                                            "-R", f"{TLS_PORT}:127.0.0.1:{TLS_PORT}", f"lab@{self.ip}"], stdin=subprocess.DEVNULL)
            time.sleep(4)
            return self
        except BaseException:
            self.__exit__()
            raise

    def __exit__(self, *_):
        if self.tunnel:
            self.tunnel.terminate()
        self.vmrun("stop", "hard", check=False)
        time.sleep(5)
        if self.snapped:
            self.vmrun("revertToSnapshot", SNAP, check=False)
            self.vmrun("deleteSnapshot", SNAP, check=False)
        shutil.rmtree(self.claim, ignore_errors=True)

    def agent(self, args):
        return self.ssh(f"& 'C:\\Program Files\\MyDM\\mydm-agent.exe' {args}" if self.windows else f"sudo mydm-agent {args}")

    def version(self):
        m = re.search(r"\b(\d+\.\d+\.\d+)\b", self.agent("--version"))
        return m and m.group(1)

    def enroll(self):
        c = api("/enrollment/one-liners", {"platform": "windows" if self.windows else "linux"})["commands"]
        if self.windows:
            self.ssh("foreach ($s in 'wuauserv', 'UsoSvc', 'TrustedInstaller') { Set-Service $s -StartupType Disabled -ErrorAction SilentlyContinue; "
                     "Stop-Service $s -Force -ErrorAction SilentlyContinue }")
            out = self.ssh("powershell -NoProfile -Command 'iex ([Console]::In.ReadToEnd()); exit $LASTEXITCODE'", c["windows_powershell"].encode())
        else:
            out = self.ssh("bash -s", c["linux_bash"].encode())
        for _ in range(6):  # Windows can take a moment to start the new program the first time
            said = self.agent("--version")
            if base in said:
                return True
            print("   --version:", said[-300:], flush=True)
            time.sleep(10)
        print("  ", out[-900:], flush=True)
        return False

    def result(self):
        return self.ssh("Get-Content C:\\ProgramData\\MyDM\\update\\result, C:\\ProgramData\\MDM\\update\\result -ErrorAction SilentlyContinue"
                        if self.windows else "sudo cat /var/lib/mydm/update/result /var/lib/mdm/update/result 2>/dev/null")


def sign_manifest(*extra):
    json.dump(api("/key-manifests/draft"), open(os.path.join(LAB, "draft.json"), "w"))
    if os.path.exists(os.path.join(LAB, "signed.json")):
        os.remove(os.path.join(LAB, "signed.json"))
    out = keytool("manifest-sign", "--key", "/lab/root-1.json", "--in", "/lab/draft.json", *extra, "--out", "/lab/signed.json", check=False)
    return out, os.path.exists(os.path.join(LAB, "signed.json"))


files(base)
files(new)
print(lab_sh("up"), flush=True)
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
try:
    for f in ("index-1.json", "index-pq-1.json", "agent-index.json"):
        if os.path.exists(os.path.join(LAB, f)):
            os.remove(os.path.join(LAB, f))
    keytool("index-key-new", "--kid", "index-1", "--out", "/lab/index-1.json")
    keytool("index-key-new", "--alg", "ml-dsa-65", "--kid", "index-pq-1", "--out", "/lab/index-pq-1.json")
    public, public_pq = (json.load(open(os.path.join(LAB, f)))["public_key"] for f in ("index-1.json", "index-pq-1.json"))
    settings(agent_source__keys=f"index-1:{public}", agent_source__pq_keys=f"index-pq-1:{public_pq}", agent_updates__auto_release=False,
             enrollment__allow_unsigned_windows_agent=True)
    r = publish(base, 1)
    ok(r.get("stored"), f"the base version {base} is on the server: {str(r)[:200]}")

    for kind in which:
        with Vm(kind) as pc:
            print(f"\n== {pc.name} ({pc.ip})", flush=True)
            if not ok(pc.enroll(), f"enrolled with agent {base}"):
                continue
            if not os.path.exists(os.path.join(LAB, "allowed")):
                refused = settings(agent_updates__auto_release=True)
                ok(refused.get("status") == 409, f"can't be turned on yet: {refused.get('error', '')[:200]}")
                api("/key-manifests/publisher-keys", {})
                out, signed = sign_manifest()
                ok(not signed and "--allow-publisher" in out, "the offline tool refuses the unnamed publisher key")
                out, signed = sign_manifest("--allow-publisher", f"index-1:{public}")
                ok(signed and public in out, "it signs once the key is named, and shows it")
                api("/key-manifests", {"envelope": json.load(open(os.path.join(LAB, "signed.json")))})
                on = settings(agent_updates__auto_release=True, agent_updates__auto_release_wait_hours=24)
                ok("status" not in on or on["status"] == 200, f"turned on: {str(on)[:120]}")
                open(os.path.join(LAB, "allowed"), "w").close()
                r = publish(new, 2, ("index-1.json",))
                ok(not r.get("stored") and release(new) is None, f"{new} without the ML-DSA signature is refused: {str(r)[:200]}")
                r = publish(new, 3)
                ok(r.get("stored"), f"the publisher lists {new}")
            else:
                settings(agent_updates__auto_release_wait_hours=24)
            engine()
            r = release(new)
            ok(r and r["source"] == "publisher", f"the server queued {new} by itself")
            print("  ", json.dumps({k: r[k] for k in ("version", "source", "created_at", "rollout_starts_at", "rollout")}), flush=True)
            if kind == which[0]:
                ok(r["rollout"]["phase"] == "waiting", "it waits 24 hours")
                pc.agent("sync")
                pc.agent("update")
                time.sleep(30)
                ok(pc.version() == base, f"the device stays on {base} during the wait")
            settings(agent_updates__auto_release_wait_hours=0)
            engine()
            pc.agent("sync")
            pc.agent("update")
            for _ in range(60):
                if pc.version() == new:
                    break
                time.sleep(10)
            ok(pc.version() == new, f"updated by itself to {new} (now {pc.version()})")
            for _ in range(18):
                if f"ok {new}" in pc.result():
                    break
                time.sleep(10)
            ok(f"ok {new}" in pc.result(), f"the update script confirmed that {new} synced")
            pc.agent("sync")
            ok(any(d["agent_version"] == new for d in api("/devices")["items"]), "the server shows the new version")
    audit = json.dumps(api("/audit?limit=200"))
    ok("agent_release.queue" in audit and "agent_release.publish" not in audit, "in the audit log as queued by the rollout engine; the tenant signed no release")
except Exception as e:  # noqa: BLE001
    ok(False, f"stopped: {e}")
finally:
    if os.path.exists(os.path.join(LAB, "allowed")):
        os.remove(os.path.join(LAB, "allowed"))
    try:
        lab_sh("drop")
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
print(f"{passed} of {passed + failed} passed")
sys.exit(1 if failed else 0)
