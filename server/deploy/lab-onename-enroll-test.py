# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
r"""Lab only: enrollment where only the console's name is in DNS (docs/REVERSE-PROXY.md "With one DNS
name"), with new install commands and links and with those copied before the upgrade.

    sh server/deploy/lab.sh build onename
    python server/deploy/lab-onename-enroll-test.py <folder> [linux] [windows] [android]

<folder> holds the agent packages of an older release (`mydm-agent-<v>-linux-x86_64.deb`,
`-windows-x86_64.msi`, `-android.apk`) with its SHA256SUMS: agents need no change. The server
(`labs/onename.env`) stands behind Nginx Proxy Manager as the guide sets it up, `mydm.test` for the
console and `mydm-device.mydm.test` for devices. An old command is the one the release before made:
the devices' name as --server and the script at /mdm/install.*; the test checks that this script is
still the published one but for its line of package hashes.

- linux: an Ubuntu container with systemd. New command, old command, and the old command on a site
  where the devices' name resolves too.
- windows: the VM mdm-win11: new and old command. Claims it, takes a snapshot, reverts and stops it.
- android: the emulator (AVD mdm35, wiped). A company phone with what the QR code holds, then a
  personal phone with what the enrollment page makes of a new and of an old link. The profile is made
  with pm and dpm; Android's own setup screens are left to work-profile-emulator-test.sh.

Prints PASS / FAIL lines and a total.
"""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
sys.path.insert(0, os.path.join(ROOT, "android", "scripts"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
LAB = os.path.join(ROOT, ".lab-onename")
API = "http://127.0.0.1:24340"
DEVICE_PORT, PROXY_PORT = 24341, 24343
NAME, DEVICE = "mydm.test", "mydm-device.mydm.test"
OLD_SCRIPTS = os.environ.get("OLD_SCRIPTS", "v26.12.24")
NPM = os.environ.get("NPM_IMAGE", "docker.io/jc21/nginx-proxy-manager:latest")
PROXY, LINUX = "mydm-onename-proxy", "mydm-onename-ubuntu"
VMRUN = r"C:\Program Files\VMware\VMware Workstation\vmrun.exe"
VMS = r"E:\VirtualMachines\mydm-lab"
VMX = os.path.join(VMS, "mdm-win11", "mdm-win11.vmx")
CLAIM = os.path.join(VMS, "mdm-win11.claim")
SNAP = "onename-before"
SDK = os.environ.get("ANDROID_SDK", os.path.expanduser("~/AppData/Local/Android/Sdk"))
ADB = os.path.join(SDK, "platform-tools", "adb.exe")
PKG = "net.yplo.mydm.agent"
passed = failed = 0


def ok(cond, what, more=None):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what, flush=True)
    if not cond and more:
        print("     ", str(more)[-1500:], flush=True)
    return bool(cond)


def run(args, check=True, **kw):
    """Bytes on standard input, not text: a text pipe on Windows turns line ends into CR LF."""
    if "input" not in kw:
        kw["stdin"] = subprocess.DEVNULL
    r = subprocess.run(args, capture_output=True, timeout=kw.pop("timeout", 1800), **kw)
    out = (r.stdout + r.stderr).decode("utf-8", "replace").strip()
    if check and r.returncode:
        raise RuntimeError(f"{args[:6]}: {out[-1500:]}")
    return out


def pod(*args, check=True, **kw):
    return run(["wsl.exe", "-d", "podman-machine-default", "-u", "root", "--exec", "podman", *args], check, **kw)


def in_wsl(path):
    p = os.path.abspath(path).replace("\\", "/")
    return f"/mnt/{p[0].lower()}{p[2:]}"


def lab_sh(cmd):
    bash = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Git", "bin", "bash.exe")
    subprocess.run([bash, "server/deploy/lab.sh", cmd, "onename"], cwd=ROOT, check=True, stdin=subprocess.DEVNULL)


def api(path, body=None, method=None, ctype="application/json"):
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    req = urllib.request.Request(API + "/api/v1" + path, data=data, method=method or ("POST" if body is not None else "GET"),
                                 headers={"Authorization": "Bearer " + admin, "Content-Type": ctype})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{path}: {e.code} {e.read().decode()[:500]}") from e


def package(ending):
    """A package of the older release, checked against the release's own list of hashes."""
    f = next(n for n in sorted(os.listdir(agents)) if n.startswith("mydm-agent-") and n.endswith(ending)
             and not n.startswith("mydm-agent-desktop"))
    data = open(os.path.join(agents, f), "rb").read()
    sums = {name.lstrip("*"): h for h, name in (line.split() for line in open(os.path.join(agents, "SHA256SUMS")) if line.strip())}
    assert sums[f] == hashlib.sha256(data).hexdigest(), f"{f} is not the released file"
    return data


def https(path, name=NAME):
    """One request to the proxy, as (status, body); no connection is ('000', b'')."""
    f = os.path.join(LAB, "answer.bin")
    if os.path.exists(f):
        os.remove(f)
    code = run(["curl.exe", "-sk", "-m", "120", "-o", f, "-w", "%{http_code}", "--connect-to", f"{name}:443:127.0.0.1:{PROXY_PORT}",
                f"https://{name}{path}"], check=False)
    return code, open(f, "rb").read() if os.path.exists(f) else b""


def server():
    global admin
    for d in ("proxy/certs", "npm/le", "npm/data/nginx/proxy_host"):
        os.makedirs(os.path.join(LAB, d), exist_ok=True)
    keyfile = os.path.join(LAB, "proxy-key.txt")
    if not os.path.exists(keyfile):
        open(keyfile, "w").write(os.urandom(32).hex())
    lab_sh("up")
    admin = open(os.path.join(LAB, "admin.txt")).read().strip()

    def write(rel, text):
        open(os.path.join(LAB, rel), "w", newline="\n", encoding="utf-8").write(text)
    conf = open(os.path.join(ROOT, "deploy", "nginx-proxy-manager", "device.conf"), encoding="utf-8").read()
    write("proxy/device.conf", conf.replace("set $server MyDM;", "set $server 127.0.0.1;").replace("set $port 8081;", f"set $port {DEVICE_PORT};")
          .replace("listen 443 ssl;", f"listen {PROXY_PORT} ssl;").replace("listen [::]:443 ssl;", ""))
    write("proxy/key.conf", f'proxy_set_header Mdm-Proxy-Key "{open(keyfile).read().strip()}";\nproxy_set_header Mdm-Client-Cert $ssl_client_escaped_cert;\n')
    write("npm/data/nginx/proxy_host/1.conf", f"""server {{
  set $forward_scheme http; set $server "127.0.0.1"; set $port {DEVICE_PORT};
  server_name {DEVICE};
  include /data/mydm/device.conf;
  location / {{ include conf.d/include/proxy.conf; }}
}}
""")
    write("npm/data/nginx/proxy_host/2.conf", f"""server {{
  set $forward_scheme http; set $server "127.0.0.1"; set $port 24340;
  listen {PROXY_PORT} ssl;
  server_name {NAME};
  ssl_certificate /data/mydm/console.crt; ssl_certificate_key /data/mydm/console.key;
  client_max_body_size 0;
  proxy_request_buffering off;
  proxy_buffering off;
  location ~ ^/(mdm|device|pki)/ {{ set $port {DEVICE_PORT}; include conf.d/include/proxy.conf; }}
  location / {{ include conf.d/include/proxy.conf; }}
}}
""")
    pod("run", "--rm", "--entrypoint", "openssl", "-v", in_wsl(os.path.join(LAB, "proxy")) + ":/p", NPM,
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "/p/console.key", "-out", "/p/console.crt",
        "-subj", f"/CN={NAME}", "-days", "3", "-addext", f"subjectAltName=DNS:{NAME}", "-addext", "extendedKeyUsage=serverAuth")
    crt = os.path.join(LAB, "proxy", "certs", DEVICE + ".crt")
    for _ in range(90):
        if os.path.exists(crt):
            break
        time.sleep(1)
    pod("rm", "-f", PROXY, check=False)
    pod("run", "-d", "--name", PROXY, "--network", "host", "-v", in_wsl(os.path.join(LAB, "npm", "data")) + ":/data",
        "-v", in_wsl(os.path.join(LAB, "npm", "le")) + ":/etc/letsencrypt", "-v", in_wsl(os.path.join(LAB, "proxy")) + ":/data/mydm", NPM)
    for _ in range(60):
        if https("/api/versions")[0] == "200":
            break
        time.sleep(2)
    ok(https("/api/versions")[0] == "200", "the server answers under the console's name")


def published(name):
    """The script as the older release has it, without the lines a server fills in."""
    text = run(["git", "-C", ROOT, "show", f"{OLD_SCRIPTS}:server/crates/mdm-core/scripts/{name}"])
    return bare(text)


def bare(text):
    return [line.rstrip() for line in text.splitlines()
            if line.strip() and not re.match(r'(MDM_PACKAGES=|\$Packages = |\$AllowUnsigned = |\s*\'[\w-]+\' ?= ?\')', line)]


def commands(platform):
    """A new command and the one the older release makes, each with a token and a group of its own."""
    out = []
    for kind in ("new", "old", "old with both names in DNS"):
        g = api("/device-groups", {"name": f"{platform} {kind} {time.time():.0f}"})["id"]
        c = api("/enrollment/one-liners", {"platform": platform, "device_group_id": g})["commands"]
        name, path, sha = (("install.ps1", "windows_powershell", c["windows_script_sha256"].upper()) if platform == "windows"
                           else ("install.sh", "linux_bash", c["linux_script_sha256"]))
        line = c[path]
        if kind == "new":
            ok(DEVICE not in line and f"https://{NAME}/mdm/v2/{name}" in line, f"{platform}: the new command names only {NAME}")
            code, v2 = https(f"/mdm/v2/{name}")
            ok(code == "200" and hashlib.sha256(v2).hexdigest() == sha.lower(), f"{platform}: its script is served with that hash")
        else:
            code, v1 = https(f"/mdm/{name}")
            if kind == "old":
                ok(code == "200" and bare(v1.decode()) == published(name), f"{platform}: /mdm/{name} is still the script of {OLD_SCRIPTS}")
            h = hashlib.sha256(v1).hexdigest()
            line = line.replace(f"/mdm/v2/{name}", f"/mdm/{name}").replace(sha, h.upper() if platform == "windows" else h)
            line = re.sub(r"(-Server|--server) https://" + re.escape(NAME), r"\1 https://" + DEVICE, line)
            assert DEVICE in line and h in line.lower(), "the old command was not made"
        out.append((kind, g, line))
    return out


def active(group):
    for _ in range(45):
        d = next((d for d in api(f"/devices?device_group_id={group}")["items"] if d.get("status") == "active"), None)
        if d:
            return d
        time.sleep(4)
    return None


def enrolled(what, group, out, state, status):
    if not ok(active(group), f"{what}: enrolled", out):
        return
    ok(f'"https://{DEVICE}"' in state, f"{what}: the agent holds the devices' name", state[:300])
    ok(NAME in status and DEVICE not in status, f"{what}: its status shows only the name that resolves", status)


# ---- Linux ------------------------------------------------------------------------------------

def sh(cmd, stdin=b""):
    return pod("exec", "-i", LINUX, "sh", "-c", cmd, check=False, input=stdin)


def linux():
    api("/agent-releases/desktop", package("-linux-x86_64.deb"), ctype="application/vnd.debian.binary-package")
    pod("rm", "-f", LINUX, LINUX + "-base", check=False)
    pod("run", "--name", LINUX + "-base", "docker.io/library/ubuntu:24.04", "sh", "-c", "apt-get update -q >/dev/null; "
        "DEBIAN_FRONTEND=noninteractive apt-get install -y -q systemd systemd-sysv dbus sudo curl ca-certificates socat iproute2 >/dev/null")
    pod("commit", "-q", LINUX + "-base", f"localhost/{LINUX}:lab")
    pod("rm", "-f", LINUX + "-base")
    try:
        pod("run", "-d", "--name", LINUX, "--systemd=always", "--add-host", f"{NAME}:127.0.0.1", f"localhost/{LINUX}:lab", "/sbin/init")
        for _ in range(30):
            if sh("systemctl is-system-running 2>&1") in ("running", "degraded"):
                break
            time.sleep(1)
        sh("cat > /usr/local/share/ca-certificates/console.crt; update-ca-certificates >/dev/null 2>&1",
           open(os.path.join(LAB, "proxy", "console.crt"), "rb").read())
        sh("gw=$(ip route show default | awk '{print $3}'); "
           f"systemd-run --unit=lab-443 socat TCP-LISTEN:443,fork,reuseaddr TCP:$gw:{PROXY_PORT}")
        time.sleep(1)
        ok(sh(f"getent hosts {DEVICE}") == "", "linux: the devices' name doesn't resolve")
        ok(sh(f"curl -s -o /dev/null -w '%{{http_code}}' https://{NAME}/api/versions") == "200", "linux: the console's name does, over https")
        for kind, group, line in commands("linux"):
            if "both" in kind:
                sh(f"echo '127.0.0.1 {DEVICE}' >> /etc/hosts")
            out = sh("sh -s 2>&1; echo exit=$?", line.encode() + b"\n")
            enrolled(f"linux, {kind} command", group, out, sh("cat /var/lib/mydm/state.json"), sh("mydm-agent status 2>&1"))
            sh("systemctl stop mydm-agent; apt-get -y purge mydm-agent >/dev/null 2>&1; rm -rf /var/lib/mydm /etc/mydm /tmp/mdm-install.sh")
    finally:
        pod("rm", "-f", LINUX, check=False)
        pod("rmi", f"localhost/{LINUX}:lab", check=False)


# ---- Windows ----------------------------------------------------------------------------------

# Git's ssh and scp: Windows' own ignore the key file, which other accounts may read.
os.environ["PATH"] = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Git", "usr", "bin") + os.pathsep + os.environ["PATH"]
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "ServerAliveInterval=15"]


def vm(cmd, stdin=b""):
    cmd = base64.b64encode(("$ProgressPreference='SilentlyContinue'; " + cmd).encode("utf-16-le")).decode()
    return run(["ssh", *OPTS, f"lab@{ip}", "powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + cmd], check=False, input=stdin)


def vm_free():
    if VMX.lower() in run([VMRUN, "list"]).lower():
        return "it is running"
    for d, _, files in os.walk(os.path.dirname(VMX)):
        for f in (f for f in files if f.endswith(".lck")):
            m = re.search(r"(\d+)-\d+\(vm", open(os.path.join(d, f), "rb").read().decode("latin1"))
            if m and f'"{m.group(1)}"' in run(["tasklist", "/fo", "csv", "/fi", f"PID eq {m.group(1)}"], check=False):
                return f"process {m.group(1)} holds it"
    return None


def address():
    mac = re.search(r'ethernet0\.generatedAddress = "([^"]+)"', open(VMX, encoding="utf-8", errors="replace").read()).group(1).lower()
    leases = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "VMware", "vmnetdhcp.leases")
    said = "no address"
    for _ in range(90):
        text = open(leases, encoding="utf-8", errors="replace").read()
        found = [run([VMRUN, "getGuestIPAddress", VMX], check=False)]
        found += [m.group(1) for m in re.finditer(r"lease ([\d.]+) \{(.*?)\n\}", text, re.S) if mac in m.group(2).lower()][::-1]
        for a in found:
            if re.fullmatch(r"[\d.]+", a):
                r = subprocess.run(["ssh", *OPTS, f"lab@{a}", "hostname"], capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
                if r.returncode == 0:
                    return a
                said = f"{a}: {r.stderr.decode(errors='replace').strip()[-400:]}"
        time.sleep(10)
    raise RuntimeError(f"the VM didn't answer over SSH within 15 minutes: {said}")


def uninstall():
    vm("Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | "
       "Where-Object { $_.DisplayName -like 'MyDM*Agent*' -and $_.PSChildName -like '{*' } | ForEach-Object { "
       "Start-Process msiexec.exe -ArgumentList '/x', $_.PSChildName, '/qn', '/norestart' -Wait }; "
       "Remove-Item 'C:\\ProgramData\\MyDM' -Recurse -Force -ErrorAction SilentlyContinue")


def windows():
    global ip
    api("/agent-releases/desktop", package("-windows-x86_64.msi"), ctype="application/octet-stream")
    api("/settings", {"values": {"enrollment.allow_unsigned_windows_agent": True}}, "PATCH")
    why = vm_free()
    if why:
        return ok(False, f"windows: mdm-win11 is in use: {why}")
    os.mkdir(CLAIM)  # fails when another job claimed the VM
    snapped, tunnel = False, None
    try:
        open(os.path.join(CLAIM, "owner"), "w").write("feature/one-dns-name: lab-onename-enroll-test.py\n")
        run([VMRUN, "snapshot", VMX, SNAP])
        snapped = True
        run([VMRUN, "start", VMX, "nogui"])
        ip = address()
        tunnel = subprocess.Popen(["ssh", *OPTS, "-o", "ExitOnForwardFailure=yes", "-N", "-R", f"127.0.0.1:443:127.0.0.1:{PROXY_PORT}",
                                   f"lab@{ip}"], stdin=subprocess.DEVNULL)
        time.sleep(4)
        run(["scp", "-q", *OPTS, os.path.join(LAB, "proxy", "console.crt"), f"lab@{ip}:C:/Users/lab/console.crt"])
        vm("foreach ($s in 'wuauserv', 'UsoSvc') { Set-Service $s -StartupType Disabled -ErrorAction SilentlyContinue; "
           "Stop-Service $s -Force -ErrorAction SilentlyContinue }")
        vm(f"Add-Content C:\\Windows\\System32\\drivers\\etc\\hosts \"`r`n127.0.0.1 {NAME}\"; ipconfig /flushdns | Out-Null; "
           "Import-Certificate C:\\Users\\lab\\console.crt -CertStoreLocation Cert:\\LocalMachine\\Root | Out-Null")
        ok(vm(f"[bool](Resolve-DnsName {DEVICE} -ErrorAction SilentlyContinue)") == "False", "windows: the devices' name doesn't resolve")
        ok(vm(f"(Invoke-WebRequest https://{NAME}/api/versions -UseBasicParsing).StatusCode") == "200", "windows: the console's name does, over https")
        uninstall()
        for kind, group, line in commands("windows"):
            if "both" in kind:
                vm(f"Add-Content C:\\Windows\\System32\\drivers\\etc\\hosts \"`r`n127.0.0.1 {DEVICE}\"; ipconfig /flushdns | Out-Null")
            out = vm("powershell -NoProfile -Command 'iex ([Console]::In.ReadToEnd()); exit $LASTEXITCODE'; 'exit=' + $LASTEXITCODE", line.encode())
            enrolled(f"windows, {kind} command", group, out, vm("Get-Content C:\\ProgramData\\MyDM\\state.json -Raw"),
                     vm("& 'C:\\Program Files\\MyDM\\mydm-agent.exe' status 2>&1 | Out-String"))
            uninstall()
    finally:
        if tunnel:
            tunnel.terminate()
        if snapped:
            run([VMRUN, "stop", VMX, "hard"], check=False)
            time.sleep(5)
            run([VMRUN, "revertToSnapshot", VMX, SNAP], check=False)
            run([VMRUN, "deleteSnapshot", VMX, SNAP], check=False)
        shutil.rmtree(CLAIM, ignore_errors=True)


# ---- Android ----------------------------------------------------------------------------------

def adb(*a):
    try:
        return run([ADB, "-s", "emulator-5554", *a], check=False, timeout=300).replace("\r", "")
    except subprocess.TimeoutExpired:
        return "timeout"


def boot(apk):
    """A wiped emulator on which only the console's name resolves, with the agent installed."""
    import emu
    if "emulator-5554" in run([ADB, "devices"], check=False):
        raise RuntimeError("an emulator is running already")
    p = emu.start(ADB, [os.path.join(SDK, "emulator", "emulator.exe"), "-avd", os.environ.get("AVD", "mdm35"), "-no-window", "-no-audio",
                        "-no-snapshot", "-no-boot-anim", "-wipe-data", "-gpu", "swiftshader_indirect"],
                  open(os.path.join(LAB, "emulator.log"), "w"), 400)
    adb("root")
    time.sleep(5)
    adb("wait-for-device")
    hosts = os.path.join(LAB, "hosts")
    open(hosts, "w", newline="\n").write(f"127.0.0.1 localhost\n::1 ip6-localhost\n127.0.0.1 {NAME}\n")
    adb("push", hosts, "/data/local/tmp/hosts")
    adb("shell", "chmod 644 /data/local/tmp/hosts; chcon u:object_r:system_file:s0 /data/local/tmp/hosts; "
                 "nsenter -t 1 -m -- mount --bind /data/local/tmp/hosts /system/etc/hosts")
    adb("reverse", "tcp:443", f"tcp:{PROXY_PORT}")
    ok("127.0.0.1" in adb("shell", "ping", "-c1", "-W2", NAME) and "unknown host" in adb("shell", "ping", "-c1", "-W2", DEVICE),
       "android: only the console's name resolves")
    ok("Success" in adb("install", "-r", apk), "android: the older release's app is installed")
    return p


def enroll_app(user, values, mode=None):
    pin = values.get("p", "")
    a = ["shell", "am", "start", "--user", user, "-n", f"{PKG}/.provisioning.AdbEnrollActivity", "--es", "server_url", values["s"],
         "--es", "enroll_token", values["t"], "--es", "ca_sha256", base64.urlsafe_b64decode(pin + "=" * (-len(pin) % 4)).hex()]
    return adb(*a, *(["--es", "management_mode", mode] if mode else []))


PAGE = """const h=require('fs').readFileSync(0,'utf8'),el={};
new Function('location','document','URLSearchParams',h.match(/<script>([\\s\\S]*?)<\\/script>/)[1])(
  {hash:process.argv[1]},{getElementById:i=>el[i]??={}},URLSearchParams);console.log(el.setup.href)"""


def page_link(link):
    """What the enrollment page, as served, opens the app with."""
    from urllib.parse import parse_qs, urlsplit
    code, html = https("/mdm/byod")
    assert code == "200", f"/mdm/byod answered {code}"
    intent = run(["node", "-e", PAGE, "#" + link.split("#", 1)[1]], input=html)
    return {k: v[0] for k, v in parse_qs(urlsplit(intent.split("#Intent")[0]).query).items()}


def android():
    import emu
    data = package("-android.apk")
    apk = os.path.join(LAB, "agent.apk")
    open(apk, "wb").write(data)
    api("/agent-releases/android", data, ctype="application/vnd.android.package-archive")
    p = boot(apk)
    try:
        g = api("/device-groups", {"name": f"android qr {time.time():.0f}"})["id"]
        q = api("/enrollment/android-qr", {"device_group_id": g})
        prov = q["provisioning"]
        extras = prov["android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE"]
        url = prov["android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION"]
        ok(url.startswith(f"https://{NAME}/mdm/a/") and https(url[len(f"https://{NAME}"):])[1] == data,
           "android: the QR code's download address resolves and gives the app")
        ok(extras["s"] == f"https://{DEVICE}", "android: the QR code holds the devices' name, as the older release's codes do")
        emu.device_owner(lambda *a: adb("shell", *a), f"{PKG}/.AdminReceiver")
        out = enroll_app("0", {"t": q["token"], **extras})
        ok(active(g), "android: a company phone enrolls with what the QR code holds", out)
    finally:
        adb("emu", "kill")
        emu.end(p)
    time.sleep(5)
    p = boot(apk)
    try:
        for kind in ("new", "old"):
            g = api("/device-groups", {"name": f"android byod {kind} {time.time():.0f}"})["id"]
            link = api("/enrollment/android-byod", {"device_group_id": g})["link"]
            if kind == "new":
                ok(link.startswith(f"https://{NAME}/mdm/byod#") and DEVICE not in link and "&d=1" in link, "android: the new link names only the console")
            else:  # as the older release makes it
                link = link.replace("&d=1", "").replace("s=https%3A%2F%2F" + NAME, "s=https%3A%2F%2F" + DEVICE)
            values = page_link(link)
            if not ok(values.get("s") == f"https://{DEVICE}" and "d" not in values, f"android: the page opens the app as before from the {kind} link"):
                continue
            made = adb("shell", "pm", "create-user", "--profileOf", "0", "--managed", "Work")
            user = re.search(r"id (\d+)", made).group(1)
            adb("shell", "pm", "install-existing", "--user", user, PKG)
            adb("shell", "dpm", "set-profile-owner", "--user", user, f"{PKG}/.AdminReceiver")
            adb("shell", "am", "start-user", "-w", user)
            time.sleep(5)
            out = enroll_app(user, values, "byod_work_profile")
            ok(active(g), f"android: a personal phone enrolls with the {kind} link", out)
            adb("shell", "pm", "remove-user", user)
    finally:
        open(os.path.join(LAB, "logcat.txt"), "w", encoding="utf-8").write(adb("logcat", "-d"))
        adb("emu", "kill")
        emu.end(p)


admin = ip = ""
agents, parts = sys.argv[1], sys.argv[2:] or ["linux", "windows", "android"]
try:
    server()
    for part in parts:
        try:
            {"linux": linux, "windows": windows, "android": android}[part]()
        except Exception as e:  # noqa: BLE001
            ok(False, f"{part} stopped: {type(e).__name__}: {e}")
except Exception as e:  # noqa: BLE001
    ok(False, f"stopped: {e}")
finally:
    pod("rm", "-f", PROXY, check=False)
    lab_sh("down")
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
