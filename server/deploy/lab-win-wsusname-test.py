# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
r"""Lab only: Windows Update from MyDM over https on a Windows 11 lab VM where only the console's
name is in DNS (docs/REVERSE-PROXY.md "With one DNS name").

    sh server/deploy/lab.sh build wsusname
    CARGO_TARGET_DIR=... python server/deploy/lab-win-wsusname-test.py [<vm folder name>]

The server (`labs/wsusname.env`) stands behind Nginx Proxy Manager with two hosts as the guide sets
them up: `mydm.test` (console, a throwaway certificate) and `mydm-device.mydm.test` (devices,
MyDM's own certificate, `device.conf`). The VM knows only `mydm.test`, through its hosts file, and
reaches the proxy through an SSH reverse tunnel. A second agent copy (this branch's debug build)
enrolls, and the group's Settings policy points Windows Update at MyDM. Windows Update must use the
new address without a restart of the PC (the agent restarts its service). Then the approved update is
taken off the VM, and Windows itself finds, downloads and installs it from MyDM over https.

With `links` instead of a VM name it needs no VM: it takes the PC of an earlier run, walks Windows
Update's requests itself and downloads the files of the approved update through the links it gets.

Claims the VM, starts it, takes a snapshot, and at the end reverts to it, removes it and stops the
VM. Prints PASS / FAIL lines and a total. Needs the catalog and update files of `lab-wsus-setup.py`
in the main checkout's .lab/content.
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
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
LAB = os.path.join(ROOT, ".lab-wsusname")
API = "http://127.0.0.1:23540"
PROXY_PORT = 23543
NAME, DEVICE = "mydm.test", "mydm-device.mydm.test"
VMRUN = r"C:\Program Files\VMware\VMware Workstation\vmrun.exe"
VMS = r"E:\VirtualMachines\mydm-lab"
LINKS = sys.argv[1:] == ["links"]
VM = sys.argv[1] if len(sys.argv) > 1 and not LINKS else "mdm-win11"
VMX = os.path.join(VMS, VM, VM + ".vmx")
CLAIM = os.path.join(VMS, VM + ".claim")
SNAP = "wsusname-before"
DIR, BIN = r"C:\ProgramData\MDM-wsusname", r"C:\Program Files\MDM-wsusname"
PIPE = r"\\.\pipe\MyDM.Agent.WsusName"
NPM = os.environ.get("NPM_IMAGE", "docker.io/jc21/nginx-proxy-manager:latest")
CONTAINER = "mydm-wsusname-proxy"
CAT = "dc92a1c6285eab68d76360d4de4447e1f8b88241e196db7b9f8404a4e68e3518"
XML = "9966b91b80ec276d9681b68bd03c2f4acea0a5d0da3e408380de5ba69eaea4db"
NDP = "df471a4afb67951bb63997096995e87c91bbf1c8167424b90569af8401c283a0"
SIZES = {CAT: 690399498, XML: 10888, NDP: 96721052}
WU = r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
SCAN = "& C:\\Users\\lab\\wsus.ps1 scan"
passed = failed = 0
# The run gives the VM back after this long, whatever it waits for: every command gets what is left.
END = time.time() + 60 * int(os.environ.get("LIMIT_MINUTES", "120"))
cleaning = False
unlimited_run = subprocess.run


def limited_run(*a, **k):
    left = 300 if cleaning else END - time.time()
    if left <= 0:
        raise TimeoutError("the run's time limit is reached")
    k["timeout"] = min(k.get("timeout") or left, left)
    return unlimited_run(*a, **k)


subprocess.run = limited_run


def ok(cond, what):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what, flush=True)
    return bool(cond)


def run(args, check=True, **kw):
    r = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", **kw)
    if check and r.returncode:
        raise RuntimeError(f"{args[:6]}: {r.stdout[-800:]}{r.stderr[-800:]}")
    return r.stdout.strip()


def pod(*args, check=True):
    return run(["wsl.exe", "-d", "podman-machine-default", "-u", "root", "--exec", "podman", *args], check)


def lab_sh(cmd):
    bash = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Git", "bin", "bash.exe")
    subprocess.run([bash, "server/deploy/lab.sh", cmd, "wsusname"], cwd=ROOT, check=True)


def sql(q):
    return pod("exec", "mdm-db", "psql", "-U", "mdm", "-d", "mdm_wsusname_lab", "-tAc", q)


def in_wsl(path):
    p = os.path.abspath(path).replace("\\", "/")
    return f"/mnt/{p[0].lower()}{p[2:]}"


def api(path, body=None, method=None):
    req = urllib.request.Request(
        API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": "Bearer " + admin, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{path}: {e.code} {e.read().decode()[:500]}") from e


def server():
    """Lab server, content rows and the proxy with its two hosts."""
    global admin
    os.makedirs(os.path.join(LAB, "proxy", "certs"), exist_ok=True)
    keyfile = os.path.join(LAB, "proxy-key.txt")
    if not os.path.exists(keyfile):
        open(keyfile, "w").write(os.urandom(32).hex())
    for sha in SIZES:
        part = os.path.join("content", "sha256", sha[:2], sha[2:4], sha)
        dst = os.path.join(LAB, part)
        if not os.path.exists(dst):
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copyfile(os.path.join(MAIN, ".lab", part), dst)
    lab_sh("up")
    admin = open(os.path.join(LAB, "admin.txt")).read().strip()
    for sha, size in SIZES.items():
        sql("INSERT INTO content_blobs (tenant_id, sha256, size, media_type, created_by) VALUES "
            f"('00000000-0000-0000-0000-000000000001', '{sha}', {size}, 'application/vnd.ms-cab-compressed', 'lab') ON CONFLICT DO NOTHING")
    write = lambda rel, text: (os.makedirs(os.path.dirname(os.path.join(LAB, rel)), exist_ok=True),
                               open(os.path.join(LAB, rel), "w", newline="\n").write(text))
    conf = open(os.path.join(ROOT, "deploy", "nginx-proxy-manager", "device.conf"), encoding="utf-8").read()
    conf = (conf.replace("set $server MyDM;", "set $server 127.0.0.1;").replace("set $port 8081;", "set $port 23541;")
            .replace("listen 443 ssl;", f"listen {PROXY_PORT} ssl;").replace("listen [::]:443 ssl;", ""))
    write("proxy/device.conf", conf)
    write("proxy/key.conf", f'proxy_set_header Mdm-Proxy-Key "{open(keyfile).read().strip()}";\n'
                            "proxy_set_header Mdm-Client-Cert $ssl_client_escaped_cert;\n")
    write("npm/data/nginx/proxy_host/1.conf", f"""server {{
  set $forward_scheme http; set $server "127.0.0.1"; set $port 23541;
  server_name {DEVICE};
  include /data/mydm/device.conf;
  location / {{ include conf.d/include/proxy.conf; }}
}}
""")
    # The console's host as docs/REVERSE-PROXY.md gives it: everything else goes to the console port.
    write("npm/data/nginx/proxy_host/2.conf", f"""server {{
  set $forward_scheme http; set $server "127.0.0.1"; set $port 23540;
  listen {PROXY_PORT} ssl;
  server_name {NAME};
  ssl_certificate /data/mydm/console.crt; ssl_certificate_key /data/mydm/console.key;
  client_max_body_size 0;
  proxy_request_buffering off;
  proxy_buffering off;
  location ~ ^/(mdm|device|pki)/ {{ set $port 23541; include conf.d/include/proxy.conf; }}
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
    ok(os.path.exists(crt), "MyDM wrote the devices' certificate for the proxy")
    os.makedirs(os.path.join(LAB, "npm", "le"), exist_ok=True)
    pod("rm", "-f", CONTAINER, check=False)
    pod("run", "-d", "--name", CONTAINER, "--network", "host",
        "-v", in_wsl(os.path.join(LAB, "npm", "data")) + ":/data", "-v", in_wsl(os.path.join(LAB, "npm", "le")) + ":/etc/letsencrypt",
        "-v", in_wsl(os.path.join(LAB, "proxy")) + ":/data/mydm", NPM)


def https(name, path, *extra):
    """Status of one request to the proxy as this PC sees it ('000': no connection)."""
    r = subprocess.run(["curl.exe", "-sk", "-m", "20", "-o", os.path.join(LAB, "answer.txt"), "-w", "%{http_code}", "-g",
                        "--resolve", f"{name}:{PROXY_PORT}:127.0.0.1", *extra, f"https://{name}:{PROXY_PORT}{path}"],
                       capture_output=True, text=True)
    return r.stdout.strip()


GET_CONFIG = ('<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><GetConfig xmlns="http://www.microsoft.com/'
              'SoftwareDistribution/Server/ClientWebService"><protocolVersion>1.8</protocolVersion></GetConfig></s:Body></s:Envelope>')


def from_this_pc():
    for _ in range(60):
        if https(NAME, "/api/versions") == "200":
            break
        time.sleep(2)
    soap = ["-X", "POST", "-H", "Content-Type: text/xml; charset=utf-8", "-H",
            'SOAPAction: "http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/GetConfig"', "--data", GET_CONFIG]
    code = https(NAME, "/ClientWebService/client.asmx", *soap)
    ok(code == "200" and "GetConfigResponse" in open(os.path.join(LAB, "answer.txt"), encoding="utf-8", errors="replace").read(),
       f"the console's name answers Windows Update ({code})")
    code = https(DEVICE, "/ClientWebService/client.asmx", *soap)
    ok(code == "404", f"the devices' name doesn't ({code})")
    code = https(NAME, "/api/v1/devices")
    ok(code in ("404", "502"), f"the console's API still refuses a caller without a credential ({code})")


CWS = "http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService"


def soap(path, body):
    """One Windows Update request to the console's name, without a certificate or sign-in."""
    f = os.path.join(LAB, "request.xml")
    open(f, "w", encoding="utf-8").write('<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>' + body + "</s:Body></s:Envelope>")
    for _ in range(12):  # the first round reads the catalog, longer than the proxy waits
        code = https(NAME, path, "-m", "120", "-H", "Content-Type: text/xml; charset=utf-8", "--data-binary", "@" + f)
        if code != "504":
            break
        time.sleep(5)
    answer = open(os.path.join(LAB, "answer.txt"), encoding="utf-8", errors="replace").read()
    if code != "200":
        raise RuntimeError(f"{path}: {code} {answer[:300]}")
    return answer


def links():
    """What a PC of an earlier run would be told: the file links of its approved update, fetched."""
    client = sql("SELECT c.client_id FROM wsus_clients c JOIN devices d ON d.id = c.device_id "
                 "WHERE d.status = 'active' ORDER BY c.last_sync_at DESC LIMIT 1")
    if not ok(client, "an enrolled PC of an earlier run is known to the server"):
        return
    a = soap("/SimpleAuthWebService/SimpleAuth.asmx", '<GetAuthorizationCookie xmlns="http://www.microsoft.com/SoftwareDistribution/'
             f'Server/SimpleAuthWebService"><clientId>{client}</clientId><dnsName>pc</dnsName></GetAuthorizationCookie>')
    auth = re.search("<CookieData>(.*?)</CookieData>", a).group(1)
    cws = "/ClientWebService/client.asmx"
    a = soap(cws, f'<GetCookie xmlns="{CWS}"><authCookies><AuthorizationCookie><PlugInId>SimpleTargeting</PlugInId><CookieData>{auth}'
                  "</CookieData></AuthorizationCookie></authCookies><protocolVersion>2.90</protocolVersion></GetCookie>")
    cookie = ("<cookie><Expiration>2030-01-01T00:00:00Z</Expiration><EncryptedData>"
              + re.search("<EncryptedData>(.*?)</EncryptedData>", a).group(1) + "</EncryptedData></cookie>")
    ints = lambda v: "".join(f"<int>{i}</int>" for i in sorted(v))
    seen = set()
    for n in range(12):  # claim every prerequisite as installed until nothing new is offered
        a = soap(cws, f'<SyncUpdates xmlns="{CWS}">{cookie}<parameters><ExpressQuery>false</ExpressQuery><InstalledNonLeafUpdateIDs>'
                      f"{ints(seen)}</InstalledNonLeafUpdateIDs><OtherCachedUpdateIDs></OtherCachedUpdateIDs>"
                      "<SkipSoftwareSync>false</SkipSoftwareSync></parameters></SyncUpdates>")
        new = {int(i) for i in re.findall(r"<UpdateInfo><ID>(\d+)", a)} - seen
        print(f"   round {n + 1}: {len(new)} new", flush=True)
        if not new:
            break
        seen |= new
    a = soap(cws, f'<GetExtendedUpdateInfo xmlns="{CWS}">{cookie}<revisionIDs>{ints(seen)}</revisionIDs><infoTypes><XmlUpdateFragmentType>'
                  "Extended</XmlUpdateFragmentType></infoTypes></GetExtendedUpdateInfo>")
    urls = sorted(set(re.findall(r"<Url>(.*?)</Url>", a)))
    for u in urls:
        print("   link:", re.sub(r"(/Content/.{12})[^/]*", r"\1...", u), flush=True)
    # Links repeat the port of the request: the proxy's test port here, none on 443.
    base = f"https://{NAME}:{PROXY_PORT}"
    ok(urls and all(u.startswith(base + "/Content/") for u in urls), f"all {len(urls)} file links carry the console's name")
    got = {}
    for u in urls:
        path = u[len(base):]
        code = https(NAME, path, "-m", "600")
        data = open(os.path.join(LAB, "answer.txt"), "rb").read()
        got[hashlib.sha256(data).hexdigest()] = code, len(data)
        ok(https(NAME, path, "-r", "0-99") == "206", "a part of it downloads too, as Windows asks for it")
        ok(https(DEVICE, path) == "404", "the devices' name serves no update files")
    print("   downloaded:", got, flush=True)
    ok(got and all(h in SIZES and got[h] == ("200", SIZES[h]) for h in got), "the files download without a certificate, byte for byte the stored ones")


def group_and_settings():
    g = api("/device-groups", {"name": "wsusname " + time.strftime("%H%M%S")})
    p = api("/policies", {"name": g["name"]})
    v = api(f"/policies/{p['id']}/versions", {"settings": [
        {"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 60}},
        {"type": "windows.updates@1", "id": "default", "value": {
            "mdm": {"sha256": CAT, "size": SIZES[CAT]}, "defer_days": 0, "install": [{
                "update_id": "70ac95c1-9e68-467d-9f66-16b186dfb8b2", "kb": "5127690",
                "title": "2026-10 Cumulative Update for .NET Framework 3.5 and 4.8.1 (KB5127690)", "files": [
                    {"name": "dotnetservicingcompdb_kb5127690.xml_9adfb9cab9abeef3e9e3fa2e9b110df0f32900d7.cab", "sha256": XML, "size": SIZES[XML]},
                    {"name": "windows11.0-kb5127690-x64-ndp481_0da81c5bc3ca1c425f383eb8b713d4949f11a9c6.cab", "sha256": NDP, "size": SIZES[NDP]}]}]}}]})
    # Only the choice an admin makes; the address is MyDM's to fill in.
    api("/settings", {"values": {"windows_update.source": "mydm"}}, "PATCH")
    return g["id"], {"policy_id": p["id"], "version": v["version"], "priority": 10}


def vmrun(*args, check=True):
    return run([VMRUN, *args], check)


def vm_free():
    if VMX.lower() in vmrun("list").lower():
        return "it is running"
    for d, _, files in os.walk(os.path.dirname(VMX)):
        for f in files:
            if f.endswith(".lck"):
                m = re.search(r"(\d+)-\d+\(vm", open(os.path.join(d, f), "rb").read().decode("latin1"))
                if m and f'"{m.group(1)}"' in run(["tasklist", "/fo", "csv", "/fi", f"PID eq {m.group(1)}"], check=False):
                    return f"process {m.group(1)} holds it"
    return None


# Git's ssh and scp: Windows' own ignore the key file, which other accounts may read.
os.environ["PATH"] = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Git", "usr", "bin") + os.pathsep + os.environ["PATH"]
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]


def address():
    """The VM's address: from VMware Tools, which come up late, or from VMware's DHCP leases."""
    mac = re.search(r'ethernet0\.generatedAddress = "([^"]+)"', open(VMX, encoding="utf-8", errors="replace").read()).group(1)
    leases = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "VMware", "vmnetdhcp.leases")
    said = "no address"
    for _ in range(90):
        found = [vmrun("getGuestIPAddress", VMX, check=False)]
        if os.path.exists(leases):
            text = open(leases, encoding="utf-8", errors="replace").read()
            found += [m.group(1) for m in re.finditer(r"lease ([\d.]+) \{(.*?)\n\}", text, re.S) if mac.lower() in m.group(2).lower()][::-1]
        for a in found:
            if re.fullmatch(r"[\d.]+", a):
                r = subprocess.run(["ssh", *OPTS, f"lab@{a}", "hostname"], capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
                if r.returncode == 0:
                    return a
                said = f"{a}: {r.stderr.decode(errors='replace').strip()[-400:]}"
        time.sleep(10)
    raise RuntimeError(f"the VM didn't answer over SSH within 15 minutes: {said}")


def vm(cmd, timeout=1200, stdin=None):
    # Encoded, so that quotes reach PowerShell as written.
    cmd = base64.b64encode(("$ProgressPreference='SilentlyContinue'; " + cmd).encode("utf-16-le")).decode()
    cmd = "powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + cmd
    r = subprocess.run(["ssh", *OPTS, "-o", "ServerAliveInterval=15", f"lab@{ip}", cmd], capture_output=True, text=True,
                       timeout=timeout, encoding="utf-8", errors="replace", **({"input": stdin} if stdin else {"stdin": subprocess.DEVNULL}))
    return r.stdout.strip() or r.stderr.strip()


def scp(src, dst):
    subprocess.run(["scp", "-q", *OPTS, src, f"lab@{ip}:{dst}"], check=True)


def agent(args):
    return vm(f"$env:MDM_AGENT_SOCKET='{PIPE}'; & '{BIN}\\mdm-agent.exe' --dir '{DIR}' {args} 2>&1 | Out-String")


def as_system(ps, timeout=1500):
    """Output of PowerShell run by the SYSTEM account, as the installed agent runs: Windows Update
    refuses its installer to a session over the network, so over SSH the agent can't ask it."""
    ps = base64.b64encode(ps.encode("utf-16-le")).decode()
    return vm(f"$o = 'C:\\Windows\\Temp\\wsusname-out.txt'; Remove-Item $o, \"$o.done\" -ErrorAction SilentlyContinue; "
              f"$a = New-ScheduledTaskAction -Execute cmd.exe -Argument \"/c powershell.exe -NoProfile -EncodedCommand {ps} > $o 2>&1 & echo x > $o.done\"; "
              "Register-ScheduledTask -TaskName 'wsusname step' -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null; "
              "Start-ScheduledTask 'wsusname step'; "
              f"for ($t = 0; -not (Test-Path \"$o.done\") -and $t -lt {timeout}; $t += 2) {{ Start-Sleep 2 }}; "
              "Unregister-ScheduledTask 'wsusname step' -Confirm:$false; Get-Content $o -Raw", timeout + 60)


def sync():
    return as_system(f"$env:MDM_AGENT_SOCKET='{PIPE}'; & '{BIN}\\mdm-agent.exe' --dir '{DIR}' sync | Out-String")


def open_tunnel():
    global tunnel
    tunnel = subprocess.Popen(["ssh", *OPTS, "-o", "ServerAliveInterval=15", "-o", "ExitOnForwardFailure=yes", "-N",
                               "-R", f"127.0.0.1:443:127.0.0.1:{PROXY_PORT}", f"lab@{ip}"], stdin=subprocess.DEVNULL)
    time.sleep(4)
    ok(tunnel.poll() is None, "tunnel to the proxy")


SERVICE = "Get-CimInstance Win32_Service -Filter \"Name='wuauserv'\" | ForEach-Object { $_.State + ' ' + $_.ProcessId }"
PACKAGES = ("Get-WindowsPackage -Online | Where-Object { $_.PackageName -like 'Package_for_DotNetRollup*' } | "
            "ForEach-Object { $_.PackageName + ' ' + $_.PackageState }")


def restart_pc():
    global ip
    booted = "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')"
    old = vm(booted)
    vm("Restart-Computer -Force")
    tunnel.terminate()
    time.sleep(30)
    ip = address()
    ok(vm(booted) != old, "the PC restarted")
    open_tunnel()


def busy_check():
    """The agent's own question whether Windows works on updates, as the source has it."""
    src = open(os.path.join(ROOT, "agent", "mdm-agent", "src", "plugins", "update_source.rs"), encoding="utf-8").read()
    return re.sub(r"\\\r?\n\s*", "", re.search(r'const BUSY: &str = "(.*?)";', src, re.S).group(1))


def installs():
    """The approved update, taken off the VM first, comes back through Windows Update from MyDM."""
    print("   before:", vm(PACKAGES), flush=True)
    for _ in range(3):  # a newer .NET update than the approved one brings that one back when it goes
        vm("Get-WindowsPackage -Online | Where-Object { $_.PackageName -like 'Package_for_DotNetRollup*' -and $_.PackageState -eq 'Installed' } | "
           "ForEach-Object { dism.exe /Online /Remove-Package \"/PackageName:$($_.PackageName)\" /Quiet /NoRestart | Out-Null }; "
           "Stop-Service wuauserv -Force; Remove-Item C:\\Windows\\SoftwareDistribution\\Download\\* -Recurse -Force -ErrorAction SilentlyContinue", 1800)
        restart_pc()
        print("   now:", vm(PACKAGES), flush=True)
        out = vm(SCAN, 1500)
        print("   scan:", out[:600], flush=True)
        if "KB5127690" in out:
            break
    if not ok("KB5127690" in out, "Windows Update finds the approved update on MyDM"):
        return
    # The agent's own question, asked by SYSTEM every 5 seconds while Windows Update installs.
    asked = "C:\\Windows\\Temp\\wsusname-asked.txt"
    loop = base64.b64encode((f"while (-not (Test-Path '{asked}.stop')) {{ & {{ {busy_check()} }} | Out-File '{asked}' -Append; Start-Sleep 5 }}").encode("utf-16-le")).decode()
    vm(f"Remove-Item '{asked}*' -ErrorAction SilentlyContinue; $a = New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -EncodedCommand {loop}'; "
       "Register-ScheduledTask -TaskName 'wsusname ask' -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null; Start-ScheduledTask 'wsusname ask'")
    out = vm("& C:\\Users\\lab\\wsus.ps1 install", 3000)
    said = vm(f"New-Item '{asked}.stop' | Out-Null; Start-Sleep 8; Unregister-ScheduledTask 'wsusname ask' -Confirm:$false; Get-Content '{asked}'").split()
    print("  ", out[:900], flush=True)
    print("   the agent's question during it:", {w: said.count(w) for w in sorted(set(said))}, flush=True)
    print("   Windows Update's log:", vm("Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-WindowsUpdateClient';StartTime=(Get-Date).AddHours(-1)} | "
          "Sort-Object RecordId | ForEach-Object { '{0:HH:mm:ss} {1}' -f $_.TimeCreated, $_.Id }"), flush=True)
    ok("download result=2" in out, "Windows Update downloaded it over https from the console's name")
    ok("install result=2" in out, "and installed it")
    ok("installing" in said, "the agent would not have restarted the service during the install")
    restart_pc()
    out = vm(PACKAGES)
    print("   after:", out, flush=True)
    ok("Installed" in out, "the update is installed after the restart")
    out = vm(SCAN, 1500)
    ok("result=2" in out and "KB5127690" not in out, "and Windows Update doesn't offer it again")


def on_the_vm(group, update):
    global ip
    scp(os.path.join(LAB, "proxy", "console.crt"), "C:/Users/lab/console.crt")
    vm(f"Add-Content C:\\Windows\\System32\\drivers\\etc\\hosts \"`r`n127.0.0.1 {NAME}\"; ipconfig /flushdns | Out-Null; "
       "Import-Certificate C:\\Users\\lab\\console.crt -CertStoreLocation Cert:\\LocalMachine\\Root | Out-Null; "
       f"New-Item -ItemType Directory -Force '{DIR}','{BIN}' | Out-Null")
    ok(vm(f"[bool](Resolve-DnsName {DEVICE} -ErrorAction SilentlyContinue)") == "False", "the devices' name doesn't resolve on the VM")
    ok(vm(f"(Invoke-WebRequest https://{NAME}/api/versions -UseBasicParsing).StatusCode") == "200", "the console's name does, over https")
    scp(os.path.join(TARGET, "debug", "mdm-agent.exe"), "C:/Users/lab/a.exe")
    scp(os.path.join(HERE, "lab-wsus-client.ps1"), "C:/Users/lab/wsus.ps1")
    # Start as PCs do before the upgrade: Windows Update runs with the devices' name.
    vm(f"& C:\\Users\\lab\\wsus.ps1 point https://{DEVICE}")
    out = vm(SCAN, 1500)
    print("   with the old address:", out[:400], flush=True)
    ok("failed 0x" in out, "with the devices' name Windows Update can't reach MyDM (the reported fault)")
    print("   the agent's question over SSH:", vm(busy_check())[:300], flush=True)
    print("   and asked by SYSTEM:", as_system(busy_check())[:300], flush=True)
    was = vm(SERVICE)
    ok(was.startswith("Running"), f"Windows Update's service runs with the old address ({was})")
    vm(f"Move-Item C:\\Users\\lab\\a.exe '{BIN}\\mdm-agent.exe' -Force")
    token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group})["token"]
    pin = open(os.path.join(LAB, "ca_sha256.txt")).read().strip()
    out = vm(f"$env:MDM_AGENT_SOCKET='{PIPE}'; $t = [Console]::In.ReadLine(); Set-Content -LiteralPath '{DIR}\\t.txt' -Value $t -NoNewline; "
             f"& '{BIN}\\mdm-agent.exe' --dir '{DIR}' enroll --server https://{DEVICE} --token-file '{DIR}\\t.txt' --ca-sha256 {pin} 2>&1 | "
             f"Select-Object -Last 3 | Out-String; Remove-Item '{DIR}\\t.txt'", stdin=token + "\n")
    print("  ", out[-400:], flush=True)
    dev = next((d["id"] for d in api(f"/devices?device_group_id={group}")["items"] if d.get("status") == "active"), None)
    if not ok(dev, "the agent enrolled with only the console's name in DNS"):
        return
    synced = sync()
    ok("windows.update_source@1" in synced, "the group's Settings policy brings the update server")
    print("  ", "\n   ".join(x for x in synced.splitlines() if "update" in x)[:900], flush=True)
    server_url = vm(f"(Get-ItemProperty '{WU}').WUServer")
    ok(server_url.rstrip("/") == f"https://{NAME}", f"Windows Update is pointed at the console's name ({server_url})")
    status = agent("status")
    print("  ", status[:700], flush=True)
    ok(NAME in status and DEVICE not in status, "the agent's status shows the name people can reach")
    out = agent("netcheck --json")
    print("  ", out[:1500], flush=True)
    open(os.path.join(LAB, "netcheck.json"), "w", encoding="utf-8").write(out)
    before = sql("SELECT count(*) FROM wsus_clients WHERE last_sync_at IS NOT NULL")
    # The agent holds the restart of Windows Update's service back while Windows works on updates.
    since = time.time()
    while "once its service restarts" in synced and time.time() - since < 900:
        print(f"   after {int(time.time() - since)} s the service still has to wait:",
              next((x for x in synced.splitlines() if "once its service" in x), "")[-300:], flush=True)
        time.sleep(30)
        synced = sync()
    now = vm(SERVICE)
    print(f"   Windows Update's service before: {was}; now: {now}", flush=True)
    ok(now != was, f"the agent restarted Windows Update's service ({int(time.time() - since)} s after the change)")
    sync()
    ok(vm(SERVICE) in (now, "Stopped 0"), "and only once: the next round leaves it alone")
    out = vm(SCAN, 1500)
    print("   scan:", out[:600], flush=True)
    ok("result=2" in out, "Windows Update's own scan against MyDM succeeded without a restart of the PC")
    after = sql(f"SELECT count(*) FROM wsus_clients WHERE device_id = '{dev}' AND last_sync_at IS NOT NULL")
    ok(after == "1", f"the server saw this PC's Windows Update sync (before {before}, now {after})")
    # Approve the update now: the agent copy has no service and doesn't sync again, so it leaves the
    # update to Windows Update, as in lab-wsus-setup.py. The Settings policy stays on the group.
    held = api(f"/device-groups/{group}/policies")["assignments"]
    held = [{k: a[k] for k in ("policy_id", "version", "priority")} for a in held]
    api(f"/device-groups/{group}/policies", {"assignments": held + [update]}, "PUT")
    installs()
    if failed:
        print(vm("& C:\\Users\\lab\\wsus.ps1 log", 900)[-5000:], flush=True)


admin = ip = ""
tunnel = None
started = snapped = False
if LINKS:
    try:
        server()
        from_this_pc()
        links()
    except Exception as e:  # noqa: BLE001
        ok(False, f"stopped: {e}")
    finally:
        cleaning = True
        pod("rm", "-f", CONTAINER, check=False)
        lab_sh("down")
    print(f"{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
why = vm_free()
if why:
    sys.exit(f"{VM} is in use: {why}")
os.mkdir(CLAIM)  # fails when another job claimed the VM
open(os.path.join(CLAIM, "owner"), "w").write("feature/wsus-notify: lab-win-wsusname-test.py\n")
try:
    server()
    from_this_pc()
    group, update = group_and_settings()
    vmrun("snapshot", VMX, SNAP)
    snapped = True
    started = True
    vmrun("start", VMX, "nogui")
    ip = address()
    open_tunnel()
    on_the_vm(group, update)
except Exception as e:  # noqa: BLE001
    ok(False, f"stopped: {e}")
finally:
    cleaning = True
    if tunnel:
        tunnel.terminate()
    if started:
        vmrun("stop", VMX, "hard", check=False)
        time.sleep(5)
    if snapped:
        vmrun("revertToSnapshot", VMX, SNAP, check=False)
        vmrun("deleteSnapshot", VMX, SNAP, check=False)
    shutil.rmtree(CLAIM, ignore_errors=True)
    try:
        pod("rm", "-f", CONTAINER, check=False)
        lab_sh("down")
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
