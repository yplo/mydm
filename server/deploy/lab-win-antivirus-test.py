# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: another antivirus on the Windows 11 lab VM `mdm-win11-av`, and what the agent makes of it
(docs/design/third-party-antivirus.md). `agent`, `install` and `facts` need no server: the agent only
prints what it sees. `work` uses the shared lab server on 8080 and a device group of its own.

    python server/deploy/lab-win-antivirus-test.py <vm ip> agent                 copy this branch's agent to the VM
    python server/deploy/lab-win-antivirus-test.py <vm ip> install <product>     download from the vendor, check, install
    python server/deploy/lab-win-antivirus-test.py <vm ip> facts <product> <state>   what Windows, the agent and the check say
    python server/deploy/lab-win-antivirus-test.py <vm ip> work <product> <agent release .msi>   the agent at work beside it: PASS/FAIL lines

Each product starts from the VM's snapshot `clean3` (a signed-in desktop, for screenshots); revert to it between products. `facts` writes
everything it saw to `.lab/antivirus/<product>-<state>.json`, the source of the guide's table.
Downloads come only from the addresses below (the Microsoft Store's and winget's entries for the
products, or the vendor's own download page), and an installer whose SHA-256 differs, or that the
vendor didn't sign, is not started. No accounts, no payment details.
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
KEY = next((k for k in (os.path.join(d, ".lab", "vm_ed25519") for d in (ROOT, MAIN)) if os.path.exists(k)), "")
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
OUT = os.path.join(ROOT, ".lab", "antivirus")
DIR = "C:/Users/lab/av"

# product: (address, SHA-256, or the signer's name where the vendor publishes none, arguments for an
# unattended installation, which accept the vendor's terms)
PRODUCTS = {
    "avast": ("https://download.avcdn.net/avstore/antivirus/avast/26.11.11250.3915/avast_free_antivirus_offline_setup.exe",
              "294ebc5a76bf1c4ad0037dda51712813c4abb46c1c9e7b5aaf721ea855001418", "/silent"),
    "avg": ("https://download.avcdn.net/avstore/antivirus/avg/26.1.10738.3403/avg_antivirus_free_offline_setup.exe",
            "2463c47b8790ebfb4596b77ea5c116cdc385c6766339dbe0b00fff66d4459bad", "/silent"),
    "avira": ("https://download.avira.com/download/spotlight-windows-bootstrapper/avira_____winstore_1.0.57.1067.exe",
              "da00c4bcc9c18588d9770cd0f882f5d977a3fda2514b1c1f23a932cc1b418a9f", "/silent"),
    "norton": ("https://download.avcdn.net/avstore/custom/norton/223/norton360_msft_gen_prod.exe",
               "f88813d6dd4f433b0f297ce885d870845b31b133436bb80d5a1a8ef34c066364", "/silent"),
    "trend-micro": ("https://files.trendmicro.com/products/Titanium/17.9/MSSTORE/Global/TrendMicro_17.9_HE_64bit.exe",
                    "37cb43d856a1cc01331e8c5c709bc8e83ffbe87d5b651be34f372b18b4b7fd5d", "/silent"),
    "eset": ("https://download.eset.com/com/eset/tools/installers/live_eis/latest/eset_internet_security_live_installer.exe",
             "7ccef4159628e18cd8261619b5a6911e2708abccb715a44ed601717c3218fb90", "--silent --accepteula"),
    "kaspersky-home": ("https://products.s.kaspersky-labs.com/homeuser/Kaspersky4Win2021/21.27.6.532abc/english-INT-0.308.0/"
                       "f44bd53b4ea04b4984fa68a879bfa55e_46535/kaspersky4win202121.27.6.532abcen_46535.exe",
                       "AO Kaspersky Lab", "/s /pEULA=1 /pPRIVACYPOLICY=1 /pKSN=0"),
    "kaspersky-small-office": ("https://products.s.kaspersky-labs.com/smallofficesecurity/ksos2021/21.27.6.532abc/"
                               "english-INT-0.309.0/baddf930a50c46debc9c8efb3aa8e764/startup.exe",
                               "AO Kaspersky Lab", "/s /pEULA=1 /pPRIVACYPOLICY=1 /pKSN=0"),
    "kaspersky-endpoint": ("https://aes.s.kaspersky-labs.com/endpoints/keswin11/12.12.0.522/english-INT-21.24.8.522.0.467.0/"
                           "077b9f1547208bc25c7d23ab2db4f262/keswin_12.12.0.522_en_aes56.exe",
                           "AO Kaspersky Lab", "/s /pEULA=1 /pPRIVACYPOLICY=1 /pKSN=0"),
    "bitdefender": ("https://cdn.storeedgefd.dsx.mp.microsoft.com/wus2/cachedpackages/7bf94b3f-5d1e-43f1-8bce-fc07a7b1ddb5_"
                    "5753f735e72031fc6b549ffa22e1f44892bb81287807f957f954b6e96ddf749f",
                    "5753f735e72031fc6b549ffa22e1f44892bb81287807f957f954b6e96ddf749f", "/silent"),
    "clamav": ("https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/clamav-1.5.5.win.x64.msi",
               "58876d43d212bef67c104c8d1a1caf59834e03bc3571a7bb418a27d196726d79", "/qn /norestart"),
}

PROFILE = {"id": "av", "version": 1, "name": "Anti-malware", "rules": [
    {"id": "antimalware-on", "title": "Anti-malware protection is on", "severity": "high", "check": {"type": "antimalware"}}]}

# Read-only. The same source the agent asks, unfiltered, with every service outside the Windows folder.
FACTS = r"""
$o = [ordered]@{}
$o.wsc = @(foreach ($c in 'AntivirusProduct','AntiSpywareProduct','FirewallProduct') {
  Get-CimInstance -Namespace root/SecurityCenter2 -ClassName $c | ForEach-Object {
    [ordered]@{ kind = $c; name = $_.displayName; state = ('0x{0:X6}' -f $_.productState); exe = $_.pathToSignedReportingExe; at = $_.timestamp } } })
$o.services = @(Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName -notmatch '\\Windows\\' } |
  ForEach-Object { [ordered]@{ name = $_.Name; display = $_.DisplayName; state = $_.State; path = $_.PathName } })
$m = Get-MpComputerStatus -ErrorAction SilentlyContinue
$o.defender = if ($m) { [ordered]@{ mode = "$($m.AMRunningMode)"; av = $m.AntivirusEnabled; rtp = $m.RealTimeProtectionEnabled } }
$o.firewall = @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { [ordered]@{ name = $_.Name; enabled = "$($_.Enabled)" } })
# Which product took over which part of Windows' firewall: 0 boot time, 1 stealth, 2 firewall, 3 IPsec.
$f = New-Object -ComObject HNetCfg.FwProducts
$o.firewall_owners = @(for ($i = 0; $i -lt $f.Count; $i++) { $p = $f.Item($i); [ordered]@{ name = $p.DisplayName; parts = @($p.RuleCategories) } })
$o.apps = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
  Where-Object DisplayName | ForEach-Object { [ordered]@{ name = $_.DisplayName; version = $_.DisplayVersion; publisher = $_.Publisher } })
ConvertTo-Json -Depth 5 -Compress $o
"""

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
ip, action = sys.argv[1], sys.argv[2]
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]


def vm(script, timeout=1800):
    """A PowerShell script on the VM, sent on standard input so no quoting gets in the way."""
    script = "[Console]::OutputEncoding = [Text.Encoding]::UTF8\n" + script
    r = subprocess.run(["ssh", *OPTS, "-o", "ServerAliveInterval=15", f"lab@{ip}",
                        "powershell -NoProfile -NonInteractive -Command \"iex ([Console]::In.ReadToEnd())\""],
                       input=script.encode(), capture_output=True, timeout=timeout)
    return r.stdout.decode("utf-8", "replace").strip(), r.stderr.decode("utf-8", "replace").strip()


def copy(local, name):
    subprocess.run(["scp", *OPTS, local, f"lab@{ip}:{DIR}/{name}"], check=True)


if action == "agent":
    os.makedirs(OUT, exist_ok=True)
    vm(f"New-Item -ItemType Directory -Force '{DIR}' | Out-Null")
    profile = os.path.join(OUT, "profile.json")
    with open(profile, "w", encoding="utf-8") as f:
        json.dump(PROFILE, f)
    copy(profile, "profile.json")
    copy(os.path.join(TARGET, "debug", "mdm-agent.exe"), "mdm-agent.exe")
    print(vm(f"& '{DIR}/mdm-agent.exe' --version; (Get-FileHash '{DIR}/mdm-agent.exe').Hash"))
elif action == "install":
    url, sha, args = PRODUCTS[sys.argv[3]]
    name = "setup.msi" if url.endswith(".msi") else "setup.exe"
    win = DIR.replace("/", "\\") + "\\" + name
    exe, args = ("msiexec.exe", f"/i {win} {args}") if name.endswith("msi") else (win, args)
    out, err = vm(f"""
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force '{DIR}' | Out-Null
Invoke-WebRequest -UseBasicParsing '{url}' -OutFile '{DIR}/{name}'
$h = (Get-FileHash '{DIR}/{name}' -Algorithm SHA256).Hash
$s = Get-AuthenticodeSignature '{DIR}/{name}'
"sha256 $h, signature $($s.Status) $($s.SignerCertificate.Subject)"
$good = if ('{sha}'.Length -eq 64) {{ $h -eq '{sha}' }} else {{ $s.Status -eq 'Valid' -and $s.SignerCertificate.Subject -match 'O="?{sha}' }}
if (-not $good) {{ 'not the file the vendor published: not started'; exit 1 }}
# As a task of its own: these installers replace network drivers, which ends the SSH session.
$a = New-ScheduledTaskAction -Execute '{exe}' -Argument '{args}'
$w = New-ScheduledTaskPrincipal -UserId lab -LogonType S4U -RunLevel Highest
Register-ScheduledTask -Force -TaskName av-setup -Action $a -Principal $w | Out-Null
Start-ScheduledTask av-setup; 'started'
""")
    print(out, err)
    for _ in range(80 if out.endswith("started") else 0):
        time.sleep(15)
        try:
            state, _ = vm("$t = Get-ScheduledTask av-setup; \"$($t.State) $(($t | Get-ScheduledTaskInfo).LastTaskResult)\"", 60)
        except subprocess.TimeoutExpired:
            continue
        if state and not state.startswith("Running"):
            print("installer ended:", state)
            break
    else:
        print("the installer didn't end in 20 minutes, or wasn't started")
elif action == "facts":
    product, state = sys.argv[3], sys.argv[4]
    out, err = vm(FACTS)
    seen = {"windows": json.loads(out)}
    for what, command in (("security_tools", "inventory security_tools"), ("check", f"compliance '{DIR}/profile.json'")):
        out, err = vm(f"& '{DIR}/mdm-agent.exe' {command}")
        seen[what] = out or err
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, f"{product}-{state}.json"), "w", encoding="utf-8") as f:
        json.dump(seen, f, indent=1, ensure_ascii=False)
    w = seen["windows"]
    for x in w["wsc"]:
        print(f"{x['kind']}: {x['name']} {x['state']} {x['exe']}")
    print("defender", w["defender"], "firewall", w["firewall"], "taken over by", w["firewall_owners"])
    for x in w["services"]:
        print(f"service {x['name']} | {x['display']} | {x['state']} | {x['path']}")
    print(seen["security_tools"])
    print(seen["check"])
elif action == "work":
    product, msi = sys.argv[3], sys.argv[4]
    admin = open(os.path.join(MAIN, ".lab", "admin.txt")).read().strip()
    state, results = r"C:\ProgramData\MDM-av", []

    def ok(cond, what):
        results.append(bool(cond))
        print("PASS:" if cond else "FAIL:", what, flush=True)
        return cond

    def api(path, body=None, method=None, ctype="application/json"):
        data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
        req = urllib.request.Request("http://127.0.0.1:8080/api/v1" + path, data=data, method=method or ("GET" if data is None else "POST"),
                                     headers={"Authorization": f"Bearer {admin}", "Content-Type": ctype})
        with urllib.request.urlopen(req, timeout=120) as a:
            return json.loads(a.read() or b"null")

    def agent(args):
        """As SYSTEM, like the service; a pipe of its own keeps it apart from the VM's agent."""
        return vm(f"""
Set-Content '{DIR}/run.cmd' @('@set NO_COLOR=1', '@set MDM_AGENT_SOCKET={chr(92)*2}.{chr(92)}pipe{chr(92)}MyDM.Agent.Av', '@"{DIR}/mdm-agent.exe" --dir {state} {args} > {DIR}/run.log 2>&1') -Encoding ascii
$a = New-ScheduledTaskAction -Execute cmd.exe -Argument '/c {DIR.replace("/", chr(92))}\\run.cmd'
Register-ScheduledTask -Force -TaskName av-agent -Action $a -User SYSTEM -RunLevel Highest | Out-Null
Start-ScheduledTask av-agent
do {{ Start-Sleep 1; $t = Get-ScheduledTask av-agent }} while ($t.State -eq 'Running')
Get-Content '{DIR}/run.log'
""")[0]

    def line(out, setting):
        return next((x for x in out.splitlines() if setting in x), "")

    tunnel = subprocess.Popen(["ssh", *OPTS, "-N", "-R", "8081:127.0.0.1:8081", f"lab@{ip}"])
    dev = None
    try:
        # The released agent's package, installed while the other product is there.
        copy(msi, "agent.msi")
        out, _ = vm(f"""
$p = Get-Package 'MyDM*' -ErrorAction SilentlyContinue
if ($p) {{ $p | Uninstall-Package -Force | Out-Null }}
"left: $(Test-Path 'C:/Program Files/MyDM/mydm-agent.exe')"
$r = Start-Process msiexec.exe -ArgumentList '/i {DIR.replace("/", chr(92))}\\agent.msi /qn /norestart' -Wait -PassThru
"msi: $($r.ExitCode)"
Start-Sleep 20
"there: $(Test-Path 'C:/Program Files/MyDM/mydm-agent.exe') $(& 'C:/Program Files/MyDM/mydm-agent.exe' --version)"
""")
        print("  ", out.replace("\n", "\n   "), flush=True)
        ok("msi: 0" in out and "there: True" in out and "agent" in out.split("there: True")[-1], "the released agent's package installs beside it, and its program runs")

        group = api("/device-groups", {"name": f"Antivirus {product} {int(time.time())}"})["id"]
        pol = api("/policies", {"name": f"Antivirus {product} {int(time.time())}"})["id"]
        with open(os.path.join(MAIN, ".lab", "test-packages", "mydm-lab-app-1.0.0.msi"), "rb") as f:
            app = api("/apps/desktop?scope=machine", f.read(), ctype="application/octet-stream")["setting"]
        app["uninstall_on_removal"] = True
        key = "HKLM\\SOFTWARE\\MyDM Lab Antivirus"
        settings = [
            {"type": "windows.registry@1", "value": {"values": [{"key": key, "name": "Set", "type": "dword", "data": 7}]}},
            {"type": "desktop.applications@1", "value": app},
            {"type": "desktop.firewall@1", "value": {"default_inbound": "block", "rules": [
                {"name": "Lab SSH", "direction": "in", "action": "allow", "protocol": "tcp", "ports": ["22"]}]}},
            {"type": "desktop.compliance_profile@1", "value": {"mode": "audit", "profile": PROFILE}},
        ]
        v = api(f"/policies/{pol}/versions", {"settings": settings})["version"]
        api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": v, "priority": 10}]}, "PUT")
        token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group})["token"]
        vm(f"New-Item -ItemType Directory -Force '{state}' | Out-Null; Set-Content '{DIR}/t.txt' '{token}' -NoNewline")
        agent(f"enroll --server http://127.0.0.1:8081 --token-file {DIR}/t.txt --allow-http")
        vm(f"Remove-Item '{DIR}/t.txt'")
        dev = next((d["id"] for d in api(f"/devices?device_group_id={group}")["items"] if d["status"] == "active"), None)
        if not ok(dev, "the agent enrolls"):
            sys.exit(1)
        out = agent("sync")
        print("  ", out.replace("\n", "\n   ")[:3000], flush=True)
        ok(vm(f"(Get-ItemProperty 'HKLM:/SOFTWARE/MyDM Lab Antivirus').Set")[0] == "7", "it sets a registry value")
        ok("True" in vm("[bool](Get-ItemProperty 'HKLM:/SOFTWARE/Microsoft/Windows/CurrentVersion/Uninstall/*' | ? DisplayName -eq 'MyDM Lab Test App')")[0],
           "it installs an app from MyDM")
        owner = vm("$f = New-Object -ComObject HNetCfg.FwProducts; for ($i = 0; $i -lt $f.Count; $i++) { $p = $f.Item($i); if (@($p.RuleCategories) -contains 2) { $p.DisplayName } }")[0]
        fw = line(out, "desktop.firewall")
        ok(("Failed" in fw and owner in out) if owner else ("Failed" not in fw and fw), f"the firewall setting tells the truth (run by {owner or 'Windows'})")
        sid = api("/scripts", {"name": f"Antivirus {product} {int(time.time())}", "platform": "windows", "interpreter": "powershell", "body": "Write-Output 'ran beside it'\n"})["script"]["id"]
        run = api(f"/scripts/{sid}/run", {"device_id": dev})["runs"][0]["run_id"]
        # Runs start from the service's watcher, not from a one-off sync: run the service for a while.
        vm(f"""
Set-Content '{DIR}/serve.cmd' @('@set NO_COLOR=1', '@set MDM_AGENT_SOCKET={chr(92)*2}.{chr(92)}pipe{chr(92)}MyDM.Agent.Av', '@"{DIR}/mdm-agent.exe" --dir {state} run > {DIR}/serve.log 2>&1') -Encoding ascii
$a = New-ScheduledTaskAction -Execute cmd.exe -Argument '/c {DIR.replace("/", chr(92))}\\serve.cmd'
Register-ScheduledTask -Force -TaskName av-serve -Action $a -User SYSTEM -RunLevel Highest | Out-Null
Start-ScheduledTask av-serve
""")
        got = api(f"/scripts/runs/{run}")
        for _ in range(30):
            if got["run"]["state"] in ("succeeded", "failed", "timed_out"):
                break
            time.sleep(6)
            got = api(f"/scripts/runs/{run}")
        vm("Stop-ScheduledTask av-serve; Get-Process mdm-agent -ea 0 | ? Path -like '*MDM-av*' | Stop-Process -Force; "
           f"Get-CimInstance Win32_Process -Filter \"name='mdm-agent.exe'\" | ? CommandLine -like '*{state}*' | % {{ Stop-Process -Id $_.ProcessId -Force }}")
        ok(got["run"]["state"] == "succeeded", f"it runs a script ({got['run']['state']})")
        results_now = json.dumps(api(f"/compliance/results?device_id={dev}"))
        print("   compliance:", results_now[:700], flush=True)
        ok("True" in vm(f"Test-Path '{DIR}/mdm-agent.exe'")[0] and "True" in vm("Test-Path 'C:/Program Files/MyDM/mydm-agent.exe'")[0], "nothing of MyDM's was taken away")
        # keep_agent: this copy must not remove the VM's installed agent.
        api(f"/devices/{dev}/commands", {"type": "unenroll", "params": {"keep_agent": True}})
        print("   unenroll:", agent("sync")[-400:], flush=True)
        ok(vm("Test-Path 'HKLM:/SOFTWARE/MyDM Lab Antivirus'")[0] == "False" or not vm("(Get-ItemProperty 'HKLM:/SOFTWARE/MyDM Lab Antivirus').Set")[0], "unenrolling puts the settings back")
    finally:
        tunnel.terminate()
        print(f"{product}: {sum(results)} of {len(results)} passed", flush=True)
else:
    sys.exit(__doc__)
