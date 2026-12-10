# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the Windows 7 agent on a Windows 7 SP1 VM (PLAN.md "Windows 7, 8 and 8.1 agent"),
against the branch test server of lab-win7-run.sh, through the lab shell (lab-win7-shell.py).

    python server/deploy/lab-win7-test.py <signed win7 MSI>

Steps: the VM is Windows 7 with PowerShell 5.1; the win7 MSI uploads as `msi-win7_x86_64` and the
one-line install picks it, checks its signature, installs and enrolls; the agent service runs and
reports build 7601 and the setting types it can run (not the Windows 10 ones); a policy with
supported and unsupported settings applies the supported ones (registry value, password policy),
reports the others `unsupported` with the reason and none `failed`; the console's support summary
counts the device as unable for those types; the admin password is rotated through the vault
(ADSI path); a BitLocker data drive's recovery password is escrowed; the tray runs in the
signed-in session; unenroll removes the setting and the agent. Prints PASS / FAIL and a total.
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
LAB = os.path.join(ROOT, ".lab-win7")
API = "http://192.168.243.10:18920"  # the VM mdm-labhost
AGENT = r"C:\Program Files\MyDM\mydm-agent.exe"
sys.path.insert(0, HERE)
shell = __import__("lab-win7-shell")

msi = sys.argv[1]
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
passed = failed = 0


def ok(cond, what, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what, flush=True)
    else:
        failed += 1
        print("FAIL:", what, ("| " + str(detail)[:600]) if detail else "", flush=True)


def vm(cmd, timeout=900):
    return shell.run(cmd, timeout).strip()


def api(path, body=None, method=None, raw=None, ctype="application/json"):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if data is not None else "GET"),
                                 data=data, headers={"Authorization": f"Bearer {admin}", "Content-Type": ctype})
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.loads(r.read() or b"null")


def wait(what, check, minutes=5, every=10):
    end = time.time() + minutes * 60
    while time.time() < end:
        try:
            v = check()
        except Exception as e:  # noqa: BLE001 - lab polling
            v = None
            print("  (", what, e, ")", flush=True)
        if v:
            return v
        time.sleep(every)
    print("  (timed out waiting for", what + ")", flush=True)
    return None


def sync():
    return vm(f"& '{AGENT}' sync 2>&1 | Out-String")


# ---- the VM ----------------------------------------------------------------------------------
info = vm("[Environment]::OSVersion.Version.ToString() + ' ps=' + $PSVersionTable.PSVersion.Major + ' ' + "
          "(Get-WmiObject Win32_OperatingSystem).Caption")
print("  VM:", info.splitlines()[0], flush=True)
ok("6.1.7601" in info and "ps=5" in info, "Windows 7 SP1 with PowerShell 5.1", info)

# ---- upload and one-line install --------------------------------------------------------------
rel = api("/agent-releases/desktop?variant=win7", raw=open(msi, "rb").read(), ctype="application/octet-stream")
ok(rel.get("flavour") == "msi-win7_x86_64", "the win7 MSI uploads as msi-win7_x86_64", rel)
group = next((g for g in api("/device-groups") if g["name"] == "Windows 7 lab"), None) \
    or api("/device-groups", {"name": "Windows 7 lab"})
ol = api("/enrollment/one-liners", {"platform": "windows", "device_group_id": group["id"]})
ps = ol["commands"]["windows_powershell"]
ok("SecurityProtocol" in ps, "the one-liner turns on TLS 1.2 first")
out = vm(ps + " 2>&1 | Out-String", timeout=1200)
print("  one-liner:", out[-800:].replace("\n", " | "), flush=True)
# The install script's log: ProgramData\MyDM from the state-folder rename on, ProgramData\MDM before.
log = vm(r"$l = @('MyDM', 'MDM') | ForEach-Object { Join-Path $env:ProgramData ($_ + '\enroll.log') } | "
         r"Where-Object { Test-Path $_ } | Select-Object -First 1; Get-Content $l -Tail 8 | Out-String")
ok("msi-win7_x86_64 verified" in log and "enrolled" in log, "one-line install picked, checked and installed the win7 MSI and enrolled", log)
ok("Running" in vm("(Get-Service MyDMAgent).Status"), "the agent service runs")

dev = wait("the device", lambda: next((d for d in api("/devices?hide_retired=true")["items"]
                                       if d.get("device_group_id") == group["id"]), None), minutes=3)
inv = wait("the mdm inventory section", lambda: (lambda m: m if m and "setting_types" in m else None)(
    (api(f"/devices/{dev['id']}/inventory")["sections"].get("mdm") or {}).get("data")) if dev else None, minutes=4)
types = set((inv or {}).get("setting_types", []))
print("  setting_types:", sorted(types), flush=True)
ok((inv or {}).get("os_build") == 7601, "the agent reports build 7601", inv)
ok({"desktop.password@1", "windows.registry@1", "desktop.credential_rotation@1", "windows.bitlocker@1"} <= types,
   "the supported setting types are listed")
ok(not ({"windows.remove_apps@1", "desktop.firewall@1", "desktop.app_control@1", "windows.kiosk@1"} & types),
   "the Windows 10 ones are not")

# ---- a BitLocker data drive (Ultimate), before the policy ---------------------------------------
bl = vm(r"""
$d = Get-WmiObject Win32_DiskDrive | Where-Object { $_.Size -lt 2GB } | Select-Object -First 1
"select disk $($d.Index)`nclean`ncreate partition primary`nformat fs=ntfs quick label=Data`nassign letter=T" | Set-Content C:\dp.txt -Encoding ASCII
diskpart /s C:\dp.txt | Out-Null
# Windows 7 has no passphrase protector for data drives in WMI; manage-bde adds a recovery
# password (which the agent then escrows as it is) and starts encryption.
$o = manage-bde -on T: -RecoveryPassword | Out-String
"on=$LASTEXITCODE $o"
""")
print("  BitLocker data drive:", bl.splitlines()[0] if bl else bl, flush=True)
ok("on=0" in bl, "BitLocker turned on for the data drive T:", bl)

# ---- policy with supported and unsupported settings --------------------------------------------
pol = next((p for p in api("/policies") if p["name"] == "Windows 7 lab"), None) or api("/policies", {"name": "Windows 7 lab"})
settings = [
    {"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 60}},
    {"type": "windows.registry@1", "value": {"values": [
        {"key": r"HKLM\SOFTWARE\MyDMLab", "name": "Win7", "type": "dword", "data": 7}]}},
    {"type": "desktop.password@1", "value": {"min_length": 10}},
    {"type": "windows.remove_apps@1", "value": {"programs": ["Nothing"]}},
    {"type": "desktop.firewall@1", "value": {"default_inbound": "block"}},
    {"type": "desktop.credential_rotation@1", "value": {"account": "builtin", "rotate_every_days": 30}},
    {"type": "windows.bitlocker@1", "value": {"escrow_recovery_keys": True, "add_recovery_key_if_missing": True}},
]
api(f"/policies/{pol['id']}/versions", {"settings": settings})
v = max(x["version"] for x in api(f"/policies/{pol['id']}")["versions"])
api(f"/device-groups/{group['id']}/policies", {"assignments": [{"policy_id": pol["id"], "version": v, "priority": 10}]}, "PUT")
print("  sync:", sync()[-400:].replace("\n", " | "), flush=True)


def report():
    r = api(f"/devices/{dev['id']}/reports?limit=1")
    if not r:
        return None
    s = r[0].get("settings") or r[0].get("report", {}).get("settings") or []
    return {x["type"]: x for x in s} if len(s) >= len(settings) - 1 else None


rep = wait("a report of every setting", report, minutes=4) or {}
for t, x in sorted(rep.items()):
    print(f"  {t}: {x.get('state')} {x.get('detail') or ''}", flush=True)
state = lambda t: (rep.get(t) or {}).get("state")  # noqa: E731
ok(state("windows.registry@1") in ("applied", "compliant") and "0x7" in vm(r"reg query HKLM\SOFTWARE\MyDMLab /v Win7"),
   "registry value applied")
ok(state("desktop.password@1") in ("applied", "compliant") and "10" in vm("net accounts | Select-String 'Minimum password length'"),
   "password policy applied (net accounts)")
ok(state("windows.remove_apps@1") == "unsupported" and "Windows 10" in (rep.get("windows.remove_apps@1") or {}).get("detail", ""),
   "Store app removal reported unsupported with the reason")
ok(state("desktop.firewall@1") == "unsupported", "firewall reported unsupported")
ok(not any(x.get("state") == "failed" for x in rep.values()), "no setting failed")

sup = api(f"/setting-types/support?group_id={group['id']}")
item = next((i for i in sup["items"] if i["type"] == "windows.remove_apps@1"), {})
ok(item.get("unsupported") == 1 and sup.get("reporting") == 1, "the console's support summary counts the device", sup)

# ---- vault: admin password (ADSI) and BitLocker key ---------------------------------------------
cred = wait("the escrowed admin password", lambda: (lambda c: c if any(v["account"] == "builtin" and v["status"] == "applied" for v in c["versions"]) else None)(
    api(f"/devices/{dev['id']}/credentials")), minutes=4, every=20)
ok(cred is not None, "built-in Administrator password rotated and escrowed (ADSI)", api(f"/devices/{dev['id']}/credentials"))
bkey = wait("the escrowed BitLocker key", lambda: (lambda c: c if any(v["account"].startswith("bitlocker:") and v["status"] == "applied" for v in c["versions"]) else None)(
    api(f"/devices/{dev['id']}/credentials")), minutes=4, every=20)
ok(bkey is not None, "BitLocker recovery key of T: escrowed", api(f"/devices/{dev['id']}/credentials"))
prot = vm(r"manage-bde -protectors -get T: | Out-String")
ok("Numerical Password" in prot, "the drive keeps its recovery password protector", prot)

# ---- tray ----------------------------------------------------------------------------------------
tray = vm("tasklist /v /fi \"imagename eq mydm-tray.exe\" | Out-String")
if "mydm-tray.exe" not in tray:
    vm("shutdown /r /t 3 /f")  # the tray starts at sign-in; the lab user signs in automatically
    time.sleep(150)
    tray = wait("the tray", lambda: (lambda t: t if "mydm-tray.exe" in t else None)(vm("tasklist /v /fi \"imagename eq mydm-tray.exe\" | Out-String")), minutes=6, every=20) or ""
ok("mydm-tray.exe" in tray and "lab" in tray.lower(), "the tray runs in the lab user's session", tray)

# ---- unenroll ------------------------------------------------------------------------------------
api(f"/devices/{dev['id']}/commands", {"type": "unenroll"})
sync()
gone = wait("the agent to remove itself", lambda: "False" in vm(f"Test-Path '{AGENT}'"), minutes=5, every=20)
ok(gone, "unenroll removed the agent")
ok("ERROR" in vm(r"reg query HKLM\SOFTWARE\MyDMLab /v Win7 2>&1 | Out-String") or "unable" in vm(r"reg query HKLM\SOFTWARE\MyDMLab /v Win7 2>&1 | Out-String").lower(),
   "unenroll removed the registry value")

print(f"\n{passed} passed, {failed} failed", flush=True)
sys.exit(1 if failed else 0)
