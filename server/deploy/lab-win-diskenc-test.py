# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: disk encryption and the startup PIN (mdm.disk_encryption@1, contract §22) on a Windows
VM with a virtual TPM, against a branch test server (its own database and ports).

    python server/deploy/lab-win-diskenc-test.py <vm ip> <lab dir> [--vnc PORT] [--api URL]

<lab dir> holds the test server's admin.txt and enroll-token.txt (an enrollment token for a group
whose policy has mdm.disk_encryption@1 with startup_unlock tpm_pin, min_pin_length 6 and
after_view_grace_hours 0, users_can_change_pin true). The script copies the branch's agent (CARGO_TARGET_DIR debug build) to
the VM, runs it beside the VM's own agent with its own state directory and pipe, through an SSH
reverse tunnel to the test server (127.0.0.1:18181), and checks: the recovery key is escrowed
before encryption starts; the TPM protector, then encryption; the PIN asked for and set over the
local pipe (stdin only); Change PIN over the pipe (change_startup_pin: offered, a short PIN
refused, the new PIN set, still one TPM + PIN protector); TPM + PIN after a reboot where the PIN is typed over VMware's VNC; the
vault's recovery key equals the one Windows holds; the setting reports compliant. Prints PASS/FAIL
lines and a total. Leaves the VM encrypted (the clone is thrown away afterwards).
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
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
PIN = "482913"
PIN2 = "739154"
DIR = r"C:\ProgramData\MDM-diskenc"
PIPE = r"\\.\pipe\MyDM.Agent.DiskEnc"

ip, lab = sys.argv[1], sys.argv[2]
vnc = int(sys.argv[sys.argv.index("--vnc") + 1]) if "--vnc" in sys.argv else None
api_base = sys.argv[sys.argv.index("--api") + 1] if "--api" in sys.argv else "http://127.0.0.1:18180"
admin = open(os.path.join(lab, "admin.txt")).read().strip()
token = open(os.path.join(lab, "enroll-token.txt")).read().strip()
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", f"lab@{ip}"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    if cond:
        passed += 1
        print("PASS:", what)
    else:
        failed += 1
        print("FAIL:", what)


def vm(cmd, timeout=600, stdin=None):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout, input=stdin)
    return r.stdout.strip()


def api(path, body=None, method=None):
    req = urllib.request.Request(api_base + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


def protectors():
    return vm("(Get-BitLockerVolume C:).KeyProtector | ForEach-Object { \"$($_.KeyProtectorType)\" }").split()


def wait_ssh(minutes=10):
    end = time.time() + minutes * 60
    while time.time() < end:
        try:
            if vm("hostname", timeout=20):
                return True
        except subprocess.TimeoutExpired:
            pass
        time.sleep(10)
    return False


A = rf'& "{DIR}\mdm-agent.exe" --dir "{DIR}"'
tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "18181:127.0.0.1:18181", f"lab@{ip}"])
try:
    time.sleep(3)
    subprocess.run(["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                    "-o", "UserKnownHostsFile=/dev/null", os.path.join(TARGET, "debug", "mdm-agent.exe"),
                    f"lab@{ip}:C:/Users/lab/mdm-agent-diskenc.exe"], check=True)
    vm(f'New-Item -ItemType Directory -Force "{DIR}" | Out-Null; Copy-Item C:\\Users\\lab\\mdm-agent-diskenc.exe "{DIR}\\mdm-agent.exe" -Force')
    # BitLocker refuses a TPM unlock while bootable media is in a drive (0x80310030): eject the
    # lab VM's install and tools ISOs first.
    vm('$s = New-Object -ComObject Shell.Application; foreach ($d in (Get-CimInstance Win32_CDROMDrive).Drive) { $s.Namespace(17).ParseName($d).InvokeVerb("Eject") }')
    ok((vm("(Get-Tpm).TpmReady") == "True"), "the VM has a ready TPM")
    ok("FullyDecrypted" in vm("(Get-BitLockerVolume C:).VolumeStatus"), "C: starts unencrypted")
    vm(f"{A} enroll --server http://127.0.0.1:18181 --token {token} --allow-http 2>&1 | Out-Null")
    devices = api("/devices")["items"]
    dev = devices[0]["id"]
    acc = None

    # Round 1 (enroll ran one): the recovery key is escrowed and on the drive, not encrypted yet.
    vm(f"{A} sync 2>&1 | Out-Null")
    creds = api(f"/devices/{dev}/credentials")
    bl = [a for a in creds["accounts"] if a["account"].startswith("bitlocker:")]
    ok(len(bl) == 1 and bl[0]["current_counter"] == 1, "recovery key escrowed in the vault")
    acc = bl[0]["account"] if bl else None
    key_id = next((v["key_id"] for v in creds["versions"] if v["account"] == acc), None)
    ok(key_id is not None and key_id in vm("(Get-BitLockerVolume C:).KeyProtector.KeyProtectorId"),
       "the escrowed key is on C:")

    # Round 2: TPM protector and encryption start.
    vm(f"{A} sync 2>&1 | Out-Null")
    status = vm("(Get-BitLockerVolume C:).VolumeStatus")
    ok(status in ("EncryptionInProgress", "FullyEncrypted"), f"encryption started ({status})")
    ok("Tpm" in protectors(), "TPM protector added")
    state = json.loads(vm(f'Get-Content "{DIR}\\state.json" -Raw'))
    ok(state.get("disk_pin_needed") == 6, "the agent asks for a 6-digit PIN")

    # The PIN over the local pipe, as the tray sends it (the agent serves its pipe while it runs).
    script = rf'''
$env:MDM_AGENT_SOCKET = '{PIPE}'
$p = Start-Process -FilePath "{DIR}\mdm-agent.exe" -ArgumentList '--dir','"{DIR}"','run' -PassThru -WindowStyle Hidden
Start-Sleep 8
$c = New-Object System.IO.Pipes.NamedPipeClientStream('.', '{PIPE.split(chr(92))[-1]}', [System.IO.Pipes.PipeDirection]::InOut)
$c.Connect(10000)
$w = New-Object System.IO.StreamWriter($c); $w.AutoFlush = $true
$r = New-Object System.IO.StreamReader($c)
$pin = '{PIN}' 
$w.WriteLine('{{"v":1,"op":"status"}}'); $s = $r.ReadLine()
$w.WriteLine('{{"v":1,"op":"set_startup_pin","pin":"' + $pin + '"}}'); $a = $r.ReadLine()
Remove-Variable pin
$c.Dispose(); Start-Sleep 5; Stop-Process -Id $p.Id -Force
$s; $a
'''
    out = vm("$s = [Console]::In.ReadToEnd(); Invoke-Expression $s", stdin=script.replace("\n", "\r\n"))
    lines = [l for l in out.splitlines() if l.startswith("{")]
    ok(len(lines) >= 2 and '"startup_pin"' in lines[0], "status shows the PIN is needed")
    ok(len(lines) >= 2 and '"startup_pin_set":true' in lines[1], "set_startup_pin accepted")
    ok("TpmPin" in protectors() and "Tpm" not in protectors(), "TPM + PIN replaced the TPM protector")
    ok(PIN not in vm(f'Get-Content "{DIR}\\state.json","{DIR}\\agent.log" -Raw -ErrorAction SilentlyContinue'),
       "the PIN is not in the agent's files")

    # Change PIN… from the tray (change_startup_pin, 5 Dec 2026; policy has users_can_change_pin).
    before = vm("((Get-BitLockerVolume C:).KeyProtector | Where-Object KeyProtectorType -eq TpmPin).KeyProtectorId")
    script2 = rf'''
$env:MDM_AGENT_SOCKET = '{PIPE}'
$p = Start-Process -FilePath "{DIR}\mdm-agent.exe" -ArgumentList '--dir','"{DIR}"','run' -PassThru -WindowStyle Hidden
Start-Sleep 8
$c = New-Object System.IO.Pipes.NamedPipeClientStream('.', '{PIPE.split(chr(92))[-1]}', [System.IO.Pipes.PipeDirection]::InOut)
$c.Connect(10000)
$w = New-Object System.IO.StreamWriter($c); $w.AutoFlush = $true
$r = New-Object System.IO.StreamReader($c)
$w.WriteLine('{{"v":1,"op":"status"}}'); $s = $r.ReadLine()
$w.WriteLine('{{"v":1,"op":"change_startup_pin","pin":"12"}}'); $short = $r.ReadLine()
$pin = '{PIN2}'
$w.WriteLine('{{"v":1,"op":"change_startup_pin","pin":"' + $pin + '"}}'); $a = $r.ReadLine()
Remove-Variable pin
$c.Dispose(); Start-Sleep 5; Stop-Process -Id $p.Id -Force
$s; $short; $a
'''
    out = vm("$s = [Console]::In.ReadToEnd(); Invoke-Expression $s", stdin=script2.replace("\n", "\r\n"))
    lines = [l for l in out.splitlines() if l.startswith("{")]
    ok(len(lines) >= 3 and '"startup_pin_change"' in lines[0], f"status offers Change PIN ({lines[:1]})")
    ok(len(lines) >= 3 and '"error"' in lines[1], f"a too-short PIN is refused ({lines[1:2]})")
    ok(len(lines) >= 3 and '"startup_pin_set":true' in lines[2], f"change_startup_pin accepted ({lines[2:3]})")
    after = vm("((Get-BitLockerVolume C:).KeyProtector | Where-Object KeyProtectorType -eq TpmPin).KeyProtectorId")
    ok(after and len(after.split()) == 1 and "Tpm" not in protectors(),
       f"still one TPM + PIN protector after the change ({before} -> {after})")
    ok(all(p not in vm(f'Get-Content "{DIR}\\state.json","{DIR}\\agent.log" -Raw -ErrorAction SilentlyContinue')
           for p in (PIN, PIN2)), "neither PIN is in the agent's files")
    PIN = PIN2  # the one to type at the next start

    # Reboot: the PIN prompt, typed over VNC.
    if vnc:
        vm("Restart-Computer -Force", timeout=30)
        time.sleep(45)
        shot = os.path.join(lab, "preboot-pin.png")
        subprocess.run([sys.executable, os.path.join(MAIN, "server", "deploy", "lab-vnc-shot.py"),
                        "127.0.0.1", str(vnc), shot], check=False)
        ok(os.path.exists(shot), f"pre-boot screen captured ({shot})")
        subprocess.run([sys.executable, os.path.join(MAIN, "server", "deploy", "lab-vnc-shot.py"),
                        "127.0.0.1", str(vnc), os.path.join(lab, "after-pin.png"), "--keys", PIN + "\\n"], check=False)
        ok(wait_ssh(10), "Windows started after the PIN was typed")

    # Compliant now; the vault's key is the one Windows holds.
    vm(f"{A} sync 2>&1 | Out-Null")
    reps = api(f"/devices/{dev}/reports")
    text = json.dumps(reps)
    ok('"mdm.disk_encryption@1"' in text, "the report carries the setting")
    latest = reps["items"][0] if isinstance(reps, dict) and reps.get("items") else (reps[0] if isinstance(reps, list) and reps else {})
    st = [s for s in latest.get("settings", []) if s.get("type", "").startswith("mdm.disk_encryption")]
    ok(st and st[0]["state"] in ("compliant", "pending"), f"setting state {st[0]['state'] if st else None}")
    win_key = vm("((Get-BitLockerVolume C:).KeyProtector | Where-Object KeyProtectorType -eq RecoveryPassword).RecoveryPassword")
    view = subprocess.run([sys.executable, os.path.join(ROOT, "server", "deploy", "lab-vault-view.py"), dev, acc],
                          capture_output=True, text=True, env=dict(os.environ, API=api_base + "/api/v1",
                                                                     MDM_LAB_DIR=lab))
    ok(view.stdout.strip().splitlines()[-1:] == [win_key], "the vault's recovery key is the one on C:")
finally:
    tunnel.terminate()
print(f"== disk encryption: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
