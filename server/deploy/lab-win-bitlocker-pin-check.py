# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the BitLocker values `mdm.disk_encryption@1` writes for `windows_pin_prompt`,
`users_can_change_pin` and `pin_on_touch_devices` (contract §22, 5 Dec 2026) on a Windows VM.

    python server/deploy/lab-win-bitlocker-pin-check.py <vm ip>

Over SSH (the lab key, user `lab`, an administrator) it records the current values of
`HKLM\\SOFTWARE\\Policies\\Microsoft\\FVE` and of the BitLocker CSP key
`HKLM\\SOFTWARE\\Microsoft\\PolicyManager\\current\\device\\BitLocker`, writes what the agent
writes with every option on, and checks: the values read back; what Windows' MDM bridge
(`root\\cimv2\\mdm\\dmmap` `MDM_BitLocker`) reports for them outside an MDM enrollment; that
BitLocker still answers (`Get-BitLockerVolume`); and no new BitLocker-API errors. It never runs
Windows' BitLocker MDM refresh task (on an unencrypted drive that could encrypt it without
MyDM's escrow). Then it puts every value back as it was and checks that too.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
FVE = r"HKLM:\SOFTWARE\Policies\Microsoft\FVE"
CSP = r"HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\BitLocker"
WANT = {
    FVE: {"UseAdvancedStartup": 1, "EnableBDEWithNoTPM": 0, "UseTPM": 0, "UseTPMPIN": 1,
          "UseTPMKey": 0, "UseTPMKeyPIN": 0, "MinimumPIN": 6,
          "DisallowStandardUserPINReset": 1, "OSEnablePrebootInputProtectorsOnSlates": 1},
    CSP: {"RequireDeviceEncryption": 1, "AllowWarningForOtherDiskEncryption": 0,
          "AllowStandardUserEncryption": 1},
}

ip = sys.argv[1]
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", f"lab@{ip}"]
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed, failed = (passed + 1, failed) if cond else (passed, failed + 1)
    print("PASS:" if cond else "FAIL:", what)


def ps(script):
    """Run a PowerShell script on the VM (sent on stdin, so no quoting through SSH)."""
    r = subprocess.run(SSH + ["powershell -NoProfile -ExecutionPolicy Bypass -Command -"],
                       input=script, capture_output=True, text=True, timeout=300)
    return r.stdout.strip(), r.stderr.strip()


def read_values():
    script = "$o = @{}\n"
    for key, names in WANT.items():
        for n in names:
            script += (f"$v = (Get-ItemProperty -Path '{key}' -Name '{n}' -ErrorAction SilentlyContinue).'{n}'\n"
                       f"$o['{key}|{n}'] = $v\n")
    script += "$o | ConvertTo-Json -Compress\n"
    out, err = ps(script)
    return json.loads(out or "{}")


def write_values(values):
    script = ""
    for k, v in values.items():
        key, name = k.split("|")
        # Never New-Item -Force on a key that exists: on the registry it empties the key.
        script += f"if (-not (Test-Path '{key}')) {{ New-Item -Path '{key}' -Force | Out-Null }}\n"
        if v is None:
            script += f"Remove-ItemProperty -Path '{key}' -Name '{name}' -ErrorAction SilentlyContinue\n"
        else:
            script += f"New-ItemProperty -Path '{key}' -Name '{name}' -PropertyType DWord -Value {int(v)} -Force | Out-Null\n"
    out, err = ps(script)
    if err:
        print("  (stderr)", err[:400])


before = read_values()
print("before:", json.dumps(before))
out, _ = ps("(Get-WinEvent -LogName 'Microsoft-Windows-BitLocker/BitLocker Management' -MaxEvents 1 "
            "-ErrorAction SilentlyContinue).RecordId")
first_event = int(out) if out.strip().isdigit() else 0
vol, _ = ps("Get-BitLockerVolume -MountPoint C: | Select-Object VolumeStatus,ProtectionStatus,"
            "@{n='Protectors';e={($_.KeyProtector | ForEach-Object KeyProtectorType) -join ','}} "
            "| ConvertTo-Json -Compress")
print("C: before:", vol)

wanted = {f"{k}|{n}": v for k, names in WANT.items() for n, v in names.items()}
write_values(wanted)
now = read_values()
ok(all(now.get(k) == v for k, v in wanted.items()), "every value written reads back")

bridge, err = ps("Get-CimInstance -Namespace root/cimv2/mdm/dmmap -ClassName MDM_BitLocker "
                 "-ErrorAction Stop | Select-Object RequireDeviceEncryption,"
                 "AllowWarningForOtherDiskEncryption,AllowStandardUserEncryption,"
                 "SystemDrivesRequireStartupAuthentication,SystemDrivesMinimumPINLength "
                 "| ConvertTo-Json -Compress")
print("MDM bridge MDM_BitLocker:", bridge or "no instance (the bridge shows CSP nodes only under an MDM enrollment)")

vol2, err = ps("Get-BitLockerVolume -MountPoint C: | Select-Object VolumeStatus,ProtectionStatus,"
               "@{n='Protectors';e={($_.KeyProtector | ForEach-Object KeyProtectorType) -join ','}} "
               "| ConvertTo-Json -Compress")
# A VM without a TPM or BitLocker volume answers nothing both times: unchanged is what counts.
ok(vol2 == vol, f"C: as BitLocker sees it is unchanged ({vol2 or 'no BitLocker volume'})")

errs, _ = ps("@(Get-WinEvent -LogName 'Microsoft-Windows-BitLocker/BitLocker Management' "
             "-ErrorAction SilentlyContinue | Where-Object { $_.RecordId -gt " + str(first_event) +
             " -and $_.Level -le 2 } | ForEach-Object { \"$($_.Id): $($_.Message)\" }) -join \"`n\"")
ok(not errs, "no new BitLocker management errors" + (f": {errs[:400]}" if errs else ""))

write_values(before)
after = read_values()
ok(after == before, "every value back as it was")
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
