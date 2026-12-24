# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: asks the Windows endpoint security platform (espclient.dll) what this process may do,
# one JSON line per step (docs/design/windows-endpoint-security-platform.md). It changes nothing in
# Windows' configuration: if Windows lets it register as a client, it unregisters again. It makes no rule.
# Microsoft's SDK had no espclient.h on 22 Dec 2026, so the declarations below follow published research.
param([string]$As = 'admin')
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class Esp {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  public struct Descriptor { public Guid Id; public string Name; public string Altitude; }
  const string D = "espclient.dll";
  [DllImport(D, ExactSpelling = true)] public static extern int EspEnumerateRegisteredClients(out int count, out IntPtr list);
  [DllImport(D, ExactSpelling = true)] public static extern int EspEnumerateConnectedClients(out int count, out IntPtr list);
  [DllImport(D, ExactSpelling = true)] public static extern int EspRegisterClient(ref Descriptor d);
  [DllImport(D, ExactSpelling = true)] public static extern int EspUnregisterClient(ref Guid id);
  [DllImport(D, ExactSpelling = true)] public static extern int EspConnectClient(ref Guid id, out IntPtr client);
  [DllImport(D, ExactSpelling = true)] public static extern int EspDisconnectClient(IntPtr client);
  [DllImport(D, ExactSpelling = true)] public static extern int EspGetEventCapabilities(IntPtr client, int type, out uint caps);
}
'@
function Say($step, $value) { [ordered]@{ as = $As; step = $step; value = $value } | ConvertTo-Json -Compress -Depth 4 }
function Hr($r) { '0x{0:X8}' -f $r }

$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Say 'windows' "$($cv.DisplayVersion) $($cv.CurrentBuild).$($cv.UBR)"
Say 'account' ([Security.Principal.WindowsIdentity]::GetCurrent().Name)
$dll = "$env:SystemRoot\System32\espclient.dll"
Say 'espclient' $(if (Test-Path $dll) { (Get-Item $dll).VersionInfo.FileVersion } else { 'missing' })
Say 'driver' $((Get-CimInstance Win32_SystemDriver -Filter "Name='wesp'" | ForEach-Object { "$($_.State) $($_.StartMode)" }) -join '')
$boot = (bcdedit /enum '{current}') -join "`n"
Say 'test_signing' ([bool]($boot -match '(?im)^testsigning\s+Yes'))
if (-not (Test-Path $dll)) { exit 0 }

$n = 0; $p = [IntPtr]::Zero
Say 'enumerate_registered' @{ result = Hr ([Esp]::EspEnumerateRegisteredClients([ref]$n, [ref]$p)); count = $n }
$n = 0; $p = [IntPtr]::Zero
Say 'enumerate_connected' @{ result = Hr ([Esp]::EspEnumerateConnectedClients([ref]$n, [ref]$p)); count = $n }

$d = New-Object Esp+Descriptor
$d.Id = [Guid]::NewGuid(); $d.Name = 'MyDM lab probe'; $d.Altitude = '321987'
$r = [Esp]::EspRegisterClient([ref]$d)
Say 'register' (Hr $r)
$registered = $r -eq 0
try {
    $id = $d.Id; $client = [IntPtr]::Zero
    $r = [Esp]::EspConnectClient([ref]$id, [ref]$client)
    Say 'connect' (Hr $r)
    if ($r -eq 0) {
        $events = [ordered]@{ process_create = 1000; load_image = 1002; file_create = 2000; file_open = 2001
            file_write = 2003; set_file_information = 3002; set_file_security = 3003; reg_create_key = 7000
            reg_delete_key = 7002; reg_set_value = 7003; reg_delete_value = 7004; reg_set_security = 7008
            ob_create_handle = 8000; ob_duplicate_handle = 8001; boot_load_driver = 9000 }
        foreach ($e in $events.GetEnumerator()) {
            $caps = [uint32]0
            $r = [Esp]::EspGetEventCapabilities($client, $e.Value, [ref]$caps)
            Say "capabilities_$($e.Key)" @{ result = Hr $r; caps = '0x{0:X}' -f $caps }
        }
        Say 'disconnect' (Hr ([Esp]::EspDisconnectClient($client)))
    }
} finally {
    if ($registered) { $id = $d.Id; Say 'unregister' (Hr ([Esp]::EspUnregisterClient([ref]$id))) }
}
