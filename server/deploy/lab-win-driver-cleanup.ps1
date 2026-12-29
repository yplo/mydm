# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab VM only, copied there by lab-win-driver-cleanup-test.py: makes small signed driver packages (settings
# only, no program) for two virtual drives, which can be plugged in and pulled out like real devices. Never run it on a real PC: it trusts a test certificate.
#   prepare              the certificate and the packages in C:\mydm-drv
#   add <name> <ver>     put a package into the driver store and on its device
#   plug <A|B>           connect the virtual disk (A) or DVD (B) and print its instance ID
#   unplug <A|B>         take it away again; Windows keeps its record
#   driver <A|B>         the INF the connected drive uses
#   records              the instance IDs of all devices Windows knows, connected or not, as JSON
#   list                 the test packages in the store as JSON
param([string]$Do, [string]$Name, [string]$Ver)
$ErrorActionPreference = 'Stop'
$w = 'C:\mydm-drv'; New-Item -ItemType Directory -Force $w | Out-Null
function New-Package($cert, $name, $ver, $date, $hwid, $kind) {
  $d = "$w\$name-$ver"; New-Item -ItemType Directory -Force $d | Out-Null
  if ($kind -eq 'extension') { $class = "Class=Extension`r`nClassGuid={e2f84ce7-8efa-411c-aa69-97454ca4cb57}`r`nExtensionId={7f2d1c54-9e1f-4a55-9b7a-3c1f2a6b8d01}"; $more = "[Inst.NT.HW]`r`nAddReg=R`r`n[R]`r`nHKR,,MyDMTest,,`"$ver`"" }
  else {
    # Windows counts every driver of the class System among those it needs to start.
    $class = if ($kind -eq 'system') { "Class=System`r`nClassGuid={4d36e97d-e325-11ce-bfc1-08002be10318}" } else { "Class=Monitor`r`nClassGuid={4d36e96e-e325-11ce-bfc1-08002be10318}" }
    $more = "[Inst.NT.Services]`r`nAddService=,0x00000002"
  }
  $inf = "[Version]`r`nSignature=`"`$WINDOWS NT`$`"`r`n$class`r`nProvider=%P%`r`nCatalogFile=$name.cat`r`nDriverVer=$date,$ver`r`nPnpLockdown=1`r`n[Manufacturer]`r`n%P%=M,NTamd64`r`n[M.NTamd64]`r`n`"MyDM test $name`"=Inst,$hwid`r`n[Inst.NT]`r`n$more`r`n[Strings]`r`nP=`"MyDM Lab`"`r`n"
  [IO.File]::WriteAllText("$d\$name.inf", $inf, [Text.Encoding]::ASCII)
  New-FileCatalog -Path "$d\$name.inf" -CatalogFilePath "$d\$name.cat" -CatalogVersion 2 | Out-Null
  $r = Set-AuthenticodeSignature -FilePath "$d\$name.cat" -Certificate $cert -HashAlgorithm SHA256
  if ($r.Status -ne 'Valid') { throw "$name $ver : $($r.Status)" }
}
$disk = 'SCSI\DiskMsft____Virtual_Disk____1.0_'; $dvd = 'SCSI\CdRomMsft____Virtual_DVD-ROM_1.0_'
# The smallest ISO 9660 image Windows mounts: a volume descriptor and an empty root folder.
function New-Iso($path) {
  $i = New-Object byte[] (2048 * 200)
  function Both32($at, [uint32]$v) { $b = [BitConverter]::GetBytes($v); [Array]::Copy($b, 0, $i, $at, 4); [Array]::Reverse($b); [Array]::Copy($b, 0, $i, $at + 4, 4) }
  function Both16($at, [uint16]$v) { $b = [BitConverter]::GetBytes($v); [Array]::Copy($b, 0, $i, $at, 2); [Array]::Reverse($b); [Array]::Copy($b, 0, $i, $at + 2, 2) }
  function Folder($at, $id) { $i[$at] = 34; Both32 ($at + 2) 20; Both32 ($at + 10) 2048; $i[$at + 18] = 126; $i[$at + 19] = 1; $i[$at + 20] = 1; $i[$at + 25] = 2; Both16 ($at + 28) 1; $i[$at + 32] = 1; $i[$at + 33] = $id }
  $v = 16 * 2048; $i[$v] = 1; [Array]::Copy([Text.Encoding]::ASCII.GetBytes('CD001'), 0, $i, $v + 1, 5); $i[$v + 6] = 1
  for ($n = 8; $n -lt 72; $n++) { $i[$v + $n] = 32 }; [Array]::Copy([Text.Encoding]::ASCII.GetBytes('MYDMTEST'), 0, $i, $v + 40, 8)
  Both32 ($v + 80) 200; Both16 ($v + 120) 1; Both16 ($v + 124) 1; Both16 ($v + 128) 2048; Both32 ($v + 132) 10; $i[$v + 140] = 18; $i[$v + 151] = 19
  Folder ($v + 156) 0; for ($n = 190; $n -lt 813; $n++) { $i[$v + $n] = 32 }; for ($n = 813; $n -lt 881; $n++) { $i[$v + $n] = 48 }; $i[$v + 881] = 1
  $t = 17 * 2048; $i[$t] = 255; [Array]::Copy([Text.Encoding]::ASCII.GetBytes('CD001'), 0, $i, $t + 1, 5); $i[$t + 6] = 1
  foreach ($p in 18, 19) { $i[$p * 2048] = 1; $i[$p * 2048 + 6] = 1 }; $i[18 * 2048 + 2] = 20; $i[19 * 2048 + 5] = 20
  Folder (20 * 2048) 0; Folder (20 * 2048 + 34) 1
  [IO.File]::WriteAllBytes($path, $i)
}
function Get-Drive($id) { @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like 'SCSI\*' -and (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_HardwareIds).Data -contains $id }).InstanceId }
switch ($Do) {
  'prepare' {
    # Valid since last year: the test sets the clock back for one of the packages.
    $c = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=MyDM driver test' -NotBefore (Get-Date).AddDays(-300) -CertStoreLocation Cert:\LocalMachine\My
    Export-Certificate -Cert $c -FilePath "$w\t.cer" | Out-Null
    foreach ($s in 'Root', 'TrustedPublisher') { Import-Certificate -FilePath "$w\t.cer" -CertStoreLocation "Cert:\LocalMachine\$s" | Out-Null }
    New-Package $c 'mydmta' '0.5.0.0' '01/02/2022' $disk
    New-Package $c 'mydmta' '1.0.0.0' '01/02/2023' $disk
    New-Package $c 'mydmta' '2.0.0.0' '01/02/2024' $disk
    New-Package $c 'mydmta' '3.0.0.0' '01/02/2025' $disk
    New-Package $c 'mydmtx' '1.0.0.0' '01/02/2024' $disk 'extension'
    New-Package $c 'mydmtb' '0.9.0.0' '01/02/2023' $dvd
    New-Package $c 'mydmtb' '1.0.0.0' '01/02/2024' $dvd
    New-Package $c 'mydmtc' '1.0.0.0' '01/02/2024' 'MyDMTest\Never'
    New-Package $c 'mydmts' '1.0.0.0' '01/02/2024' 'MyDMTest\System' 'system'
    New-Iso "$w\B.iso"
    [IO.File]::WriteAllText("$w\new.txt", "create vdisk file=$w\A.vhd maximum=16 type=fixed`r`nattach vdisk", [Text.Encoding]::ASCII)
    'ready'
  }
  'add' { & pnputil.exe /add-driver "$w\$Name-$Ver\$Name.inf" /install; exit 0 }
  'plug' {
    if ($Name -eq 'A') { diskpart.exe /s "$w\new.txt" | Out-Null; $id = $disk } else { Mount-DiskImage -ImagePath "$w\B.iso" | Out-Null; $id = $dvd }
    for ($n = 0; $n -lt 20 -and -not ($d = Get-Drive $id); $n++) { Start-Sleep 1 }
    "plugged $d"
  }
  'unplug' {
    Dismount-DiskImage -ImagePath "$w\$(if ($Name -eq 'A') { 'A.vhd' } else { 'B.iso' })" | Out-Null; Start-Sleep 3
    $id = if ($Name -eq 'A') { $disk } else { $dvd }; "left: $(Get-Drive $id)"
  }
  'driver' { (Get-PnpDeviceProperty -InstanceId (Get-Drive $(if ($Name -eq 'A') { $disk } else { $dvd })) -KeyName DEVPKEY_Device_DriverInfPath).Data }
  'records' { ConvertTo-Json -Compress @(Get-PnpDevice | ForEach-Object { $_.InstanceId }) }
  'list' {
    ConvertTo-Json -Compress @(Get-WindowsDriver -Online | ForEach-Object {
        @{ inf = $_.Driver; name = [IO.Path]::GetFileName($_.OriginalFileName); version = $_.Version; provider = $_.ProviderName; boot = [bool]$_.BootCritical } })
  }
  default { throw 'prepare, add, plug, unplug, driver, records or list' }
}
