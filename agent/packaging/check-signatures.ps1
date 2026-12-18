# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Checks the Authenticode signatures of agent MSIs and of the programs inside them, the way the
# Windows install script and Windows itself see them (docs/design/key-inventory-and-rotation.md,
# "Release signing"). Runs on Windows (CI job msi-signatures, or a lab VM):
#
#   powershell -ExecutionPolicy Bypass -File agent/packaging/check-signatures.ps1 -Path dist [-Require] [-Publisher 'CN=...']
#
# Each .msi under -Path is unpacked with an administrative install (msiexec /a: nothing is installed
# or registered) and every .exe and .dll in it is checked too. -Require fails unless every file is
# Valid and carries a timestamp (and, with -Publisher, that the MSI and our own programs are signed by
# a certificate whose subject contains that text; the App Store's Windows App SDK files keep
# Microsoft's signature); without it unsigned files are only reported. Exits 1 on a failure.
param(
    [Parameter(Mandatory = $true)][string[]]$Path,
    [switch]$Require,
    [string]$Publisher = ''
)
$ErrorActionPreference = 'Stop'
$failed = 0

function Test-File([string]$file, [string]$label, [bool]$ours) {
    $s = Get-AuthenticodeSignature -LiteralPath $file
    $who = if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { '-' }
    $when = if ($s.TimeStamperCertificate) { 'timestamped' } else { 'no timestamp' }
    $bad = @()
    if ($s.Status -ne 'Valid') { $bad += [string]$s.Status }
    if ($s.Status -ne 'NotSigned' -and -not $s.TimeStamperCertificate) { $bad += 'no timestamp' }
    if ($ours -and $Publisher -and $s.SignerCertificate -and $who -notlike "*$Publisher*") { $bad += "not signed by $Publisher" }
    if ($bad.Count -eq 0) {
        Write-Host "ok    $label ($who, $when)"
    } elseif ($Require -or $s.Status -ne 'NotSigned') {
        Write-Host "FAIL  $label ($($bad -join ', '); $who) $($s.StatusMessage)"
        $script:failed++
    } else {
        Write-Host "note  $label is not signed"
    }
}

$msis = foreach ($p in $Path) { Get-ChildItem -LiteralPath $p -Recurse -File -Filter *.msi }
if (-not $msis) { Write-Host "FAIL  no .msi under $($Path -join ', ')"; exit 1 }
foreach ($msi in $msis) {
    Test-File $msi.FullName $msi.Name $true
    $dir = Join-Path ([IO.Path]::GetTempPath()) ('mydm-msi-' + [guid]::NewGuid().ToString('N'))
    try {
        $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList @('/a', "`"$($msi.FullName)`"", '/qn', "TARGETDIR=`"$dir`"")
        if ($p.ExitCode -ne 0) { Write-Host "FAIL  $($msi.Name): msiexec /a exit $($p.ExitCode)"; $failed++; continue }
        $inner = Get-ChildItem -LiteralPath $dir -Recurse -File | Where-Object { $_.Extension -in '.exe', '.dll' }
        if (-not $inner) { Write-Host "FAIL  $($msi.Name): no programs inside"; $failed++ }
        foreach ($f in $inner) {
            $ours = $f.Name -like 'mydm-*' -or $f.Name -eq 'MyDM.Store.exe'
            Test-File $f.FullName "$($msi.Name): $($f.FullName.Substring($dir.Length + 1))" $ours
        }
    } finally {
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
if ($failed) { Write-Host "$failed file(s) failed"; exit 1 }
Write-Host 'all signatures checked'
