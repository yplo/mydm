# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# MyDM enrollment bootstrap for Windows. Served at /mdm/install.ps1 (current release) and
# /mdm/v1/install.ps1 (pinned). The console's one-liner downloads it,
# checks its SHA-256, then runs it with -From, -Server, -Token and optional -CaSha256.
# Detects edition, build and architecture, downloads the agent MSI whose SHA-256
# this script carries, checks it and its Authenticode signature, installs it, then enrolls.
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [Parameter(Mandatory = $true)][string]$Token,
    [string]$CaSha256 = '',
    [string]$From = '',
    [switch]$Reenroll
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# Filled in by the server from the current agent releases: '<package>-<arch>' = '<sha256>'.
# A new release changes this line, so an old copied one-liner fails its hash check.
$Packages = @{}

if (-not $From) { $From = $Server }
$logDir = Join-Path $env:ProgramData 'MyDM'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir 'enroll.log'
function Log([string]$m) { Write-Host "mydm: $m"; Add-Content -Path $log -Value "$((Get-Date).ToUniversalTime().ToString('s'))Z $m" }

# Windows 7 SP1 ships PowerShell 2.0; the script (and the agent) need Windows PowerShell 5.1 from
# WMF 5.1 there, which brings Get-CimInstance, Get-FileHash and Invoke-WebRequest.
if ($PSVersionTable.PSVersion.Major -lt 3) {
    throw 'mydm: Windows PowerShell 5.1 is required (on Windows 7 and 8.1 install WMF 5.1 and .NET Framework 4.5.2 or later first)'
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'mydm: run this in an elevated PowerShell (Run as administrator)'
}

$os = Get-CimInstance Win32_OperatingSystem
# A 32-bit PowerShell on 64-bit Windows sees x86 here; the OS's own architecture is in
# PROCESSOR_ARCHITEW6432 then.
$osArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
$arch = switch ($osArch) {
    'AMD64' { 'x86_64' }
    'ARM64' { 'aarch64' }
    'x86' { 'i686' }
    default { throw "mydm: unsupported architecture $osArch (supported: AMD64, ARM64, x86)" }
}
# Windows 7 SP1, 8 and 8.1 (builds 7601 to 9600) get the agent built for them (msi-win7_<arch>):
# the normal agent needs Windows 10. Windows 10 before 1809 is not supported.
$build = [int]$os.BuildNumber
$legacy = $build -ge 7601 -and $build -lt 10240
if ($legacy -and $arch -eq 'aarch64') { throw "mydm: unsupported Windows build $build on ARM64" }
if (-not $legacy -and $build -lt 17763) { throw "mydm: Windows 10 1809 or later, or Windows 7 SP1 to 8.1, is required (found build $build)" }
$tpm = $null -ne (Get-CimInstance -Namespace root/cimv2/Security/MicrosoftTpm -ClassName Win32_Tpm -ErrorAction SilentlyContinue)
Log "$($os.Caption) build $($os.BuildNumber) ($arch, TPM: $tpm, PowerShell $($PSVersionTable.PSVersion))"

$key = if ($legacy) { "msi-win7_$arch" } else { "msi-$arch" }
$sha = $Packages[$key]
if (-not $sha) { throw "mydm: this server has no agent package for $key yet (upload one under Apps, Agent releases)" }

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$msi = Join-Path $env:TEMP 'mydm-agent.msi'
Invoke-WebRequest -UseBasicParsing -Uri "$From/mdm/agent/$sha" -OutFile $msi
$got = (Get-FileHash $msi -Algorithm SHA256).Hash.ToLowerInvariant()
if ($got -ne $sha) {
    Remove-Item $msi -Force -ErrorAction SilentlyContinue
    throw "mydm: agent package hash mismatch (got $got, expected $sha); not installing"
}
$sig = Get-AuthenticodeSignature $msi
if ($sig.Status -ne 'Valid') {
    # Windows 7 checks SHA-256 signatures only with the SHA-2 code signing update.
    $hint = if ($legacy) { ' (on Windows 7 install KB4474419, SHA-2 code signing support, and restart)' } else { '' }
    throw "mydm: agent MSI signature is not valid ($($sig.Status))$hint"
}
Log "agent package $key verified ($sha, signed by $($sig.SignerCertificate.Subject))"

$p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList @('/i', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$logDir\agent-install.log`"")
if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { throw "mydm: agent install failed (msiexec exit $($p.ExitCode), see $logDir\agent-install.log)" }
Remove-Item $msi -Force -ErrorAction SilentlyContinue

$agent = Join-Path $env:ProgramFiles 'MyDM\mydm-agent.exe'
$enrollArgs = @('enroll', '--server', $Server, '--token', $Token,
    '--detected', "os=windows;edition=$($os.Caption);version=$($os.BuildNumber);arch=$arch;package=msi")
if ($CaSha256) { $enrollArgs += @('--ca-sha256', $CaSha256) }
if ($Reenroll) { $enrollArgs += '--reenroll' }
& $agent @enrollArgs
if ($LASTEXITCODE -ne 0) { throw "mydm: enrollment failed (exit $LASTEXITCODE, see $log)" }
Log 'enrolled'
