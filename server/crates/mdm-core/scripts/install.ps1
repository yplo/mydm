# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# MyDM enrollment bootstrap for Windows. Served at /mdm/install.ps1 (current release) and
# /mdm/v1/install.ps1 (pinned). The console's one-liner downloads it into memory, checks the
# SHA-256 of those bytes and runs the same bytes as a script block with -From, -Server, -Token and
# optional -CaSha256: no file to swap between the check and the run, and no execution policy
# involved (it applies to script files only), so it also works where Group Policy sets AllSigned.
# The script still runs as a file (powershell -ExecutionPolicy Bypass -File install.ps1 ...).
# Detects edition, build and architecture, downloads the agent MSI whose SHA-256
# this script carries, checks it and its Authenticode signature, installs it, then enrolls. An MSI
# without any signature is refused unless the server allows it ($AllowUnsigned); one whose
# signature is not valid is always refused.
# The MSI and the token file live in a new folder only SYSTEM and Administrators can open, so
# nothing running unelevated as the same user can swap the MSI after its checks, and the token
# reaches the agent in that file, never on a command line.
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
# Filled in by the server from its setting "Allow an unsigned Windows agent" (off by default). The
# MSI's SHA-256 above is checked either way.
$AllowUnsigned = $false

if (-not $From) { $From = $Server }
$logDir = Join-Path $env:ProgramData 'MyDM'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir 'enroll.log'
function Log([string]$m) { Write-Host "mydm: $m"; Add-Content -Path $log -Value "$((Get-Date).ToUniversalTime().ToString('s'))Z $m" }

# A new folder only SYSTEM and Administrators can open, made with that ACL in one step (a random
# name under ProgramData; an existing path is refused).
function New-MyDMPrivateDir {
    $sec = New-Object Security.AccessControl.DirectorySecurity
    $sec.SetAccessRuleProtection($true, $false)
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $id = New-Object Security.Principal.SecurityIdentifier $sid
        $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    $sec.SetOwner((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
    $path = Join-Path $env:ProgramData ('MyDM-install-' + [guid]::NewGuid().ToString('N'))
    if (Test-Path -LiteralPath $path) { throw "mydm: $path exists already" }
    if ($PSVersionTable.PSEdition -eq 'Core') {
        [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]$path, $sec) | Out-Null
    } else {
        [IO.Directory]::CreateDirectory($path, $sec) | Out-Null
    }
    $path
}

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
$work = New-MyDMPrivateDir
try {
$msi = Join-Path $work 'mydm-agent.msi'
# A package the server is still downloading answers 503: keep asking for up to 15 minutes.
for ($try = 1; ; $try++) {
    try { Invoke-WebRequest -UseBasicParsing -Uri "$From/mdm/agent/$sha" -OutFile $msi; break }
    catch {
        $code = 0; if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
        if ($try -ge 45 -or ($code -ne 502 -and $code -ne 503 -and $code -ne 504)) { throw }
        Start-Sleep -Seconds 20
    }
}
$got = (Get-FileHash $msi -Algorithm SHA256).Hash.ToLowerInvariant()
if ($got -ne $sha) {
    throw "mydm: agent package hash mismatch (got $got, expected $sha); not installing"
}
$sig = Get-AuthenticodeSignature $msi
if ($sig.Status -eq 'Valid') {
    $signer = "signed by $($sig.SignerCertificate.Subject)"
} elseif ($sig.Status -eq 'NotSigned' -and $AllowUnsigned) {
    $signer = 'not signed'
    Log 'WARNING: the agent MSI has no Authenticode signature; installing it because this server allows that and its SHA-256 matches'
} elseif ($sig.Status -eq 'NotSigned') {
    throw "mydm: the agent MSI is not signed and this server does not allow that; not installing it. The file itself is the one the server named (its SHA-256 matches). An administrator can publish a signed agent package or, as Owner, turn on 'Allow an unsigned Windows agent' under Settings, Enrollment and check-in, and then generate a new command"
} else {
    # Windows 7 checks SHA-256 signatures only with the SHA-2 code signing update.
    $hint = if ($legacy) { ' (on Windows 7 install KB4474419, SHA-2 code signing support, and restart)' } else { '' }
    throw "mydm: agent MSI signature is not valid ($($sig.Status))$hint"
}
Log "agent package $key verified ($sha, $signer)"

$p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList @('/i', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$logDir\agent-install.log`"")
if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { throw "mydm: agent install failed (msiexec exit $($p.ExitCode), see $logDir\agent-install.log)" }

# A 32-bit PowerShell on 64-bit Windows sees "Program Files (x86)" in ProgramFiles; the 64-bit
# MSIs install into the 64-bit folder, named by ProgramW6432 there.
$pf = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
$agent = Join-Path $pf 'MyDM\mydm-agent.exe'
# The token goes to the agent in a file in the private folder (process lists, process-creation
# auditing and EDR logs see command lines); agents from before --token-file get the argument.
$enrollArgs = @('enroll', '--server', $Server)
if ((& $agent enroll --help | Out-String) -match '--token-file') {
    $tokenFile = Join-Path $work 'token'
    [IO.File]::WriteAllText($tokenFile, "$Token`n")
    $enrollArgs += @('--token-file', $tokenFile)
} else {
    $enrollArgs += @('--token', $Token)
}
$enrollArgs += @('--detected', "os=windows;edition=$($os.Caption);version=$($os.BuildNumber);arch=$arch;package=msi")
if ($CaSha256) { $enrollArgs += @('--ca-sha256', $CaSha256) }
if ($Reenroll) { $enrollArgs += '--reenroll' }
& $agent @enrollArgs
if ($LASTEXITCODE -ne 0) { throw "mydm: enrollment failed (exit $LASTEXITCODE, see $log)" }
Log 'enrolled'
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
