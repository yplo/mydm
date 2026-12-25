# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Build the WinUI 3 App Store (C++/WinRT) and collect what it needs to run into one folder, which
# build-msi.sh installs as <agent dir>\store\ (STORE_DIR).
#   powershell -File ui/mdm-store/build.ps1 [-Platform x64|Win32|ARM64] [-Out <folder>]
# Needs Visual Studio 2022 (or its Build Tools) with the C++ desktop tools and a Windows 10 SDK.
param(
    [string]$Platform = "x64",
    [string]$Configuration = "Release",
    [string]$Out = ""
)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Out) { $Out = Join-Path $here "dist\$Platform" }
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
# The 64-bit MSBuild first: on some Windows builds .NET in a 32-bit process can't load the Windows App SDK's
# inline build task ("Could not load file or assembly '8192 bytes loaded from Microsoft.Build.Tasks.Core'").
$msb = foreach ($exe in "amd64\MSBuild.exe", "MSBuild.exe") {
    & $vswhere -latest -products * -requires Microsoft.Component.MSBuild -find "MSBuild\**\Bin\$exe"
}
$msb = $msb | Select-Object -First 1
if (-not $msb) { $msb = "${env:ProgramFiles}\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe" }
$proj = Join-Path $here "MyDM.Store.vcxproj"
& $msb $proj -t:restore -p:RestorePackagesConfig=true "-p:Platform=$Platform" -v:m -nologo
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& $msb $proj "-p:Configuration=$Configuration" "-p:Platform=$Platform" -m:4 -v:m -nologo
if ($LASTEXITCODE) { exit $LASTEXITCODE }
$bin = Join-Path $here "bin\$Platform\$Configuration"
if (Test-Path $Out) { Remove-Item -Recurse -Force $Out }
New-Item -ItemType Directory -Force $Out | Out-Null
# The Windows App SDK brings its own few words (tooltips, screen reader names) in about 85 languages.
# Only those MyDM is translated into are kept: the catalogs of ui/mdm-ui-core, by full tag (zh-CN) or
# by language (de keeps de-DE), and US English, which Windows falls back to for every other language.
$locales = @(Get-ChildItem (Join-Path $here "..\mdm-ui-core\locales\*.json") | ForEach-Object { $_.BaseName })
if (-not $locales) { throw "no translations in ui/mdm-ui-core/locales" }
function Test-Language([string]$tag) {
    $tag -eq "en-US" -or $locales -contains $tag -or $locales -contains ($tag -split "-")[0]
}
# Parts of the Windows App SDK this app never loads: widgets, installing MSIX packages and the shared
# runtime, restarting, push notifications, the web view and 3D scenes; and the two .pri files whose
# content the build has merged into resources.pri. Microsoft.UI.Xaml.Phone.dll has to stay: the MyDM
# window is empty without it. Using WebView2, SceneVisual or one of these APIs means taking its file
# off this list. After a change here or a new Windows App SDK run server/deploy/lab-win-msi-upgrade-test.py.
$unused = "Microsoft.Windows.Widgets.dll", "WindowsAppSdk.AppxDeploymentExtensions.Desktop.dll",
    "WindowsAppSdk.AppxDeploymentExtensions.Desktop-EventLog-Instrumentation.dll",
    "WindowsAppRuntime.DeploymentExtensions.OneCore.dll", "Microsoft.WindowsAppRuntime.Bootstrap.dll",
    "RestartAgent.exe", "PushNotificationsLongRunningTask.ProxyStub.dll", "WindowsAppRuntime.png",
    "Microsoft.Web.WebView2.Core.dll", "DwmSceneI.dll", "Microsoft.UI.Xaml.Controls.pri", "Microsoft.UI.pri"
# Everything the app loads at run time; not the linker's or debugger's files.
Get-ChildItem $bin -Recurse -File | Where-Object { $_.Extension -notin ".pdb", ".lib", ".exp", ".ilk", ".winmd" } | ForEach-Object {
    $rel = $_.FullName.Substring($bin.Length).TrimStart('\')
    if ($unused -contains $rel) { return }
    if ($_.Extension -eq ".mui" -and -not (Test-Language (Split-Path $rel -Parent))) { return }
    $dest = Join-Path $Out $rel
    New-Item -ItemType Directory -Force (Split-Path -Parent $dest) | Out-Null
    Copy-Item $_.FullName $dest
}
$mb = (Get-ChildItem $Out -Recurse | Measure-Object Length -Sum).Sum / 1MB
Write-Host ("App Store in {0} ({1:N0} MB)" -f $Out, $mb)
