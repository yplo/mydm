#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only, run in a Debian container by lab-win-origin-test.py: an unsigned MSI that installs
# /out/tool.exe as C:\Program Files\MyDMOriginLab\origin-tool.exe and /out/outside.exe
# as C:\ProgramData\MyDMOriginTools\outside.exe. Output: /out/origin-tool.msi.
set -eu
apt-get update -qq >/dev/null && apt-get install -y -qq wixl msitools >/dev/null 2>&1
w=$(mktemp -d); cd "$w"; cp /out/tool.exe origin-tool.exe; cp /out/outside.exe .
cat > app.wxs <<WXS
<?xml version="1.0" encoding="utf-8"?>
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
  <Product Id="*" Name="MyDM Origin Lab" Language="1033" Version="1.0.0" Manufacturer="MyDM lab"
           UpgradeCode="0D5C7B1E-93A4-4F27-8E56-2B7F1C9A6D30">
    <Package InstallerVersion="500" Compressed="yes" InstallScope="perMachine" />
    <Media Id="1" Cabinet="app.cab" EmbedCab="yes" />
    <Directory Id="TARGETDIR" Name="SourceDir">
      <Directory Id="ProgramFiles64Folder">
        <Directory Id="INSTALLDIR" Name="MyDMOriginLab">
          <Component Id="Tool" Guid="6E2F9A14-58C3-4B7D-A1E0-9C4D3B8F7521" Win64="yes">
            <File Id="Tool" Name="origin-tool.exe" Source="origin-tool.exe" KeyPath="yes" />
          </Component>
        </Directory>
      </Directory>
      <Directory Id="CommonAppDataFolder">
        <Directory Id="TOOLSDIR" Name="MyDMOriginTools">
          <Component Id="Outside" Guid="B1C0E7D2-4A35-4F68-9D17-3E5A8C2F6B94" Win64="yes">
            <File Id="Outside" Name="outside.exe" Source="outside.exe" KeyPath="yes" />
          </Component>
        </Directory>
      </Directory>
    </Directory>
    <Feature Id="Main" Level="1"><ComponentRef Id="Tool" /><ComponentRef Id="Outside" /></Feature>
  </Product>
</Wix>
WXS
wixl -a x64 -o app.msi app.wxs
cp app.msi /out/origin-tool.msi
