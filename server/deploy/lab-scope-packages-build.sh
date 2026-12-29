#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Runs in a Debian container for lab-win-scope-test.py: four versions of a tiny MSI that installs for
# one person unless ALLUSERS=1 is given, as DeckCraft's does. Output: /out/scope-<v>.msi and .txt (code).
set -eu
apt-get update -qq >/dev/null && apt-get install -y -qq wixl msitools >/dev/null 2>&1
w=$(mktemp -d); cd "$w"
for v in 1.0.0 2.0.0 3.0.0 4.0.0; do
echo "MyDM scope test $v" > readme.txt
cat > app.wxs <<WXS
<?xml version="1.0" encoding="utf-8"?>
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
  <Product Id="*" Name="MyDM Scope Test" Language="1033" Version="$v" Manufacturer="MyDM lab"
           UpgradeCode="7C2F9D63-8A1B-4D7F-AE2C-8B4D3F5A7B92">
    <Package InstallerVersion="500" Compressed="yes" />
    <MajorUpgrade DowngradeErrorMessage="newer installed" />
    <Media Id="1" Cabinet="app.cab" EmbedCab="yes" />
    <Property Id="ALLUSERS" Value="2" Secure="yes" />
    <Property Id="MSIINSTALLPERUSER" Value="1" Secure="yes" />
    <Directory Id="TARGETDIR" Name="SourceDir">
      <Directory Id="ProgramFiles64Folder">
        <Directory Id="INSTALLDIR" Name="MyDMScopeTest">
          <Component Id="Readme" Guid="9D1B2A4F-3C5E-4F70-9B2D-4E6F8A0C2D3E" Win64="yes">
            <File Id="Readme" Name="readme.txt" Source="readme.txt" KeyPath="yes" />
          </Component>
        </Directory>
      </Directory>
    </Directory>
    <Feature Id="Main" Level="1"><ComponentRef Id="Readme" /></Feature>
  </Product>
</Wix>
WXS
wixl -a x64 -o app.msi app.wxs
msiinfo export app.msi Property | sed -n "s/^ProductCode\t//p" | tr -d "\r" > "/out/scope-$v.txt"
cp app.msi "/out/scope-$v.msi"
done
ls -l /out
