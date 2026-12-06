#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Runs inside the container started by lab-test-packages.sh (a separate file, because wsl.exe
# expands $variables in its arguments before podman sees them).
set -eu
apt-get update -qq >/dev/null && apt-get install -y -qq wixl msitools rpm >/dev/null 2>&1
w=$(mktemp -d); cd "$w"
echo "MyDM lab test app $V" > readme.txt
cat > app.wxs <<WXS
<?xml version="1.0" encoding="utf-8"?>
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
  <Product Id="*" Name="MyDM Lab Test App" Language="1033" Version="$V" Manufacturer="MyDM lab"
           UpgradeCode="5B1E8C52-6F0A-4C6E-9D1B-7A3C2E4F6A81">
    <Package InstallerVersion="500" Compressed="yes" InstallScope="perMachine" />
    <MajorUpgrade DowngradeErrorMessage="newer installed" />
    <Media Id="1" Cabinet="app.cab" EmbedCab="yes" />
    <Directory Id="TARGETDIR" Name="SourceDir">
      <Directory Id="ProgramFiles64Folder">
        <Directory Id="INSTALLDIR" Name="MyDMLabApp">
          <Component Id="Readme" Guid="8C0A1F3E-2B4D-4E6F-8A1C-3D5E7F9B1C2D" Win64="yes">
            <File Id="Readme" Name="readme.txt" Source="readme.txt" KeyPath="yes" />
          </Component>
        </Directory>
      </Directory>
    </Directory>
    <Feature Id="Main" Level="1"><ComponentRef Id="Readme" /></Feature>
  </Product>
</Wix>
WXS
# wixl cannot write its database onto the Windows-mounted /out: build here, then copy.
wixl -a x64 -o app.msi app.wxs
msiinfo export app.msi Property | sed -n "s/^ProductCode\t//p" | tr -d "\r" > "/out/product-code-$V.txt"
cp app.msi "/out/mydm-lab-app-$V.msi"
mkdir -p deb/DEBIAN deb/usr/share/mydm-lab-app
cp readme.txt deb/usr/share/mydm-lab-app/
printf "Package: mydm-lab-app\nVersion: $V\nArchitecture: all\nMaintainer: MyDM lab <lab@invalid>\nDescription: MyDM lab test app\n" > deb/DEBIAN/control
dpkg-deb --build --root-owner-group deb "/out/mydm-lab-app_${V}_all.deb" >/dev/null
mkdir -p rpm/SPECS rpm/SOURCES
cp readme.txt rpm/SOURCES/
cat > rpm/SPECS/app.spec <<SPEC
Name: mydm-lab-app
Version: $V
Release: 1
Summary: MyDM lab test app
License: MIT
BuildArch: noarch
Source0: readme.txt
%description
MyDM lab test app.
%install
install -D -m 0644 %{SOURCE0} %{buildroot}/usr/share/mydm-lab-app/readme.txt
%files
/usr/share/mydm-lab-app/readme.txt
SPEC
rpmbuild --define "_topdir $w/rpm" -bb rpm/SPECS/app.spec >/dev/null 2>&1
cp rpm/RPMS/noarch/*.rpm /out/
ls -l /out
