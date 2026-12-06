#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Make the Alpine test repositories with the real tools (abuild-sign, apk-tools 3), in an Alpine
# container, from the repository root:
#
#   MSYS_NO_PATHCONV=1 podman run --rm -v "$PWD/server/crates/mdm-feeds/tests/fixtures/alpine:/w" \
#     docker.io/library/alpine:3.23 sh /w/make_fixture.sh
#
# (on this PC the path inside the Podman machine is /mnt/d/Development/<checkout>/…).
#
# Writes, with a throwaway key whose private half is thrown away (only key.rsa.pub is kept):
#   v2/x86_64/APKINDEX.tar.gz  signed v2 index (abuild-sign) of hello and hi-v2
#   v2/x86_64/hello-1.0-r0.apk   v2 package (noarch), signed
#   v2/x86_64/hi-2.0-r1.apk      v2 package (x86_64), signed
#   v3/x86_64/packages.adb       signed v3 index (apk mkndx) of hi (v3) and hello (v2)
#   v3/x86_64/packages-unsigned.adb  the same, unsigned
#   v3/x86_64/hi-2.0-r1.apk      v3 package (apk mkpkg), signed
#   v3/x86_64/hello-1.0-r0.apk   the v2 package again
#   other.rsa.pub                an unrelated key (for "not signed by a configured key")
set -eu
apk add --no-cache abuild openssl >/dev/null
W=/w
T=$(mktemp -d)
cd "$T"
openssl genrsa -out "$T/mydm-test.rsa" 2048 2>/dev/null
openssl rsa -in "$T/mydm-test.rsa" -pubout -out "$T/mydm-test.rsa.pub" 2>/dev/null
openssl genrsa 2048 2>/dev/null | openssl rsa -pubout -out "$W/other.rsa.pub" 2>/dev/null
cp "$T/mydm-test.rsa.pub" "$W/key.rsa.pub"
mkdir -p "$T/keys" && cp "$T/mydm-test.rsa.pub" "$T/keys/"

# A v2 package the way abuild makes one: data member with its SHA-256 in .PKGINFO, control
# member, signature prepended by abuild-sign.
v2pkg() { # name version arch file-content
  d="$T/$1-v2"; rm -rf "$d"; mkdir -p "$d/data/usr/share/$1" "$d/ctl"
  printf '%s\n' "$4" > "$d/data/usr/share/$1/$1.txt"
  (cd "$d/data" && tar --format=posix -c usr | abuild-tar --hash | gzip -9n > "$d/data.tar.gz")
  h=$(sha256sum "$d/data.tar.gz" | cut -d' ' -f1)
  cat > "$d/ctl/.PKGINFO" <<EOF
pkgname = $1
pkgver = $2
pkgdesc = MyDM test package $1
url = https://example.invalid/$1
builddate = 1764633600
packager = MyDM tests
size = 4096
arch = $3
origin = $1
license = MIT
datahash = $h
EOF
  (cd "$d/ctl" && tar --format=posix -c .PKGINFO | abuild-tar --cut | gzip -9n > "$d/control.tar.gz")
  abuild-sign -q -k "$T/mydm-test.rsa" "$d/control.tar.gz"
  cat "$d/control.tar.gz" "$d/data.tar.gz" > "$5"
}

rm -rf "$W/v2" "$W/v3"
mkdir -p "$W/v2/x86_64" "$W/v3/x86_64"
v2pkg hello 1.0-r0 noarch "hello from v2" "$W/v2/x86_64/hello-1.0-r0.apk"
v2pkg hi 2.0-r1 x86_64 "hi from v2" "$W/v2/x86_64/hi-2.0-r1.apk"
(cd "$W/v2/x86_64" && apk index --keys-dir "$T/keys" -d "MyDM test v2" -o APKINDEX.tar.gz *.apk \
  && abuild-sign -q -k "$T/mydm-test.rsa" APKINDEX.tar.gz)

# A v3 package and index with apk-tools 3.
mkdir -p "$T/hi3/usr/share/hi" "$T/hi3/usr/bin"
printf 'hi from v3\n' > "$T/hi3/usr/share/hi/hi.txt"
printf 'second file\n' > "$T/hi3/usr/share/hi/two.txt"
ln -s ../share/hi/hi.txt "$T/hi3/usr/bin/hi"
apk mkpkg --sign-key "$T/mydm-test.rsa" -I name:hi -I version:2.0-r1 -I arch:x86_64 \
  -I "description:MyDM test package hi" -I license:MIT -I url:https://example.invalid/hi \
  -I build-time:1764633600 -F "$T/hi3" -o "$W/v3/x86_64/hi-2.0-r1.apk"
cp "$W/v2/x86_64/hello-1.0-r0.apk" "$W/v3/x86_64/"
(cd "$W/v3/x86_64" \
  && apk mkndx --keys-dir "$T/keys" -d "MyDM test v3" -o packages-unsigned.adb hi-2.0-r1.apk hello-1.0-r0.apk \
  && apk mkndx --keys-dir "$T/keys" --sign-key "$T/mydm-test.rsa" -d "MyDM test v3" -o packages.adb hi-2.0-r1.apk hello-1.0-r0.apk)
# What apk-tools itself reads from them, for the tests' expectations.
apk adbdump "$W/v3/x86_64/packages.adb" > "$W/v3/x86_64/packages.adb.txt"
apk adbdump "$W/v3/x86_64/hi-2.0-r1.apk" > "$W/v3/x86_64/hi-2.0-r1.apk.txt"
tar -xzOf "$W/v2/x86_64/APKINDEX.tar.gz" APKINDEX > "$W/v2/x86_64/APKINDEX.txt"
rm -rf "$T"
ls -lR "$W"
