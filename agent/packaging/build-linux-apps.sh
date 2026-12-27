#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Build the App Store and the MyDM window as an app of each desktop (ui/mdm-linux), for one
# architecture; build-linux.sh runs this in its container after the agent packages:
#   dist/mydm-agent-<gnome|kde|xfce>-<version>-linux-<arch>.deb and .rpm
# Use: ARCH=x86_64|aarch64 VERSION=… OUT=… sh build-linux-apps.sh
#
# They link the desktop's own GTK or Qt, so they are glibc programs, built against the oldest
# supported desktop (Debian 12: GTK 4.8, libadwaita 1.2, Qt 6.4), whose programs run on everything
# newer. Its development files are unpacked into a folder of their own for every architecture, the
# container's included: nothing foreign is installed or run.
# SUITE, MIRROR and KEYRING name another distribution release for a lab build.
set -eu
SRC=${SRC:-/src}
OUT=${OUT:-$SRC/agent/dist}
ARCH=${ARCH:?x86_64 or aarch64}
VERSION=${VERSION:?the agent version}
SUITE=${SUITE:-bookworm}
MIRROR=${MIRROR:-http://deb.debian.org/debian}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-/target}
# The version the apps show (mdm-ui-core reads it as the agent does).
export MDM_AGENT_VERSION=$VERSION
LEGAL="LICENSE LICENSE.GPL-3.0 NOTICE"
case "$ARCH" in
  x86_64) DEBARCH=amd64 ;;
  aarch64) DEBARCH=arm64 ;;
  *) echo "no desktop apps for $ARCH (x86_64, aarch64)" >&2; exit 2 ;;
esac
TRIPLET="$ARCH-linux-gnu"
TARGET="$ARCH-unknown-linux-gnu"

# Qt's moc and rcc run here, so they come from the container's own distribution (same Qt release).
need=""
command -v mmdebstrap >/dev/null || need="$need mmdebstrap"
[ -x /usr/lib/qt6/libexec/moc ] || need="$need qt6-base-dev-tools"
command -v pkg-config >/dev/null || need="$need pkg-config"
command -v rpmbuild >/dev/null || need="$need rpm"
command -v "$TRIPLET-g++" >/dev/null || need="$need g++-$(echo "$ARCH" | tr _ -)-linux-gnu"
if [ -n "$need" ]; then
  # shellcheck disable=SC2086
  apt-get update -qq && apt-get install -y -qq --no-install-recommends $need >/dev/null
fi
rustup target add "$TARGET" >/dev/null

ROOT="$CARGO_TARGET_DIR/desktop-root/$SUITE-$DEBARCH"
if [ ! -f "$ROOT/.complete" ]; then
  rm -rf "$ROOT"
  mkdir -p "$ROOT"
  mmdebstrap --quiet --variant=extract --architectures="$DEBARCH" ${KEYRING:+--keyring="$KEYRING"} \
    --components="${COMPONENTS:-main}" \
    --include=libc6-dev,libstdc++-12-dev,libgtk-4-dev,libadwaita-1-dev,qt6-base-dev,qt6-declarative-dev \
    "$SUITE" "$ROOT" "$MIRROR"
  # Only unpacked, so what an installation arranges is missing: /lib is /usr/lib, and links to a
  # full path must stay inside the folder.
  for l in lib lib64; do
    mkdir -p "$ROOT/usr/$l"
    if [ -d "$ROOT/$l" ] && [ ! -L "$ROOT/$l" ]; then
      cp -a "$ROOT/$l/." "$ROOT/usr/$l/"
      rm -rf "${ROOT:?}/$l"
    fi
    [ -L "$ROOT/$l" ] || ln -s "usr/$l" "$ROOT/$l"
  done
  find "$ROOT/usr/lib" "$ROOT/usr/lib64" -type l -lname '/*' | while read -r l; do
    ln -sfn "$ROOT$(readlink "$l")" "$l"
  done
  : > "$ROOT/.complete"
fi

T=$(echo "$TARGET" | tr a-z- A-Z_)
U=$(echo "$TARGET" | tr - _)
export "CARGO_TARGET_${T}_LINKER=$TRIPLET-gcc"
export "CARGO_TARGET_${T}_RUSTFLAGS=-Clink-arg=--sysroot=$ROOT -Clink-arg=-Wl,--as-needed"
export "CXX_$U=$TRIPLET-g++" "AR_$U=$TRIPLET-ar" "CXXFLAGS_$U=--sysroot=$ROOT"
export "CC_$U=$TRIPLET-gcc" "CFLAGS_$U=--sysroot=$ROOT"
export PKG_CONFIG_ALLOW_CROSS=1 PKG_CONFIG_SYSROOT_DIR="$ROOT"
export PKG_CONFIG_LIBDIR="$ROOT/usr/lib/$TRIPLET/pkgconfig:$ROOT/usr/share/pkgconfig"
cd "$SRC/ui/mdm-linux"
cargo build --release --locked --target "$TARGET" -p mdm-gnome
cargo build --release --locked --target "$TARGET" -p mdm-kde
cargo build --release --locked --target "$TARGET" -p mdm-xfce

# The newest glibc a program asks for, so a package manager refuses it where it can't run.
glibc() {
  "$TRIPLET-objdump" -T "$1" | grep -o 'GLIBC_2\.[0-9.]*' | sort -uV | tail -1 | cut -d_ -f2
}

# package <desktop> <its name> <deb depends> <rpm requires, one per line>
package() {
  NAME="mydm-agent-$1"
  BIN="$CARGO_TARGET_DIR/$TARGET/release/mydm-$1"
  LIBC=$(glibc "$BIN")
  SUMMARY="MyDM Device Management Agent: Apps for $2"
  TEXT="The MyDM App Store and the MyDM window (status, settings, settings sync) as $2 apps. Without
this package the tray shows both as a page."

  D=$(mktemp -d)
  chmod 0755 "$D"
  install -D -m 0755 "$BIN" "$D/usr/bin/mydm-$1"
  for f in $LEGAL; do install -D -m 0644 "$SRC/$f" "$D/usr/share/doc/$NAME/$f"; done
  mkdir -p "$D/DEBIAN"
  cat > "$D/DEBIAN/control" <<CONTROL
Package: $NAME
Version: $VERSION
Architecture: $DEBARCH
Maintainer: MyDM <mdm@localhost>
Section: admin
Priority: optional
Depends: mydm-agent-desktop, libc6 (>= $LIBC), $3
Description: $SUMMARY
$(echo "$TEXT" | sed 's/^/ /')
CONTROL
  dpkg-deb --root-owner-group --build "$D" "$OUT/$NAME-$VERSION-linux-$ARCH.deb" >/dev/null
  rm -rf "$D"

  R=$(mktemp -d)
  mkdir -p "$R/SOURCES" "$R/SPECS"
  cp "$BIN" "$R/SOURCES/"
  for f in $LEGAL; do cp "$SRC/$f" "$R/SOURCES/$f"; done
  # AutoReq is off: it would run the container's tools on another architecture's program. The
  # libraries are named by what they provide, which is the same on Fedora, RHEL and openSUSE.
  cat > "$R/SPECS/$NAME.spec" <<SPEC
Name: $NAME
Version: $VERSION
Release: 1
Summary: $SUMMARY
License: LGPL-3.0-only
AutoReqProv: no
Requires: mydm-agent-desktop
Requires: libc.so.6(GLIBC_$LIBC)(64bit)
$(echo "$4" | sed 's/^/Requires: /')
%description
$TEXT
%global debug_package %{nil}
%global __strip /bin/true
%install
install -D -m 0755 %{_sourcedir}/mydm-$1 %{buildroot}/usr/bin/mydm-$1
for f in $LEGAL; do install -D -m 0644 %{_sourcedir}/\$f %{buildroot}/usr/share/licenses/$NAME/\$f; done
%files
/usr/bin/mydm-$1
%license /usr/share/licenses/$NAME/LICENSE
%license /usr/share/licenses/$NAME/LICENSE.GPL-3.0
%license /usr/share/licenses/$NAME/NOTICE
SPEC
  rpmbuild --quiet --define "_topdir $R" --target "$ARCH-linux" -bb "$R/SPECS/$NAME.spec"
  cp "$R"/RPMS/*/"$NAME-$VERSION-1."*.rpm "$OUT/$NAME-$VERSION-linux-$ARCH.rpm"
  rm -rf "$R"
}

mkdir -p "$OUT"
# The GNOME app's icons are SVG files of the icon theme. GTK before 4.20 reads them with librsvg's
# image loader, which GTK's own package only recommends, and the agent installs without
# recommended packages. Rocky Linux 9 has the loader in librsvg2 itself, later releases apart.
package gnome GNOME "libgtk-4-1 (>= 4.8), libadwaita-1-0 (>= 1.2), librsvg2-common" \
"libgtk-4.so.1()(64bit)
libadwaita-1.so.0()(64bit)
(rsvg-pixbuf-loader or gdk-pixbuf-loader-rsvg or librsvg2 < 2.57 or gtk4 >= 4.20 or libgtk-4-1 >= 4.20)"
# Kirigami and Plasma's look are QML modules, found by name when the app runs. Debian and Ubuntu
# renamed some Qt libraries for 64-bit time and named them back later.
package kde "KDE Plasma" "libqt6core6 | libqt6core6t64, libqt6gui6 | libqt6gui6t64, libqt6widgets6 | libqt6widgets6t64, libqt6dbus6 | libqt6dbus6t64, libqt6qml6, qml6-module-qtquick-controls, qml6-module-qtquick-layouts, qml6-module-org-kde-kirigami, qml6-module-org-kde-desktop" \
"libQt6Core.so.6()(64bit)
libQt6Gui.so.6()(64bit)
libQt6Widgets.so.6()(64bit)
libQt6DBus.so.6()(64bit)
libQt6Qml.so.6()(64bit)
(kf6-kirigami or libKirigamiPlatform6)
(kf6-qqc2-desktop-style or kf6-qqc2-desktop-style-imports)"
package xfce Xfce "libgtk-4-1 (>= 4.8)" "libgtk-4.so.1()(64bit)"
