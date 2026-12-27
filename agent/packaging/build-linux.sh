#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Build the Linux agent packages inside a rust:1-bookworm container (see build.sh), for every
# architecture in ARCHES (default: x86_64 aarch64 i686), cross-compiled from an x86_64 host:
#   dist/mydm-agent-<version>-linux-<arch>       static (musl) binary
#   dist/mydm-tray-<version>-linux-<arch>        static tray binary
#   dist/mydm-agent-<version>-linux-<arch>.deb   Debian, Ubuntu: the agent only
#   dist/mydm-agent-<version>-linux-<arch>.rpm   RHEL family, Fedora, SUSE: the agent only
#   dist/mydm-agent-desktop-<version>-linux-<arch>.deb and .rpm
#                                                desktop add-on: tray, status window, autostart, mydm-sync
#   dist/mydm-agent-<gnome|kde|xfce>-<version>-linux-<arch>.deb and .rpm
#                                                the same windows as an app of that desktop
#                                                (build-linux-apps.sh; x86_64 and aarch64)
# File names carry the platform and the same <arch> word for every kind (schema/agents/variants.json);
# inside the packages Debian's and rpm's own names for the architecture stay.
# Headless machines install only mydm-agent; /mdm/install.sh adds mydm-agent-desktop where it
# finds a graphical desktop. One static binary goes into every package, so it runs on any glibc or
# musl distribution.
# Names (AGENTS.md "Names on devices"): packages, binaries and the systemd unit are mydm-*.
# ARCH (one architecture) is still accepted for older callers.
set -eu
SRC=${SRC:-/src}
OUT=${OUT:-$SRC/agent/dist}
ARCHES=$(echo "${ARCHES:-${ARCH:-x86_64 aarch64 i686}}" | tr , " ")
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-/target}
# Ship binaries without symbols: several MB smaller per binary (MSVC keeps them in a .pdb).
export CARGO_PROFILE_RELEASE_STRIP=${CARGO_PROFILE_RELEASE_STRIP:-symbols}
HOST=$(uname -m)

# C compilers for ring and SQLite (mydm-sync's local store) and linkers: musl-gcc for the host,
# Debian's GNU cross compilers for the others (Rust brings its own musl crt and libc). C that
# calls libc (SQLite) must see musl's headers, not glibc's: glibc's redirect open, stat and the
# like to open64, stat64…, which musl doesn't have (and on i686 lay out struct stat
# differently), so the cross compilers get the target's musl-dev (Debian multiarch) and its
# specs file through a small wrapper, musl_cc below.
musl_lib() { case "$1" in i686) echo i386-linux-musl ;; *) echo "$1-linux-musl" ;; esac; }
deb_arch() { case "$1" in x86_64) echo amd64 ;; aarch64) echo arm64 ;; i686) echo i386 ;; esac; }
need=""
command -v rpmbuild >/dev/null || need="$need rpm"
for a in $ARCHES; do
  if [ "$a" = "$HOST" ]; then command -v musl-gcc >/dev/null || need="$need musl-tools"
  else
    command -v "$a-linux-gnu-gcc" >/dev/null || need="$need gcc-$(echo "$a" | tr _ -)-linux-gnu"
    if [ ! -f "/usr/lib/$(musl_lib "$a")/musl-gcc.specs" ]; then
      dpkg --add-architecture "$(deb_arch "$a")"
      need="$need musl-dev:$(deb_arch "$a")"
    fi
  fi
done
if [ -n "$need" ]; then
  apt-get update -qq && apt-get install -y -qq $need >/dev/null
fi
# The cross C compiler for a musl target: GNU gcc with musl's headers.
musl_cc() {
  w="/usr/local/bin/$1-linux-musl-cc"
  printf '#!/bin/sh\nexec %s-linux-gnu-gcc -specs /usr/lib/%s/musl-gcc.specs "$@"\n' "$1" "$(musl_lib "$1")" > "$w"
  chmod 755 "$w"
  echo "$w"
}

cd "$SRC/server"
# MDM_AGENT_VERSION (lab builds) sets the package and agent version instead of Cargo.toml's.
VERSION=${MDM_AGENT_VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)}
mkdir -p "$OUT"
# Licence texts and NOTICE go into every package: NOTICE's GPL-3.0 section 7(b) terms ask for it
# in every copy in object code form.
LEGAL="LICENSE LICENSE.GPL-3.0 NOTICE"

# The tray (StatusNotifierItem, pure Rust, no GTK) starts in every graphical session through XDG
# autostart; on a server without a desktop nothing reads the autostart file.
AUTOSTART=$(mktemp)
cat > "$AUTOSTART" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=MyDM
Comment=Device management status
Exec=/usr/bin/mydm-tray
Icon=preferences-system
Terminal=false
NoDisplay=true
X-GNOME-Autostart-enabled=true
X-GNOME-Autostart-Delay=5
DESKTOP
# "MyDM" in the applications menu: the device status dialog. It is also the way in on desktops with
# no tray area (GNOME without the AppIndicator extension).
APPENTRY=$(mktemp)
cat > "$APPENTRY" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=MyDM
GenericName=Device management
Comment=This device's management status, settings and app store
Exec=/usr/bin/mydm-tray --details
Icon=mydm
Terminal=false
StartupWMClass=io.github.yplo.mydm.Status
Categories=Settings;System;
Keywords=MDM;device;policy;compliance;apps;
DESKTOP
# "MyDM App Store" in the applications menu. The agent hides it where the policy turns the store off
# (agent/mdm-agent/src/store_launcher.rs), by this file name.
STOREENTRY=$(mktemp)
cat > "$STOREENTRY" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=MyDM App Store
GenericName=App store
Comment=Install the apps your organization offers
Exec=/usr/bin/mydm-tray --store
Icon=mydm
Terminal=false
StartupNotify=false
StartupWMClass=io.github.yplo.mydm.Store
Categories=System;
Keywords=MDM;apps;software;install;store;
DESKTOP
# The icon as SVG, and as PNG for desktops without an SVG loader.
APPICON="$SRC/ui/assets/mydm"

build_arch() {
ARCH=$1
TARGET="$ARCH-unknown-linux-musl"
# DEBARCH: Debian's architecture; MULTIARCH: Debian's library triplet; RPMLIB: the rpm library dir.
case "$ARCH" in
  x86_64) DEBARCH=amd64; MULTIARCH=x86_64-linux-gnu; RPMLIB=/usr/lib64 ;;
  aarch64) DEBARCH=arm64; MULTIARCH=aarch64-linux-gnu; RPMLIB=/usr/lib64 ;;
  i686) DEBARCH=i386; MULTIARCH=i386-linux-gnu; RPMLIB=/usr/lib ;;
  *) echo "unsupported architecture $ARCH (x86_64, aarch64, i686)" >&2; exit 2 ;;
esac
rustup target add "$TARGET" >/dev/null
# The PAM module is loaded into the display manager's own (glibc) process, so it is built for
# glibc, not musl (user sign-in, PLAN.md "User sign-in on enrolled devices and kiosk hardening").
GNU="$ARCH-unknown-linux-gnu"
rustup target add "$GNU" >/dev/null
if [ "$ARCH" != "$HOST" ]; then
  for t in "$TARGET" "$GNU"; do
    T=$(echo "$t" | tr a-z- A-Z_)
    eval "export CARGO_TARGET_${T}_LINKER=$ARCH-linux-gnu-gcc"
    eval "export CC_$(echo "$t" | tr - _)=$ARCH-linux-gnu-gcc"
    eval "export AR_$(echo "$t" | tr - _)=$ARCH-linux-gnu-ar"
  done
  eval "export CC_$(echo "$TARGET" | tr - _)=$(musl_cc "$ARCH")"
fi
# The BPF LSM programs (agent/mdm-ebpf/build.sh writes agent/dist/mdm-ebpf.o): only on 64-bit
# kernels, where LSM programs run (docs/design/linux-enforcement-with-ebpf.md).
FEATURES=
EBPF_OBJECT=${MDM_EBPF_OBJECT:-$SRC/agent/dist/mdm-ebpf.o}
if [ -f "$EBPF_OBJECT" ] && [ "$ARCH" != i686 ]; then
  export MDM_EBPF_OBJECT="$EBPF_OBJECT"
  FEATURES="--features mdm-agent/ebpf"
fi
# shellcheck disable=SC2086
cargo build --release --locked -p mdm-agent -p mdm-tray -p mdm-user-sync --target "$TARGET" $FEATURES
cargo build --release --locked -p pam-mydm --target "$GNU"
PAM="$CARGO_TARGET_DIR/$GNU/release/libpam_mydm.so"
BIN="$CARGO_TARGET_DIR/$TARGET/release/mdm-agent"
TRAY="$CARGO_TARGET_DIR/$TARGET/release/mdm-tray"
SYNC="$CARGO_TARGET_DIR/$TARGET/release/mdm-sync"
cp "$BIN" "$OUT/mydm-agent-$VERSION-linux-$ARCH"
cp "$TRAY" "$OUT/mydm-tray-$VERSION-linux-$ARCH"

# ---- .deb: mydm-agent (headless) and mydm-agent-desktop (tray, menu entry, autostart) ----
D=$(mktemp -d)
install -D -m 0755 "$BIN" "$D/usr/bin/mydm-agent"
install -D -m 0644 "$PAM" "$D/usr/lib/$MULTIARCH/security/pam_mydm.so"
for f in $LEGAL; do install -D -m 0644 "$SRC/$f" "$D/usr/share/doc/mydm-agent/$f"; done
mkdir -p "$D/DEBIAN"
cat > "$D/DEBIAN/control" <<EOF
Package: mydm-agent
Version: $VERSION
Architecture: $DEBARCH
Maintainer: MyDM <mdm@localhost>
Section: admin
Priority: optional
Depends: systemd
Suggests: mydm-agent-desktop
Description: MyDM Device Management Agent
 Enrolls the device with a MyDM server, applies signed policies and runs signed commands.
 Headless: the tray and the status window for desktops are in mydm-agent-desktop.
EOF
cat > "$D/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = configure ] && [ -d /run/systemd/system ]; then
  /usr/bin/mydm-agent install-service
fi
EOF
cat > "$D/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
  /usr/bin/mydm-agent uninstall-service || true
fi
# pam_mydm.so goes with the package: take its lines (user sign-in, second factor) out of the PAM
# files first, or a sign-in screen would fail on the missing module.
if [ "$1" = remove ]; then
  for f in /etc/pam.d/*; do
    if grep -q '^# BEGIN MyDM ' "$f" 2>/dev/null; then
      sed -i '/^# BEGIN MyDM /,/^# END MyDM /d' "$f" || true
    fi
  done
fi
EOF
chmod 0755 "$D/DEBIAN/postinst" "$D/DEBIAN/prerm"
dpkg-deb --root-owner-group --build "$D" "$OUT/mydm-agent-$VERSION-linux-$ARCH.deb" >/dev/null
rm -rf "$D"

D=$(mktemp -d)
install -D -m 0755 "$TRAY" "$D/usr/bin/mydm-tray"
install -D -m 0755 "$SYNC" "$D/usr/bin/mydm-sync"
install -D -m 0644 "$AUTOSTART" "$D/etc/xdg/autostart/mydm-tray.desktop"
install -D -m 0644 "$APPENTRY" "$D/usr/share/applications/mydm-tray.desktop"
install -D -m 0644 "$STOREENTRY" "$D/usr/share/applications/mydm-store.desktop"
install -D -m 0644 "$APPICON.svg" "$D/usr/share/icons/hicolor/scalable/apps/mydm.svg"
for n in 48 128; do install -D -m 0644 "$APPICON-$n.png" "$D/usr/share/icons/hicolor/${n}x$n/apps/mydm.png"; done
for f in $LEGAL; do install -D -m 0644 "$SRC/$f" "$D/usr/share/doc/mydm-agent-desktop/$f"; done
mkdir -p "$D/DEBIAN"
cat > "$D/DEBIAN/control" <<EOF
Package: mydm-agent-desktop
Version: $VERSION
Architecture: $DEBARCH
Maintainer: MyDM <mdm@localhost>
Section: admin
Priority: optional
Depends: mydm-agent
Recommends: libnss3-tools, www-browser | gir1.2-webkit2-4.1, www-browser | python3-gi
Suggests: gnome-shell-extension-appindicator, zenity | kdialog
Description: MyDM Device Management Agent: Desktop Add-on
 The MyDM tray icon and the device status window (applications menu entry), started in every
 graphical session, and mydm-sync (settings sync, run as the person). Not needed on servers.
EOF
dpkg-deb --root-owner-group --build "$D" "$OUT/mydm-agent-desktop-$VERSION-linux-$ARCH.deb" >/dev/null
rm -rf "$D"

# ---- .rpm: mydm-agent and its subpackage mydm-agent-desktop ----
R=$(mktemp -d)
mkdir -p "$R/SOURCES" "$R/SPECS"
cp "$BIN" "$R/SOURCES/mydm-agent"
cp "$TRAY" "$R/SOURCES/mydm-tray"
cp "$SYNC" "$R/SOURCES/mydm-sync"
cp "$PAM" "$R/SOURCES/pam_mydm.so"
cp "$AUTOSTART" "$R/SOURCES/mydm-tray.desktop"
cp "$APPENTRY" "$R/SOURCES/mydm-tray-app.desktop"
cp "$STOREENTRY" "$R/SOURCES/mydm-store.desktop"
cp "$APPICON.svg" "$APPICON-48.png" "$APPICON-128.png" "$R/SOURCES/"
for f in $LEGAL; do cp "$SRC/$f" "$R/SOURCES/$f"; done
cat > "$R/SPECS/mydm-agent.spec" <<EOF
Name: mydm-agent
Version: $VERSION
Release: 1
Summary: MyDM Device Management Agent
License: LGPL-3.0-only
Requires: systemd
%description
Enrolls the device with a MyDM server, applies signed policies and runs signed commands.
Headless: the tray and the status window for desktops are in mydm-agent-desktop.
%package desktop
Summary: MyDM Device Management Agent: Desktop Add-on
Requires: mydm-agent
# Only on desktops that have them, so nothing else pulls in GUI packages.
Recommends: (gnome-shell-extension-appindicator if gnome-shell)
Recommends: (zenity if gnome-shell)
Recommends: (kdialog if plasma-workspace)
Recommends: nss-tools
%description desktop
The MyDM tray icon and the device status window (applications menu entry), started in every
graphical session. Not needed on servers.
%global debug_package %{nil}
%global __strip /bin/true
%install
install -D -m 0755 %{_sourcedir}/mydm-agent %{buildroot}/usr/bin/mydm-agent
install -D -m 0755 %{_sourcedir}/mydm-tray %{buildroot}/usr/bin/mydm-tray
install -D -m 0755 %{_sourcedir}/mydm-sync %{buildroot}/usr/bin/mydm-sync
install -D -m 0644 %{_sourcedir}/pam_mydm.so %{buildroot}$RPMLIB/security/pam_mydm.so
install -D -m 0644 %{_sourcedir}/mydm-tray.desktop %{buildroot}/etc/xdg/autostart/mydm-tray.desktop
install -D -m 0644 %{_sourcedir}/mydm-tray-app.desktop %{buildroot}/usr/share/applications/mydm-tray.desktop
install -D -m 0644 %{_sourcedir}/mydm-store.desktop %{buildroot}/usr/share/applications/mydm-store.desktop
install -D -m 0644 %{_sourcedir}/mydm.svg %{buildroot}/usr/share/icons/hicolor/scalable/apps/mydm.svg
install -D -m 0644 %{_sourcedir}/mydm-48.png %{buildroot}/usr/share/icons/hicolor/48x48/apps/mydm.png
install -D -m 0644 %{_sourcedir}/mydm-128.png %{buildroot}/usr/share/icons/hicolor/128x128/apps/mydm.png
for f in $LEGAL; do
  install -D -m 0644 %{_sourcedir}/\$f %{buildroot}/usr/share/licenses/mydm-agent/\$f
  install -D -m 0644 %{_sourcedir}/\$f %{buildroot}/usr/share/licenses/mydm-agent-desktop/\$f
done
%files
/usr/bin/mydm-agent
%license /usr/share/licenses/mydm-agent/LICENSE
%license /usr/share/licenses/mydm-agent/LICENSE.GPL-3.0
%license /usr/share/licenses/mydm-agent/NOTICE
$RPMLIB/security/pam_mydm.so
%files desktop
/usr/bin/mydm-tray
/usr/bin/mydm-sync
%license /usr/share/licenses/mydm-agent-desktop/LICENSE
%license /usr/share/licenses/mydm-agent-desktop/LICENSE.GPL-3.0
%license /usr/share/licenses/mydm-agent-desktop/NOTICE
%config(noreplace) /etc/xdg/autostart/mydm-tray.desktop
/usr/share/applications/mydm-tray.desktop
/usr/share/applications/mydm-store.desktop
/usr/share/icons/hicolor/scalable/apps/mydm.svg
/usr/share/icons/hicolor/48x48/apps/mydm.png
/usr/share/icons/hicolor/128x128/apps/mydm.png
%post
if [ -d /run/systemd/system ]; then /usr/bin/mydm-agent install-service; fi
%preun
if [ "\$1" = 0 ] && [ -d /run/systemd/system ]; then /usr/bin/mydm-agent uninstall-service || true; fi
if [ "\$1" = 0 ]; then
  for f in /etc/pam.d/*; do
    if grep -q '^# BEGIN MyDM ' "\$f" 2>/dev/null; then sed -i '/^# BEGIN MyDM /,/^# END MyDM /d' "\$f" || true; fi
  done
fi
EOF
# No BuildArch in the spec: rpmbuild refuses a foreign BuildArch ("No compatible architectures
# found"), while --target <arch>-linux packages the cross-built binaries for that architecture.
rpmbuild --quiet --define "_topdir $R" --target "$ARCH-linux" -bb "$R/SPECS/mydm-agent.spec"
for p in mydm-agent mydm-agent-desktop; do
  cp "$R"/RPMS/*/"$p-$VERSION-1."*.rpm "$OUT/$p-$VERSION-linux-$ARCH.rpm"
done
rm -rf "$R"

}

for a in $ARCHES; do build_arch "$a"; done
# The App Store and the MyDM window as an app of each desktop; DESKTOP_APPS=0 leaves them out (a
# release can't: `index-make --complete` asks for every file of variants.json).
if [ "${DESKTOP_APPS:-1}" != 0 ]; then
  for a in $ARCHES; do
    if [ "$a" != i686 ]; then
      ARCH=$a VERSION=$VERSION SRC=$SRC OUT=$OUT sh "$SRC/agent/packaging/build-linux-apps.sh"
    fi
  done
fi
rm -f "$AUTOSTART" "$APPENTRY"
ls -l "$OUT"
