#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Build (and optionally Authenticode-sign) the Windows agent MSI inside a debian:bookworm-slim
# container with msitools' wixl and osslsigncode (see build.sh). No Windows tools involved.
#   EXE=<mdm-agent.exe as cargo builds it>  ARCH=x86_64|i686|aarch64 (default x86_64)
#   VARIANT=win7 for the Windows 7/8/8.1 build (*-win7-windows-msvc exes; x86_64 and i686 only):
#     named mydm-agent-<version>-win7-<arch>.msi, package key msi-win7_<arch> (the credential provider DLL goes in when built for win7)
#   SIGN_P12=<code-signing .p12>  SIGN_PASS_FILE=<file with its password>
#   SIGN_TIMESTAMP_URL=<RFC 3161 timestamp server> (release builds; e.g. http://timestamp.digicert.com)
#   STORE_DIR=<the App Store folder> (default: store/ next to the agent; built on Windows with
#   `powershell -File ui/mdm-store/build.ps1 -Platform x64|Win32|ARM64`, output ui/mdm-store/dist/<platform>)
# Output: dist/mydm-agent-<version>-<arch>.msi (signed when SIGN_P12 is set).
# cargo names the binaries mdm-agent.exe, mdm-tray.exe and mdm_credprov.dll; the MSI installs them
# as mydm-agent.exe, mydm-tray.exe and mydm-credprov.dll (AGENTS.md "Names on devices").
# wixl knows x86 and x64 only: the arm64 MSI is laid out as x64 (64-bit components in Program
# Files) and its summary Template is then set to Arm64, which is what Windows Installer checks.
set -eu
SRC=${SRC:-/src}
OUT=${OUT:-$SRC/agent/dist}
ARCH=${ARCH:-x86_64}
: "${EXE:?EXE must point at the agent exe (mdm-agent.exe)}"
case "$ARCH" in
  x86_64) WIXARCH=x64; WIN64=yes; PFDIR=ProgramFiles64Folder; MACHINE=8664 ;;
  aarch64) WIXARCH=x64; WIN64=yes; PFDIR=ProgramFiles64Folder; MACHINE=aa64 ;;
  i686) WIXARCH=x86; WIN64=no; PFDIR=ProgramFilesFolder; MACHINE=014c ;;
  *) echo "ARCH must be x86_64, i686 or aarch64" >&2; exit 2 ;;
esac
if ! command -v wixl >/dev/null || ! command -v osslsigncode >/dev/null || ! command -v msibuild >/dev/null; then
  apt-get update -qq && apt-get install -y -qq wixl msitools osslsigncode >/dev/null
fi
# PE machine type of an exe (COFF header after the "PE\0\0" at e_lfanew), as 4 hex digits.
pe_machine() {
  off=$(od -An -tu4 -j60 -N4 "$1" | tr -d ' ')
  od -An -tx1 -j$((off + 4)) -N2 "$1" | awk '{print $2 $1}'
}
VERSION=${MDM_AGENT_VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$SRC/server/Cargo.toml" | head -1)}
mkdir -p "$OUT"
case "${VARIANT:-}" in
  "") msi="$OUT/mydm-agent-$VERSION-$ARCH.msi" ;;
  win7)
    [ "$ARCH" != aarch64 ] || { echo "there is no Windows 7 for Arm64" >&2; exit 2; }
    msi="$OUT/mydm-agent-$VERSION-win7-$ARCH.msi" ;;
  *) echo "VARIANT must be empty or win7" >&2; exit 2 ;;
esac
rm -f "$msi" "$msi.unsigned"
# wixl resolves sources relative to the .wxs and refuses absolute paths: stage both together.
stage=$(mktemp -d)
cp "$EXE" "$stage/mydm-agent.exe"
cp "$SRC/agent/packaging/mdm-agent.wxs" "$stage/"
for f in LICENSE LICENSE.GPL-3.0 NOTICE; do cp "$SRC/$f" "$stage/$f.txt"; done
# The tray goes in when mdm-tray.exe (or mydm-tray.exe) sits next to the agent, or TRAY_EXE names it.
if [ -z "${TRAY_EXE:-}" ]; then
  TRAY_EXE=$(dirname "$EXE")/mydm-tray.exe
  [ -f "$TRAY_EXE" ] || TRAY_EXE=$(dirname "$EXE")/mdm-tray.exe
fi
tray=""
if [ -f "$TRAY_EXE" ]; then
  cp "$TRAY_EXE" "$stage/mydm-tray.exe"
  tray="-D Tray=mydm-tray.exe"
else
  echo "note: no mdm-tray.exe next to the agent; the MSI has no tray" >&2
  sed -i '/tray-begin/,/tray-end/d' "$stage/mdm-agent.wxs"
fi
# mydm-sync (settings sync) goes in when mdm-sync.exe (or mydm-sync.exe) sits next to the agent,
# or SYNC_EXE names it.
if [ -z "${SYNC_EXE:-}" ]; then
  SYNC_EXE=$(dirname "$EXE")/mydm-sync.exe
  [ -f "$SYNC_EXE" ] || SYNC_EXE=$(dirname "$EXE")/mdm-sync.exe
fi
sync=""
if [ -f "$SYNC_EXE" ]; then
  cp "$SYNC_EXE" "$stage/mydm-sync.exe"
  sync="-D Sync=mydm-sync.exe"
else
  echo "note: no mdm-sync.exe next to the agent; the MSI has no settings sync" >&2
  sed -i '/sync-begin/,/sync-end/d' "$stage/mdm-agent.wxs"
fi
# The Ask IT tile (credential provider DLL) goes in when mdm-credprov.dll sits next to the agent.
# (cargo names it mdm_credprov.dll; the MSI installs it as mydm-credprov.dll.)
if [ -z "${CREDPROV_DLL:-}" ]; then
  for c in mydm-credprov.dll mdm-credprov.dll mdm_credprov.dll; do
    CREDPROV_DLL=$(dirname "$EXE")/$c
    [ -f "$CREDPROV_DLL" ] && break
  done
fi
credprov=""
if [ -f "$CREDPROV_DLL" ]; then
  cp "$CREDPROV_DLL" "$stage/mydm-credprov.dll"
  credprov="-D CredProv=mydm-credprov.dll"
else
  echo "note: no mdm-credprov.dll next to the agent; the MSI has no Ask IT tile" >&2
  sed -i '/credprov-begin/,/credprov-end/d' "$stage/mdm-agent.wxs"
fi
# The WinUI 3 App Store goes in as <install dir>\store\ when its publish folder is there; without
# it the tray opens the web store instead (Linux and Windows before 10 1809 always do).
STORE_DIR=${STORE_DIR:-$(dirname "$EXE")/store}
store=""
if [ -f "$STORE_DIR/MyDM.Store.exe" ]; then
  cp -r "$STORE_DIR" "$stage/store"
  (cd "$stage" && find store -type f | sort | wixl-heat -p store/ --var var.StoreSrc \
    --directory-ref StoreDir --component-group Store --win64 > store.wxs)
  store="-D StoreSrc=store store.wxs"
else
  echo "note: no App Store app ($STORE_DIR); the tray opens the web store" >&2
  sed -i '/store-begin/,/store-end/d' "$stage/mdm-agent.wxs"
fi
# Release builds add an RFC 3161 timestamp (SIGN_TIMESTAMP_URL), so signatures stay valid after
# the signing certificate expires (docs/design/key-inventory-and-rotation.md, "Release signing").
ts=""
[ -n "${SIGN_TIMESTAMP_URL:-}" ] && ts="-ts $SIGN_TIMESTAMP_URL"
# Sign the binaries inside the MSI too (agent service, tray, sync, tile), not only the MSI itself.
if [ -n "${SIGN_P12:-}" ]; then
  bpass=""
  [ -n "${SIGN_PASS_FILE:-}" ] && bpass=$(cat "$SIGN_PASS_FILE")
  for exe in "$stage/mydm-agent.exe" "$stage/mydm-tray.exe" "$stage/mydm-sync.exe" "$stage/mydm-credprov.dll" "$stage/store/MyDM.Store.exe"; do
    [ -f "$exe" ] || continue
    osslsigncode sign -pkcs12 "$SIGN_P12" -pass "$bpass" -n "MyDM Agent" -h sha256 $ts -in "$exe" -out "$exe.signed"
    mv "$exe.signed" "$exe"
  done
fi
for exe in "$stage/mydm-agent.exe" "$stage/mydm-tray.exe" "$stage/mydm-sync.exe" "$stage/mydm-credprov.dll" "$stage/store/MyDM.Store.exe"; do
  [ -f "$exe" ] || continue
  got=$(pe_machine "$exe")
  [ "$got" = "$MACHINE" ] || { echo "$(basename "$exe") is built for PE machine $got, not $ARCH ($MACHINE)" >&2; exit 1; }
done
(cd "$stage" && wixl -a $WIXARCH -D Version="$VERSION" -D Exe=mydm-agent.exe -D Win64=$WIN64 \
  -D ProgramFilesDir=$PFDIR $tray $sync $credprov -o agent.msi mdm-agent.wxs $store)
# wixl leaves the File table's Version empty, so Windows Installer treated our exe and DLL as
# unversioned: on an upgrade it kept the installed (versioned) copy, then removing the old product
# deleted it, leaving the PC without an agent (Windows 7 lab VM, 5 Dec 2026). Give our binaries
# the release's file version, and remove the old product before files are costed (right after
# InstallInitialize, as WiX's Schedule="afterInstallInitialize" does).
fv=$(printf '%s' "$VERSION" | sed 's/[^0-9.].*//')
case "$fv" in *.*.*.*) ;; *.*.*) fv="$fv.0" ;; *.*) fv="$fv.0.0" ;; *) fv="$fv.0.0.0" ;; esac
for id in AgentExe TrayExe SyncExe CredProvDll; do
  msibuild "$stage/agent.msi" -q "UPDATE \`File\` SET \`Version\` = '$fv' WHERE \`File\` = '$id'"
done
init=$(msiinfo export "$stage/agent.msi" InstallExecuteSequence | awk -F'\t' '$1 == "InstallInitialize" { print $3 }')
msibuild "$stage/agent.msi" -q "UPDATE \`InstallExecuteSequence\` SET \`Sequence\` = $((init + 1)) WHERE \`Action\` = 'RemoveExistingProducts'"
got=$(msiinfo export "$stage/agent.msi" File | awk -F'\t' '$1 == "AgentExe" { print $5 }')
[ "$got" = "$fv" ] || { echo "the MSI's File table has version '$got' for mydm-agent.exe, not $fv" >&2; exit 1; }
echo "File version of mydm-agent.exe: $got"
# Shortcuts must name their program ("[#TrayExe]"). One that names a feature is advertised: its
# target is hidden and, without an Icon table entry, the Start menu shows a blank page for it.
bad=$(msiinfo export "$stage/agent.msi" Shortcut 2>/dev/null | awk -F'\t' 'NR > 3 && $5 !~ /^\[/ { print $1 }')
[ -z "$bad" ] || { echo "advertised shortcuts in the MSI (no icon in the Start menu): $bad" >&2; exit 1; }
msiinfo export "$stage/agent.msi" InstallExecuteSequence | awk -F'\t' '$1 == "RemoveExistingProducts" || $1 == "InstallInitialize" || $1 == "CostFinalize" { print $1 " " $3 }'
if [ "$ARCH" = aarch64 ]; then
  # Same subject and author as wixl wrote, a new package code, platform Arm64.
  msibuild "$stage/agent.msi" -s "MyDM Agent" "MyDM" "Arm64;1033" \
    "{$(tr a-f A-F < /proc/sys/kernel/random/uuid)}"
fi
msiinfo suminfo "$stage/agent.msi" | grep '^Template'
mv "$stage/agent.msi" "$msi.unsigned"
rm -rf "$stage"
if [ -n "${SIGN_P12:-}" ]; then
  pass=""
  [ -n "${SIGN_PASS_FILE:-}" ] && pass=$(cat "$SIGN_PASS_FILE")
  osslsigncode sign -pkcs12 "$SIGN_P12" -pass "$pass" -n "MyDM Agent" -h sha256 $ts \
    -in "$msi.unsigned" -out "$msi"
  rm -f "$msi.unsigned"
  osslsigncode verify -in "$msi" >/dev/null 2>&1 || echo "note: signature made; verification needs the signing CA trusted"
else
  mv "$msi.unsigned" "$msi"
  echo "warning: MSI is not signed; /mdm/install.ps1 refuses unsigned packages" >&2
fi
ls -l "$msi"
