#!/bin/sh
# Build (and optionally Authenticode-sign) the Windows agent MSI inside a debian:bookworm-slim
# container with msitools' wixl and osslsigncode (see build.sh). No Windows tools involved.
#   EXE=<mdm-agent.exe>  ARCH=x86_64|i686|aarch64 (default x86_64)
#   SIGN_P12=<code-signing .p12>  SIGN_PASS_FILE=<file with its password>
# Output: dist/mdm-agent-<version>-<arch>.msi (signed when SIGN_P12 is set).
# wixl knows x86 and x64 only: the arm64 MSI is laid out as x64 (64-bit components in Program
# Files) and its summary Template is then set to Arm64, which is what Windows Installer checks.
set -eu
SRC=${SRC:-/src}
OUT=${OUT:-$SRC/agent/dist}
ARCH=${ARCH:-x86_64}
: "${EXE:?EXE must point at mdm-agent.exe}"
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
msi="$OUT/mdm-agent-$VERSION-$ARCH.msi"
rm -f "$msi" "$msi.unsigned"
# wixl resolves sources relative to the .wxs and refuses absolute paths: stage both together.
stage=$(mktemp -d)
cp "$EXE" "$stage/mdm-agent.exe"
cp "$SRC/agent/packaging/mdm-agent.wxs" "$stage/"
# The tray goes in when mdm-tray.exe sits next to the agent (or TRAY_EXE names it).
TRAY_EXE=${TRAY_EXE:-$(dirname "$EXE")/mdm-tray.exe}
tray=""
if [ -f "$TRAY_EXE" ]; then
  cp "$TRAY_EXE" "$stage/mdm-tray.exe"
  tray="-D Tray=mdm-tray.exe"
else
  echo "note: no mdm-tray.exe next to the agent; the MSI has no tray" >&2
  sed -i '/tray-begin/,/tray-end/d' "$stage/mdm-agent.wxs"
fi
# The Ask IT tile (credential provider DLL) goes in when mdm-credprov.dll sits next to the agent.
# (cargo names it mdm_credprov.dll; the MSI installs it as mdm-credprov.dll.)
if [ -z "${CREDPROV_DLL:-}" ]; then
  CREDPROV_DLL=$(dirname "$EXE")/mdm-credprov.dll
  [ -f "$CREDPROV_DLL" ] || CREDPROV_DLL=$(dirname "$EXE")/mdm_credprov.dll
fi
credprov=""
if [ -f "$CREDPROV_DLL" ]; then
  cp "$CREDPROV_DLL" "$stage/mdm-credprov.dll"
  credprov="-D CredProv=mdm-credprov.dll"
else
  echo "note: no mdm-credprov.dll next to the agent; the MSI has no Ask IT tile" >&2
  sed -i '/credprov-begin/,/credprov-end/d' "$stage/mdm-agent.wxs"
fi
# Sign the binaries inside the MSI too (agent service, tray, tile), not only the MSI itself.
if [ -n "${SIGN_P12:-}" ]; then
  bpass=""
  [ -n "${SIGN_PASS_FILE:-}" ] && bpass=$(cat "$SIGN_PASS_FILE")
  for exe in "$stage/mdm-agent.exe" "$stage/mdm-tray.exe" "$stage/mdm-credprov.dll"; do
    [ -f "$exe" ] || continue
    osslsigncode sign -pkcs12 "$SIGN_P12" -pass "$bpass" -n "MyDM Agent" -h sha256 -in "$exe" -out "$exe.signed"
    mv "$exe.signed" "$exe"
  done
fi
for exe in "$stage/mdm-agent.exe" "$stage/mdm-tray.exe" "$stage/mdm-credprov.dll"; do
  [ -f "$exe" ] || continue
  got=$(pe_machine "$exe")
  [ "$got" = "$MACHINE" ] || { echo "$(basename "$exe") is built for PE machine $got, not $ARCH ($MACHINE)" >&2; exit 1; }
done
(cd "$stage" && wixl -a $WIXARCH -D Version="$VERSION" -D Exe=mdm-agent.exe -D Win64=$WIN64 \
  -D ProgramFilesDir=$PFDIR $tray $credprov -o agent.msi mdm-agent.wxs)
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
  osslsigncode sign -pkcs12 "$SIGN_P12" -pass "$pass" -n "MyDM Agent" -h sha256 \
    -in "$msi.unsigned" -out "$msi"
  rm -f "$msi.unsigned"
  osslsigncode verify -in "$msi" >/dev/null 2>&1 || echo "note: signature made; verification needs the signing CA trusted"
else
  mv "$msi.unsigned" "$msi"
  echo "warning: MSI is not signed; /mdm/install.ps1 refuses unsigned packages" >&2
fi
ls -l "$msi"
