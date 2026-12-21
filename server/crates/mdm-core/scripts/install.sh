#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# MyDM enrollment bootstrap for Linux and FreeBSD. Served at /mdm/install.sh (current release) and
# /mdm/v1/install.sh (pinned). The console's one-liner downloads it,
# checks its SHA-256, then runs:
#   printf '%s\n' <token> | sudo sh /tmp/mdm-install.sh --from http://<bootstrap> --server https://<server> [--ca-sha256 <hex>] --token-stdin
# The token comes on standard input (printf is a shell builtin), so it is in no process's argument
# list and not in sudo's log; --token <token> still works for older one-liners.
# Detects the distribution family, architecture and init system, downloads the
# agent package whose SHA-256 this script carries, checks it, installs it, then enrolls.
set -eu

# Filled in by the server from the current agent releases: "<package>-<arch>=<sha256> ...".
# A new release changes this line, so an old copied one-liner fails its hash check.
MDM_PACKAGES=""

SERVER="" TOKEN="" CA_SHA256="" FORCE_PKG="" FROM="" REENROLL="" DESKTOP=auto
while [ $# -gt 0 ]; do
  case "$1" in
    --server) SERVER="$2"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    --token-stdin) IFS= read -r TOKEN || [ -n "$TOKEN" ]; shift ;;   # first line of standard input
    --token-file) TOKEN="$(head -n 1 "$2")"; shift 2 ;;
    --ca-sha256) CA_SHA256="$2"; shift 2 ;;
    --from) FROM="$2"; shift 2 ;;          # where this script came from; packages come from there too
    --package) FORCE_PKG="$2"; shift 2 ;;  # deb | rpm | suse | static
    --reenroll) REENROLL=1; shift ;;       # replace an existing enrollment
    --desktop) DESKTOP="$2"; shift 2 ;;    # yes | no | auto: the desktop add-on (tray)
    *) echo "mydm: unknown option $1" >&2; exit 2 ;;
  esac
done
[ -n "$SERVER" ] && [ -n "$TOKEN" ] || { echo "mydm: --server and --token are required" >&2; exit 2; }
[ -n "$FROM" ] || FROM="$SERVER"
[ "$(id -u)" -eq 0 ] || { echo "mydm: run as root (sudo)" >&2; exit 1; }

mkdir -p /var/log/mydm
LOG=/var/log/mydm/enroll.log
log() { echo "mydm: $*"; echo "$(date -u +%FT%TZ) $*" >> "$LOG"; }
fail() { log "ERROR: $*"; exit 1; }

# FreeBSD (docs/design/freebsd-agent.md): the pkg-<arch> package, installed with pkg add, run
# as the rc.d service mydm_agent. fetch(1) and sha256(1) are in the base system.
if [ "$(uname -s)" = FreeBSD ]; then
  case "$(uname -m)" in
    amd64) arch=x86_64 ;;
    arm64) arch=aarch64 ;;
    i386) arch=i686 ;;
    *) fail "unsupported architecture $(uname -m) (supported on FreeBSD: amd64, arm64, i386)" ;;
  esac
  version="$(freebsd-version -u 2>/dev/null || uname -r)"
  log "FreeBSD $version (pkg, $arch)"
  sha=""
  for p in $MDM_PACKAGES; do
    case "$p" in "pkg-$arch="*) sha="${p#*=}"; break ;; esac
  done
  [ -n "$sha" ] || fail "this server has no agent package for pkg-$arch yet (upload one under Apps, Agent releases)"
  tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
  pkg="$tmp/mydm-agent.pkg"
  if command -v curl >/dev/null 2>&1; then curl -fsSL --retry 30 --retry-delay 20 --retry-max-time 900 -o "$pkg" "$FROM/mdm/agent/$sha"
  else fetch -q -o "$pkg" "$FROM/mdm/agent/$sha"; fi || fail "downloading the agent package failed"
  got="$(sha256 -q "$pkg")"
  [ "$got" = "$sha" ] || fail "agent package hash mismatch (got $got, expected $sha); not installing"
  log "agent package pkg-$arch verified ($sha)"
  if command -v mydm-agent >/dev/null 2>&1; then
    log "agent already installed; repairing in place"
  fi
  # pkg add needs no repository. The package's post-install writes and enables the rc.d service,
  # but pkg kills every process its scripts leave behind, so the service is started below.
  env ASSUME_ALWAYS_YES=yes pkg add -f "$pkg" >> "$LOG" 2>&1 || fail "pkg add failed (see $LOG)"
  AGENT=/usr/local/sbin/mydm-agent
  [ -x "$AGENT" ] || fail "mydm-agent not found after install"
  if "$AGENT" enroll --help 2>/dev/null | grep -q -- --token-file; then
    (umask 077; printf '%s\n' "$TOKEN" > "$tmp/token")
    set -- enroll --server "$SERVER" --token-file "$tmp/token" \
      --detected "os=freebsd;version=$version;arch=$arch;package=pkg"
  else
    set -- enroll --server "$SERVER" --token "$TOKEN" \
      --detected "os=freebsd;version=$version;arch=$arch;package=pkg"
  fi
  [ -n "$CA_SHA256" ] && set -- "$@" --ca-sha256 "$CA_SHA256"
  [ -n "$REENROLL" ] && set -- "$@" --reenroll
  "$AGENT" "$@" >> "$LOG" 2>&1 || fail "enrollment failed (see $LOG)"
  log "enrolled"
  service mydm_agent restart >> "$LOG" 2>&1 || fail "starting the service mydm_agent failed (see $LOG)"
  exit 0
fi

[ -r /etc/os-release ] || fail "/etc/os-release not found; unsupported distribution"
# shellcheck disable=SC1091
. /etc/os-release
[ -d /run/systemd/system ] || fail "systemd is required (supported: Debian, Ubuntu, RHEL, Rocky, AlmaLinux, Fedora, Oracle Linux, openSUSE, SLES, other systemd distributions)"

family=""
for id in ${ID:-} ${ID_LIKE:-}; do
  case "$id" in
    debian|ubuntu|linuxmint|pop|raspbian) family=deb; break ;;
    rhel|centos|fedora|rocky|almalinux|ol|amzn) family=rpm; break ;;
    suse|opensuse|opensuse-leap|opensuse-tumbleweed|sles) family=suse; break ;;
  esac
done
[ -n "$family" ] || family=static
# Image-based systems (Fedora Atomic, bootc: Bazzite, Bluefin, Silverblue, Kinoite; Fedora and
# RHEL image mode) have a read-only /usr that dnf can't change: the static agent goes to
# /usr/local/bin (writable /var/usrlocal) with its own systemd unit in /etc, and updates in place.
OSTREE=""
if [ -e /run/ostree-booted ]; then OSTREE=1; family=static; fi
[ -n "$FORCE_PKG" ] && family="$FORCE_PKG"

machine="$(uname -m)"
# A .deb must match dpkg's architecture, which differs from the kernel's on a 32-bit userland
# running a 64-bit kernel (i386 Debian with an amd64 kernel).
if [ "$family" = deb ] && command -v dpkg >/dev/null 2>&1; then machine="$(dpkg --print-architecture)"; fi
case "$machine" in
  x86_64|amd64) arch=x86_64 ;;
  aarch64|arm64) arch=aarch64 ;;
  i686|i586|i486|i386) arch=i686 ;;
  *) fail "unsupported architecture $machine (supported: x86_64, aarch64, i686)" ;;
esac

log "${PRETTY_NAME:-$ID} ${VERSION_ID:-} ($family, $arch)"
[ -n "$OSTREE" ] && [ -z "$FORCE_PKG" ] && log "image-based system (ostree/bootc): installing the static agent"

# SUSE uses the rpm build; any distribution can fall back to the static binary.
want=""
candidates="$family-$arch static-$arch"
[ "$family" = suse ] && candidates="suse-$arch rpm-$arch static-$arch"
for key in $candidates; do
  for p in $MDM_PACKAGES; do
    case "$p" in "$key="*) want="$key"; sha="${p#*=}"; break 2 ;; esac
  done
done
[ -n "$want" ] || fail "this server has no agent package for $family-$arch yet (upload one under Apps, Agent releases)"
pkgtype="${want%-*}"

fetch() {
  if command -v curl >/dev/null 2>&1; then curl -fsSL --retry 30 --retry-delay 20 --retry-max-time 900 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then wget -q --tries=30 --waitretry=20 --retry-on-http-error=502,503,504 -O "$2" "$1"
  else fail "curl or wget is required"; fi
}

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
case "$pkgtype" in deb) ext=deb ;; rpm|suse) ext=rpm ;; *) ext=bin ;; esac
pkg="$tmp/mydm-agent.$ext"
fetch "$FROM/mdm/agent/$sha" "$pkg"
got="$(sha256sum "$pkg" | cut -d' ' -f1)"
[ "$got" = "$sha" ] || fail "agent package hash mismatch (got $got, expected $sha); not installing"
log "agent package $want verified ($sha)"

# The desktop add-on (mydm-agent-desktop: tray, status window) only where people sign in to a
# graphical desktop, so servers stay headless and small. --desktop yes|no overrides the guess.
# systemd's default target says nothing here: Ubuntu Server boots to graphical.target too.
has_desktop() {
  [ -e /etc/systemd/system/display-manager.service ] && return 0
  for d in /usr/share/xsessions /usr/share/wayland-sessions; do
    [ -n "$(ls -A "$d" 2>/dev/null)" ] && return 0
  done
  return 1
}
desk=""
case "$DESKTOP" in
  yes) desk=1 ;;
  no) ;;
  *) has_desktop && desk=1 ;;
esac
# "no" is remembered, or the agent would add the tray with its next update (desktops get it).
if [ "$DESKTOP" = no ]; then
  mkdir -p /var/lib/mydm && chmod 0700 /var/lib/mydm && : > /var/lib/mydm/no-desktop-addon
else
  rm -f /var/lib/mydm/no-desktop-addon
fi
pkgs="$pkg"
if [ -n "$desk" ] && [ "$pkgtype" != static ]; then
  dsha=""
  dcands="$pkgtype-desktop-$arch"
  [ "$pkgtype" = suse ] && dcands="suse-desktop-$arch rpm-desktop-$arch"
  for key in $dcands; do
    for p in $MDM_PACKAGES; do
      case "$p" in "$key="*) dsha="${p#*=}"; break 2 ;; esac
    done
  done
  if [ -n "$dsha" ]; then
    addon="$tmp/mydm-agent-desktop.$ext"
    fetch "$FROM/mdm/agent/$dsha" "$addon"
    got="$(sha256sum "$addon" | cut -d' ' -f1)"
    [ "$got" = "$dsha" ] || fail "desktop add-on hash mismatch (got $got, expected $dsha); not installing"
    log "desktop add-on verified ($dsha)"
    pkgs="$pkg $addon"
  else
    log "desktop found, but this server has no desktop add-on for $pkgtype-$arch; installing the agent only"
  fi
elif [ -n "$desk" ]; then
  log "desktop found; the static agent has no desktop add-on"
fi

if command -v mydm-agent >/dev/null 2>&1; then
  log "agent already installed; repairing in place"
fi
# Agent and add-on in one transaction (earlier packages had the tray inside the agent package).
# shellcheck disable=SC2086
case "$pkgtype" in
  deb) apt-get install -y --reinstall $pkgs >> "$LOG" 2>&1 || fail "apt install failed (see $LOG)" ;;
  rpm|suse)
    if [ "$family" = suse ]; then
      zypper --non-interactive install --allow-unsigned-rpm $pkgs >> "$LOG" 2>&1 || fail "zypper install failed (see $LOG)"
    else
      dnf install -y $pkgs >> "$LOG" 2>&1 || fail "dnf install failed (see $LOG)"
    fi ;;
  static)
    mkdir -p /usr/local/bin
    install -m 0755 "$pkg" /usr/local/bin/mydm-agent.new && mv -f /usr/local/bin/mydm-agent.new /usr/local/bin/mydm-agent
    /usr/local/bin/mydm-agent install-service >> "$LOG" 2>&1 || fail "service setup failed (see $LOG)" ;;
  *) fail "unknown package type $pkgtype" ;;
esac

AGENT="$(command -v mydm-agent)" || fail "mydm-agent not found after install"
# The token goes to the agent in a root-only file, not as an argument (process list, audit and sudo
# logs); agents from before --token-file get the argument.
if "$AGENT" enroll --help 2>/dev/null | grep -q -- --token-file; then
  (umask 077; printf '%s\n' "$TOKEN" > "$tmp/token")
  set -- enroll --server "$SERVER" --token-file "$tmp/token" \
    --detected "os=linux;distro=${ID:-};version=${VERSION_ID:-};arch=$arch;package=$pkgtype"
else
  set -- enroll --server "$SERVER" --token "$TOKEN" \
    --detected "os=linux;distro=${ID:-};version=${VERSION_ID:-};arch=$arch;package=$pkgtype"
fi
[ -n "$CA_SHA256" ] && set -- "$@" --ca-sha256 "$CA_SHA256"
[ -n "$REENROLL" ] && set -- "$@" --reenroll
"$AGENT" "$@" >> "$LOG" 2>&1 || fail "enrollment failed (see $LOG)"
log "enrolled"
