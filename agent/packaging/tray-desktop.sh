#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: show mdm-tray on an Ubuntu 24.04 desktop in a container and take screenshots, without a
# desktop VM. DESKTOP=xfce (default) | kde | gnome | gnome-plain (GNOME without the AppIndicator
# extension). The tray talks to tray-fake-agent.py (a fixed, enrolled status) over MDM_AGENT_SOCKET.
#   sh agent/packaging/tray-desktop.sh up <static mdm-tray binary, relative to the repo>
#   sh agent/packaging/tray-desktop.sh shot <name>          -> agent/dist/shots/<name>.png
#   sh agent/packaging/tray-desktop.sh click <x> <y> [button]
#   sh agent/packaging/tray-desktop.sh key <keysym>...
#   sh agent/packaging/tray-desktop.sh sh '<command>'        run a command on the desktop
#   sh agent/packaging/tray-desktop.sh menu ['<label>']      list the tray menu, or choose an entry
#                                                           (over D-Bus; submenus at the screen edge)
#   sh agent/packaging/tray-desktop.sh down
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DESKTOP=${DESKTOP:-xfce}
base=${DESKTOP%-plain}
NAME=mydm-tray-desktop
IMAGE=localhost/mydm/tray-desktop-$base
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    drive=$(printf %s "$ROOT" | cut -c2 | tr 'A-Z' 'a-z')
    ROOT_IN="/mnt/$drive$(printf %s "$ROOT" | cut -c3-)"
    pm() { MSYS_NO_PATHCONV=1 wsl.exe -d podman-machine-default -u root -- podman "$@"; } ;;
  *) ROOT_IN=$ROOT; pm() { ${PODMAN:-podman} "$@"; } ;;
esac
on_desktop() { pm exec -u lab -e DISPLAY=:1 "$NAME" sh -c ". /tmp/session.env 2>/dev/null; $1"; }

case "${1:-}" in
  up)
    tray=${2:?usage: tray-desktop.sh up <mdm-tray binary>}
    pm build -q --build-arg DESKTOP="$base" -t "$IMAGE" -f "$ROOT_IN/agent/packaging/tray-desktop.Containerfile" "$ROOT_IN/agent/packaging" >/dev/null
    pm rm -f "$NAME" >/dev/null 2>&1 || true
    pm run -d --name "$NAME" -v "$ROOT_IN:/src:ro" "$IMAGE" sleep infinity >/dev/null
    if [ "$base" = gnome ]; then
      pm exec -u root "$NAME" sh -c 'mkdir -p /run/dbus && dbus-daemon --system --fork
        setsid python3 -m dbusmock --template logind --system >/tmp/logind.log 2>&1 &
        sleep 2'
    fi
    pm exec -u lab "$NAME" sh -c '
      Xvfb :1 -screen 0 1280x800x24 >/tmp/xvfb.log 2>&1 &
      sleep 1
      export DISPLAY=:1
      dbus-launch --sh-syntax > /tmp/session.env
      . /tmp/session.env
      # Literal paths only: on Windows the command passes through wsl.exe, whose shell would
      # expand variables before the container sees them.
      export XDG_RUNTIME_DIR=/tmp/xdg; mkdir -p -m 700 /tmp/xdg
      echo "export XDG_RUNTIME_DIR=/tmp/xdg" >> /tmp/session.env
      case '"$DESKTOP"' in
        xfce) setsid xfce4-session >/tmp/desktop.log 2>&1 & ;;
        kde) setsid startplasma-x11 >/tmp/desktop.log 2>&1 & ;;
        gnome|gnome-plain)
          if [ '"$DESKTOP"' = gnome ]; then
            gsettings set org.gnome.shell enabled-extensions "[\"ubuntu-appindicators@ubuntu.com\"]"
          fi
          gsettings set org.gnome.shell welcome-dialog-last-shown-version "99"
          XDG_SESSION_TYPE=x11 XDG_CURRENT_DESKTOP=ubuntu:GNOME setsid gnome-shell --x11 --replace >/tmp/desktop.log 2>&1 & ;;
      esac
      setsid python3 /src/agent/packaging/tray-fake-agent.py /tmp/mdm-agent.sock >/tmp/fake.log 2>&1 &
      sleep 12
      cp "/src/'"$tray"'" /tmp/mdm-tray && chmod +x /tmp/mdm-tray
      MDM_AGENT_SOCKET=/tmp/mdm-agent.sock setsid /tmp/mdm-tray >/tmp/tray.log 2>&1 &
      sleep 3'
    echo "desktop up" ;;
  shot)
    mkdir -p "$ROOT/agent/dist/shots"
    on_desktop "import -window root /tmp/shot.png"
    pm cp "$NAME:/tmp/shot.png" "$ROOT_IN/agent/dist/shots/$2.png"
    echo "agent/dist/shots/$2.png" ;;
  click) on_desktop "xdotool mousemove $2 $3 sleep 0.3 click ${4:-1}" ;;
  move) on_desktop "xdotool mousemove $2 $3" ;;
  key) shift; on_desktop "xdotool key $*" ;;
  sh) on_desktop "$2" ;;
  menu) on_desktop "python3 /src/agent/packaging/tray-menu.py ${2:+'$2'}" ;;
  logs) pm exec "$NAME" sh -c 'tail -n 20 /tmp/tray.log /tmp/fake.log /tmp/desktop.log' ;;
  down) pm rm -f "$NAME" >/dev/null; echo "removed" ;;
  *) echo "usage: tray-desktop.sh up <tray> | shot <name> | click <x> <y> [button] | key <keys> | sh <cmd> | logs | down" >&2; exit 2 ;;
esac
