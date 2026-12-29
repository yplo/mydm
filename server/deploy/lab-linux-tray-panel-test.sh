#!/bin/bash
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: the tray icon comes back after the desktop's panel crashed, on Xfce, KDE Plasma and GNOME in
# containers (agent/packaging/tray-desktop.sh), and with a panel that forgets the first registration.
#   bash server/deploy/lab-linux-tray-panel-test.sh <static mdm-tray, relative to the repository> [xfce kde gnome]
# Screenshots before and after: agent/dist/shots/panel-<desktop>-1.png and -2.png. Prints PASS / FAIL lines.
cd "$(dirname "$0")/../.." || exit 1
TRAY=${1:?tray binary}; shift
export DESKTOP
T() { sh agent/packaging/tray-desktop.sh "$@"; }
pass=0; fail=0
ok() { if [ "$1" = 0 ]; then pass=$((pass + 1)); echo "PASS: $2"; else fail=$((fail + 1)); echo "FAIL: $2"; fi; }
LISTED='dbus-send --print-reply --dest=org.kde.StatusNotifierWatcher /StatusNotifierWatcher org.freedesktop.DBus.Properties.Get string:org.kde.StatusNotifierWatcher string:RegisteredStatusNotifierItems 2>/dev/null | grep -c StatusNotifierItem'
WATCHER='dbus-send --print-reply --dest=org.freedesktop.DBus / org.freedesktop.DBus.GetNameOwner string:org.kde.StatusNotifierWatcher 2>/dev/null | grep -o ":1.*[0-9]"'
listed() { # seconds; with an old owner as $2 the watcher has to be another one
  for _ in $(seq "$1"); do
    [ "$(T sh "$LISTED" | tr -d '\r')" -ge 1 ] 2>/dev/null && { [ -z "$2" ] || [ "$(T sh "$WATCHER" | tr -d '\r')" != "$2" ]; } && return 0
    sleep 1
  done
  return 1
}
for DESKTOP in ${*:-xfce kde gnome}; do
  T up "$TRAY" || { ok 1 "$DESKTOP: desktop starts"; continue; }
  listed 60; ok $? "$DESKTOP: the panel shows the icon"
  T shot "panel-$DESKTOP-1"; old=$(T sh "$WATCHER" | tr -d '\r'); pid=$(T sh 'pgrep -x mdm-tray' | tr -d '\r')
  case $DESKTOP in
    xfce) T sh 'pkill -9 -f panel/wrapper; pkill -9 xfce4-panel; sleep 6; pgrep xfce4-panel >/dev/null || (setsid xfce4-panel >/tmp/panel.log 2>&1 &)' ;;
    kde) T sh 'pkill -9 plasmashell; pkill -9 kded; sleep 3; export KDE_FULL_SESSION=true KDE_SESSION_VERSION=5 XDG_CURRENT_DESKTOP=KDE; (setsid kded5 >/tmp/kded.log 2>&1 &); sleep 2; (setsid plasmashell >/tmp/shell.log 2>&1 &)' ;;
    gnome) T sh 'pkill -9 -x gnome-shell; sleep 2; (XDG_SESSION_TYPE=x11 XDG_CURRENT_DESKTOP=ubuntu:GNOME setsid gnome-shell --x11 --replace >/tmp/desktop.log 2>&1 &)' ;;
  esac
  sleep 5; listed 60 "$old"; r=$?; ok $r "$DESKTOP: the panel crashed, the icon is back in the new one"
  [ $r = 0 ] || T sh 'ps -eo pid,etimes,args; dbus-send --print-reply --dest=org.freedesktop.DBus / org.freedesktop.DBus.ListNames | grep -iE "kde|Status|gnome"; tail -n 15 /tmp/tray.log /tmp/kded.log /tmp/shell.log /tmp/desktop.log' 2>&1 | sed 's/^/  /'
  [ "$(T sh 'pgrep -x mdm-tray' | tr -d '\r')" = "$pid" ]; ok $? "$DESKTOP: the same tray"
  sleep 5; T shot "panel-$DESKTOP-2"
  if [ "$DESKTOP" = gnome ]; then
    # A session bus of its own, with a watcher that drops what it gets first.
    said=$(T sh 'timeout 60 dbus-run-session -- sh -c "python3 /src/server/deploy/lab-forgetful-watcher.py & sleep 2; XDG_RUNTIME_DIR=/tmp/xdg2; export XDG_RUNTIME_DIR; mkdir -p -m 700 /tmp/xdg2; timeout 50 /tmp/mdm-tray; wait"' | tr -d '\r')
    echo "$said" | sed 's/^/  /'
    [ "$(echo "$said" | grep -c '^registered')" = 2 ]; ok $? "a panel that forgot the icon gets it again, once"
  fi
  T down
done
echo "$pass passed, $fail failed"; [ $fail = 0 ]
