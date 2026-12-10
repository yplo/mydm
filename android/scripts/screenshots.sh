#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab: the Android agent's screenshots for docs/images, on the running emulator (never a real
# phone: always -s $SERIAL). Status, app store and admin unlock in the light theme, as a phone and
# as a tablet (the emulator's display resized to 1600x2560 at 320 dpi, which selects the sw600dp
# layouts), then the display, rotation and night mode are put back. The docs keep one screenshot
# per screen and layout: no dark-mode or landscape copies.
#
#   sh android/scripts/screenshots.sh [path/to/app-offline-debug.apk]
#
# Run the lab one machine at a time (owner's rule): stop the lab VM before starting the emulator.
# The device should be enrolled (android/scripts/emulator-e2e.sh) so the status screen has
# settings to show; Store and Unlock are reached by tapping, as they aren't exported.
set -eu
SERIAL=${SERIAL:-emulator-5554}
ADB=${ADB:-adb}
PKG=net.yplo.mydm.agent
OUT=${OUT:-docs/images}
APK=${1:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
here=$(dirname "$0")
. "$here/ui.sh"
a() { MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" "$@"; }

a get-state | grep -q device || { echo "no emulator $SERIAL" >&2; exit 1; }
[ -f "$APK" ] && a install -r "$APK" >/dev/null
mkdir -p "$OUT"
shot() { a exec-out screencap -p > "$OUT/$1.png"; echo "$OUT/$1.png"; }
# Policies with a screen lock let the screen sleep after a few minutes: wake it before each step
# (a lab device with a PIN must be unlocked by hand first).
wake() { a shell input keyevent KEYCODE_WAKEUP; a shell wm dismiss-keyguard; sleep 1; }
status() {
  wake
  a shell am force-stop "$PKG"
  a shell am start -W -n "$PKG/.ui.StatusActivity" >/dev/null
  # Opening the app starts a sync: wait until it is over, so the shot shows the result.
  n=0
  until ui_has "Sync now" || [ $n -ge 30 ]; do sleep 2; n=$((n + 1)); done
  sleep 1
}
three() { # $1 = suffix
  status; shot "android-status$1"
  if ui_tap "App store"; then sleep 2; shot "android-store$1"; a shell input keyevent KEYCODE_BACK; sleep 1; fi
  # Admin unlock sits at the end of the page: scroll until it is on screen.
  n=0
  until ui_tap "Admin unlock…" || [ $n -ge 4 ]; do a shell input swipe 300 800 300 250 300; sleep 1; n=$((n + 1)); done
  if [ $n -lt 4 ]; then sleep 2; shot "android-unlock$1"; a shell input keyevent KEYCODE_BACK; sleep 1; fi
}
restore() {
  a shell wm size reset; a shell wm density reset
  a shell settings put system accelerometer_rotation 1
  a shell cmd uimode night no
}
trap restore EXIT

a shell settings put system accelerometer_rotation 0
a shell cmd uimode night no
# Kiosk mode can't be entered from adb on an enrolled device without changing its policy, so
# android-kiosk.png is not taken here.
a shell wm size reset; a shell wm density reset
a shell settings put system user_rotation 0; three ""
a shell wm size 1600x2560; a shell wm density 320; three "-tablet"
