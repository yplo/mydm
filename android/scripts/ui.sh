#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-2.1-only
# Tiny UI helpers for lab scripts: tap a view by its visible text on $SERIAL.
#   . android/scripts/ui.sh; ui_tap "App store"; ui_has "Install"
ui_dump() {
  MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" shell uiautomator dump /sdcard/ui.xml >/dev/null 2>&1
  MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" shell cat /sdcard/ui.xml > "${TMPDIR:-/tmp}/mdm-ui.xml"
}
ui_has() {
  ui_dump
  grep -q "text=\"$1\"" "${TMPDIR:-/tmp}/mdm-ui.xml"
}
ui_tap() {
  ui_dump
  b=$(grep -o "<node[^>]*text=\"$1\"[^>]*>" "${TMPDIR:-/tmp}/mdm-ui.xml" | grep -o 'bounds="[^"]*"' | head -n1 |
    sed 's/bounds="\[\([0-9]*\),\([0-9]*\)\]\[\([0-9]*\),\([0-9]*\)\]"/\1 \2 \3 \4/')
  [ -n "$b" ] || return 1
  set -- $b
  "$ADB" -s "$SERIAL" shell input tap $(( ($1 + $3) / 2 )) $(( ($2 + $4) / 2 ))
}
