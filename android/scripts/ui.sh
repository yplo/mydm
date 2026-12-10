#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Tiny UI helpers for lab scripts: tap a view by its visible text on $SERIAL. The dump goes to
# /data/local/tmp, which adb can read even when a policy turns USB file transfer off (/sdcard then
# looks empty to adb).
#   . android/scripts/ui.sh; ui_tap "App store"; ui_has "Install"
ui_dump() {
  MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" shell uiautomator dump /data/local/tmp/ui.xml >/dev/null 2>&1
  MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" shell cat /data/local/tmp/ui.xml > "${TMPDIR:-/tmp}/mdm-ui.xml"
}
# uiautomator writes & as &amp; in the XML.
ui_xml() { printf '%s' "$1" | sed 's/&/\&amp;/g'; }
ui_has() {
  ui_dump
  grep -qF "text=\"$(ui_xml "$1")\"" "${TMPDIR:-/tmp}/mdm-ui.xml"
}
ui_tap() {
  ui_dump
  b=$(grep -o "<node[^>]*text=\"$(ui_xml "$1")\"[^>]*>" "${TMPDIR:-/tmp}/mdm-ui.xml" | grep -o 'bounds="[^"]*"' | head -n1 |
    sed 's/bounds="\[\([0-9]*\),\([0-9]*\)\]\[\([0-9]*\),\([0-9]*\)\]"/\1 \2 \3 \4/')
  [ -n "$b" ] || return 1
  set -- $b
  "$ADB" -s "$SERIAL" shell input tap $(( ($1 + $3) / 2 )) $(( ($2 + $4) / 2 ))
}
