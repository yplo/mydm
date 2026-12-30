#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# What the supervisor does while mdm-api is slow, hangs or dies (mdm-supervisor, front::Watch).
# Runs inside a lab container and pauses its mdm-api with STOP and CONT:
#   podman exec -i mydm-lab-slowapi sh -s <console port> < server/deploy/lab-slow-api-test.sh
# About a minute; ends with 1 when a check failed.
base=http://127.0.0.1:$1 failed=0
api() { for p in /proc/[0-9]*; do [ "$(cat "$p/comm" 2>/dev/null)" = mdm-api ] && echo "${p#/proc/}"; done; }
# "<status code> <seconds>" of one request to the API.
ask() { curl -s -o /dev/null -m "${1:-60}" -w '%{http_code} %{time_total}' "$base/api/versions"; }
state() { curl -s -m 5 "$base/system/v1/status" | grep -oE '"state":"(starting|running|degraded|stopping)"' | head -1 | cut -d'"' -f4; }
check() { if [ "$2" = "$3" ]; then echo "ok   $1 ($4)"; else echo "FAIL $1: $2, not $3 ($4)"; failed=1; fi; }
trap 'kill -CONT $(api) 2>/dev/null' EXIT

check "before: answers" "$(ask | cut -d' ' -f1)" 200 "$(state)"

kill -STOP $(api)
(sleep 8; kill -CONT $(api)) &
sleep 4
s=$(state) r=$(ask)
wait
check "slow for 8 s: a request waits for its answer" "${r% *}" 200 "after ${r#* } s"
check "slow for 8 s: not reported as down" "$s" running "4 s in"

sleep 2
kill -STOP $(api)
(ask > /tmp/waiting) & # a request that came just after the API went silent
sleep 20
check "silent for 20 s: not reported as down" "$(state)" running "20 s in"
sleep 16
r=$(ask 5)
check "silent for 36 s: refused at once" "${r% *}" 503 "after ${r#* } s"
check "silent for 36 s: reported" "$(state)" degraded "36 s in"
kill -CONT $(api)
sleep 4
w=$(cat /tmp/waiting)
check "answers again: the request that waited all along" "${w% *}" 200 "after ${w#* } s"
check "answers again: requests go through" "$(ask 5 | cut -d' ' -f1)" 200 "4 s later"
check "answers again: reported" "$(state)" running "4 s later"

kill -KILL $(api)
r=$(ask 5)
check "process gone: refused at once" "${r% *}" 503 "after ${r#* } s"
n=0
while [ "$(ask 5 | cut -d' ' -f1)" != 200 ] && [ $n -lt 40 ]; do sleep 1; n=$((n + 1)); done
check "process gone: started again" "$(ask 5 | cut -d' ' -f1)" 200 "after about $n s"
exit $failed
