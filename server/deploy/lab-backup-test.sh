#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab run of encrypted backups in the mdm image (docs/design/backup-upgrade-and-rollback.md):
#
#   IMAGE=localhost/mydm/mdm:lab sh server/deploy/lab-backup-test.sh        run (build the image first:
#                                                                            sh server/deploy/lab-container.sh build)
#   sh server/deploy/lab-backup-test.sh down                                 remove its containers and volumes
#
# PostgreSQL 17 runs as deploy/compose.yml runs it (WAL archived into a shared volume, pg_hba.conf
# with replication for mdm); the mdm container takes a backup with a base backup, then a second one
# that carries the archived WAL. Checked: files encrypted, a nightly copy restored into an empty
# database by `mdm-supervisor restore`, and `restore --at` recovering a new data folder to a time
# between two changes. Containers and volumes are named mdmbk-*; only 127.0.0.1:18180 is published.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=${IMAGE:-localhost/mydm/mdm:lab}
PG=docker.io/library/postgres:17
NET=mdmbk
API=http://127.0.0.1:18180
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    drive=$(printf %s "$ROOT" | cut -c2 | tr 'A-Z' 'a-z'); ROOT_IN="/mnt/$drive$(printf %s "$ROOT" | cut -c3-)"
    pm() { MSYS_NO_PATHCONV=1 wsl.exe -d podman-machine-default -u root -- podman "$@"; } ;;
  *) ROOT_IN=$ROOT; pm() { podman "$@"; } ;;
esac

down() {
  pm rm -f mdmbk-mdm mdmbk-db mdmbk-db2 mdmbk-db3 >/dev/null 2>&1
  pm volume rm -f mdmbk-pgdata mdmbk-pgwal mdmbk-backups mdmbk-keys mdmbk-data mdmbk-pgdata2 mdmbk-restore >/dev/null 2>&1
  pm network rm -f "$NET" >/dev/null 2>&1
}
if [ "${1:-}" = down ]; then down; echo "removed"; exit 0; fi

down
rand() { head -c 24 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'; }
DBPASS=$(rand)
ADMIN=$(rand)$(rand)
KEK="kek-1:$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')"
pm network create "$NET" >/dev/null

echo "== backup key (offline: a volume only the restore steps mount)"
pm volume create mdmbk-keys >/dev/null
REC=$(pm run --rm --user root -v mdmbk-keys:/keys --entrypoint mdm-keytool "$IMAGE" backup-key-new --kid backup-1 --out /keys/backup-1.txt 2>/dev/null |
  sed -n 's/^MDM_BACKUP_RECIPIENTS = //p')
case "$REC" in backup-1:age1*) ok "backup key made: $REC" ;; *) bad "backup-key-new printed no recipient"; exit 1 ;; esac

echo "== PostgreSQL 17 with WAL archiving, as deploy/compose.yml"
pm run -d --name mdmbk-db --network "$NET" --network-alias db \
  -v mdmbk-pgdata:/var/lib/postgresql/data -v mdmbk-pgwal:/wal \
  -v "$ROOT_IN/deploy/postgres/pg_hba.conf:/etc/mydm/pg_hba.conf:ro" \
  -e POSTGRES_USER=mdm -e POSTGRES_PASSWORD="$DBPASS" -e POSTGRES_DB=mdm -e MDM_BACKUP_RECIPIENTS="$REC" \
  -v "$ROOT_IN/deploy/postgres/start.sh:/etc/mydm/start.sh:ro" --entrypoint sh "$PG" /etc/mydm/start.sh >/dev/null
for i in $(seq 1 30); do pm exec mdmbk-db pg_isready -U mdm >/dev/null 2>&1 && break; sleep 2; done
psql() { pm exec "${DB:-mdmbk-db}" psql -U mdm -d mdm -tAc "$1"; }
[ "$(psql 'SHOW archive_mode')" = on ] && ok "archive_mode on" || bad "archive_mode is $(psql 'SHOW archive_mode')"

echo "== mdm with backups on"
pm run -d --name mdmbk-mdm --network "$NET" -p 127.0.0.1:18180:8080 -v mdmbk-data:/var/lib/mdm \
  -v mdmbk-backups:/backups -v mdmbk-pgwal:/var/lib/mdm-wal \
  -e MDM_DATABASE_URL="postgres://mdm:$DBPASS@db:5432/mdm" -e MDM_KEK="$KEK" -e MDM_ADMIN_TOKENS="$ADMIN" \
  -e MDM_BACKUP_RECIPIENTS="$REC" -e MDM_BACKUP_DIR=/backups -e MDM_BACKUP_WAL_DIR=/var/lib/mdm-wal "$IMAGE" >/dev/null
up=0
for i in $(seq 1 90); do curl -fs "$API/api/versions" >/dev/null 2>&1 && { up=1; break; }; sleep 2; done
[ $up = 1 ] && ok "mdm up" || { bad "mdm did not come up"; pm logs --tail 40 mdmbk-mdm; exit 1; }
api() { curl -s -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
json() { ${PYTHON:-python} -c "import sys,json; d=json.load(sys.stdin); print($1)"; }
group() { api -X POST "$API/api/v1/device-groups" -d "{\"name\":\"$1\"}" | grep -q "\"id\"" || bad "creating group $1"; }

# Run a backup and wait for it; prints the newest run's status.
backup() {
  api -X POST "$API/api/v1/backups/run" -d '{}' >/dev/null
  for i in $(seq 1 120); do
    s=$(api "$API/api/v1/backups" | json "d['items'][0]['status'] if d['items'] else ''")
    case "$s" in running|'') sleep 2 ;; *) echo "$s"; return ;; esac
  done
  echo timeout
}
api "$API/api/v1/backups" | json "d['configured']" | grep -q True && ok "backups configured" || bad "backups not configured"

group g-before
s=$(backup)
[ "$s" = done ] && ok "first backup done (checked by restoring into a scratch database)" ||
  { bad "first backup: $s"; api "$API/api/v1/backups" | head -c 1500; echo; }
B1=$(api "$API/api/v1/backups" | json "d['items'][0]['backup_id']")
files=$(pm run --rm --user root -v mdmbk-backups:/backups --entrypoint sh "$IMAGE" -c "ls /backups/$B1")
echo "$files" | grep -q base.tar.age && ok "first backup carries a base backup" || bad "no base.tar.age in $B1: $files"
pm run --rm --user root -v mdmbk-backups:/backups --entrypoint sh "$IMAGE" -c "grep -c PGDMP /backups/$B1/database.dump.age" 2>/dev/null | grep -qx 0 &&
  ok "the dump is encrypted" || bad "plain dump bytes in the backup"

group g-marker
sleep 2
AT=$(psql "SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')")
sleep 2
group g-after
psql "SELECT pg_switch_wal()" >/dev/null
for i in $(seq 1 30); do [ -n "$(pm exec mdmbk-db ls /wal)" ] && break; sleep 1; done
s=$(backup)
B2=$(api "$API/api/v1/backups" | json "d['items'][0]['backup_id']")
wal=$(api "$API/api/v1/backups" | json "d['items'][0]['detail'].get('wal_files', 0)")
[ "$s" = done ] && [ "$wal" -gt 0 ] && ok "second backup done with $wal WAL files" || bad "second backup: $s, wal $wal"
left=$(pm exec mdmbk-db sh -c 'ls /wal | grep -vc "^\."')
[ "${left:-0}" -le 1 ] && ok "archived WAL moved out of the archive" || bad "$left WAL files left in the archive"

echo "== restore the nightly copy into an empty database"
pm run -d --name mdmbk-db2 --network "$NET" --network-alias db2 -v mdmbk-pgdata2:/var/lib/postgresql/data \
  -e POSTGRES_USER=mdm -e POSTGRES_PASSWORD="$DBPASS" -e POSTGRES_DB=mdm "$PG" >/dev/null
for i in $(seq 1 30); do pm exec mdmbk-db2 pg_isready -U mdm >/dev/null 2>&1 && break; sleep 2; done
sleep 3
out=$(pm run --rm --network "$NET" -v mdmbk-backups:/backups:ro -v mdmbk-keys:/keys:ro --user root \
  -e MDM_DATABASE_URL="postgres://mdm:$DBPASS@db2:5432/mdm" "$IMAGE" \
  restore --from "/backups/$B2" --identity /keys/backup-1.txt 2>&1)
echo "$out" | tail -3 | sed 's/^/   /'
g=$(DB=mdmbk-db2 psql "SELECT string_agg(name, ',' ORDER BY name) FROM device_groups WHERE name LIKE 'g-%'")
[ "$g" = "g-after,g-before,g-marker" ] && ok "dump restore has every group" || bad "dump restore groups: $g"
out=$(pm run --rm --network "$NET" -v mdmbk-backups:/backups:ro -v mdmbk-keys:/keys:ro --user root \
  -e MDM_DATABASE_URL="postgres://mdm:$DBPASS@db2:5432/mdm" "$IMAGE" \
  restore --from "/backups/$B2" --identity /keys/backup-1.txt 2>&1)
echo "$out" | grep -q "already has" && ok "restore refuses a database that has tables" || bad "restore into a full database: $out"

echo "== restore to $AT (between g-marker and g-after)"
out=$(pm run --rm -v mdmbk-backups:/backups:ro -v mdmbk-keys:/keys:ro -v mdmbk-restore:/restore --user root "$IMAGE" \
  restore --at "$AT" --from /backups --identity /keys/backup-1.txt --pgdata-out /restore/pgdata 2>&1)
echo "$out" | tail -2 | sed 's/^/   /'
echo "$out" | grep -q "recovers to" && ok "data folder written" || bad "restore --at: $out"
pm run --rm --user root -v mdmbk-restore:/restore "$PG" chown -R postgres:postgres /restore/pgdata
pm run -d --name mdmbk-db3 --network "$NET" -v mdmbk-restore:/var/lib/postgresql/data \
  -e PGDATA=/var/lib/postgresql/data/pgdata -e POSTGRES_PASSWORD=unused "$PG" >/dev/null
rec=t
for i in $(seq 1 60); do
  rec=$(pm exec mdmbk-db3 psql -U mdm -d mdm -tAc "SELECT pg_is_in_recovery()" 2>/dev/null)
  [ "$rec" = f ] && break; sleep 2
done
[ "$rec" = f ] && ok "PostgreSQL recovered and promoted" || { bad "still in recovery ($rec)"; pm logs --tail 30 mdmbk-db3; }
g=$(DB=mdmbk-db3 psql "SELECT string_agg(name, ',' ORDER BY name) FROM device_groups WHERE name LIKE 'g-%'")
[ "$g" = "g-before,g-marker" ] && ok "point-in-time restore stops between the two changes" || bad "groups after --at: $g"

echo "$pass passed, $fail failed"
[ "${KEEP:-}" = 1 ] || down
[ "$fail" = 0 ]
