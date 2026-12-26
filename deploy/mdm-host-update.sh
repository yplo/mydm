#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Host updater for the MyDM container (PLAN.md, "Agent and server updates from the console").
#
# The server never updates itself: it has no access to the container engine. This script runs
# on the container host (a systemd timer, see mdm-host-update.service/.timer, or cron), asks the
# server whether an Owner approved an update (or one was approved automatically in the
# maintenance hour), and if so:
#
#   1. reports "started";
#   2. backs up the database (pg_dump into $MDM_BACKUP_DIR);
#   3. pulls the new image BY DIGEST (the digest comes from the publisher's signed agent index,
#      so a moved tag can't swap the image) and tags it mydm/mdm:<version>;
#   4. sets MDM_VERSION=<version> in the env file and recreates the mdm container;
#   5. waits up to $MDM_UPDATE_WAIT seconds for /system/v1/status to report ready;
#   6. reports "done", or puts the previous version back, recreates the container and reports
#      "rolled_back". Migrations only add (AGENTS.md rule 1), so the old image runs on the newer
#      schema; the dump is the last resort.
#
# Needs: sh, curl, docker or podman with compose, and an API token whose role has
# server.update (an Owner token: `mdmctl tokens create host-updater --role owner --ttl-days 365`)
# in $MDM_UPDATER_TOKEN_FILE (mode 600). Settings (environment or /etc/mdm/host-update.conf):
#   MDM_URL                console address, e.g. https://mdm.example.com (default http://127.0.0.1:8080)
#   MDM_UPDATER_TOKEN_FILE file with the API token (default /etc/mdm/updater.token)
#   MDM_COMPOSE_DIR        folder with compose.yml and mdm.env (default /opt/mydm/deploy)
#   MDM_ENV_FILE           env file the compose file reads (default $MDM_COMPOSE_DIR/mdm.env)
#   MDM_BACKUP_DIR         where database dumps go (default /var/backups/mydm)
#   MDM_ENGINE             docker or podman (default: whichever is installed, podman first)
#   MDM_UPDATE_WAIT        seconds to wait for the new server (default 600)
#   MDM_CURL_CA            CA file for the console's TLS certificate (optional)
set -eu

[ -r /etc/mdm/host-update.conf ] && . /etc/mdm/host-update.conf
MDM_URL="${MDM_URL:-http://127.0.0.1:8080}"
MDM_UPDATER_TOKEN_FILE="${MDM_UPDATER_TOKEN_FILE:-/etc/mdm/updater.token}"
MDM_COMPOSE_DIR="${MDM_COMPOSE_DIR:-/opt/mydm/deploy}"
MDM_ENV_FILE="${MDM_ENV_FILE:-$MDM_COMPOSE_DIR/mdm.env}"
MDM_BACKUP_DIR="${MDM_BACKUP_DIR:-/var/backups/mydm}"
MDM_UPDATE_WAIT="${MDM_UPDATE_WAIT:-600}"
if [ -z "${MDM_ENGINE:-}" ]; then
    if command -v podman >/dev/null 2>&1; then MDM_ENGINE=podman; else MDM_ENGINE=docker; fi
fi

log() { echo "mdm-host-update: $*" >&2; }
die() { log "$*"; exit 1; }

[ -r "$MDM_UPDATER_TOKEN_FILE" ] || die "token file $MDM_UPDATER_TOKEN_FILE is missing"
TOKEN="$(head -n1 "$MDM_UPDATER_TOKEN_FILE" | tr -d '\r\n ')"
CURL="curl -fsS --max-time 60"
[ -n "${MDM_CURL_CA:-}" ] && CURL="$CURL --cacert $MDM_CURL_CA"

api() { # api METHOD PATH [JSON]
    # The token goes in a header read from stdin, never on the command line.
    if [ -n "${3:-}" ]; then
        printf 'Authorization: Bearer %s\n' "$TOKEN" | $CURL -X "$1" -H @- \
            -H 'Content-Type: application/json' --data "$3" "$MDM_URL/api/v1/$2"
    else
        printf 'Authorization: Bearer %s\n' "$TOKEN" | $CURL -X "$1" -H @- "$MDM_URL/api/v1/$2"
    fi
}

# Tiny JSON field reader for the flat values this script needs ("key":"value").
field() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p" | head -n1; }

compose() { (cd "$MDM_COMPOSE_DIR" && $MDM_ENGINE compose -f compose.yml --env-file "$MDM_ENV_FILE" "$@"); }

report() { # report ID STATUS MESSAGE
    msg="$(printf '%s' "$3" | tr -d '"\\' | cut -c1-900)"
    api POST "server-update/$1/report" "{\"status\":\"$2\",\"message\":\"$msg\"}" >/dev/null || log "report $2 failed"
}

set_version() { # set MDM_VERSION in the env file
    if grep -q '^MDM_VERSION=' "$MDM_ENV_FILE"; then
        sed -i "s/^MDM_VERSION=.*/MDM_VERSION=$1/" "$MDM_ENV_FILE"
    else
        printf 'MDM_VERSION=%s\n' "$1" >>"$MDM_ENV_FILE"
    fi
}

wait_ready() { # wait_ready VERSION: the supervisor reports "running" and that version
    end=$(( $(date +%s) + MDM_UPDATE_WAIT ))
    while [ "$(date +%s)" -lt "$end" ]; do
        # The server shows its version only to a signed-in caller, so send the token.
        st="$(printf 'Authorization: Bearer %s\n' "$TOKEN" | $CURL -H @- "$MDM_URL/system/v1/status" 2>/dev/null | tr -d ' \n' || true)"
        case "$st" in *'"state":"running"'*)
            case "$1" in dev) return 0 ;; esac
            case "$st" in *"\"version\":\"$1\""*) return 0 ;; esac ;;
        esac
        sleep 10
    done
    return 1
}

plan="$(api GET server-update/plan)" || die "could not ask $MDM_URL for an update"
case "$plan" in *'"update":null'*|*'"update": null'*) exit 0 ;; esac
id="$(printf '%s' "$plan" | sed -n 's/.*"update":{[^}]*"id":"\([^"]*\)".*/\1/p')"
version="$(printf '%s' "$plan" | sed -n 's/.*"update":{[^}]*"version":"\([^"]*\)".*/\1/p')"
image="$(printf '%s' "$plan" | sed -n 's/.*"update":{[^}]*"image":"\([^"]*\)".*/\1/p')"
digest="$(printf '%s' "$plan" | sed -n 's/.*"update":{[^}]*"digest":"\([^"]*\)".*/\1/p')"
running="$(printf '%s' "$plan" | field running)"
[ -n "$id" ] && [ -n "$version" ] && [ -n "$image" ] || die "unexpected answer: $plan"
case "$digest" in sha256:[0-9a-f]*) ;; *) die "refusing an image without a sha256 digest" ;; esac
case "$version" in *[!0-9A-Za-z.+-]*) die "bad version $version" ;; esac
previous="$(sed -n 's/^MDM_VERSION=//p' "$MDM_ENV_FILE" | tail -n1)"
previous="${previous:-dev}"

log "updating $running -> $version ($image@$digest)"
report "$id" started "host $(hostname): $running -> $version"

mkdir -p "$MDM_BACKUP_DIR"
dump="$MDM_BACKUP_DIR/mdm-$(date +%Y%m%d-%H%M%S)-before-$version.sql.gz"
# A pipe answers with its last command, so a pg_dump that failed is noted in a file: without that,
# the update went on with an empty backup.
rm -f "$dump.failed"
if ! { compose exec -T db pg_dump -U mdm mdm || : >"$dump.failed"; } | gzip >"$dump" || [ -e "$dump.failed" ]; then
    rm -f "$dump" "$dump.failed"
    report "$id" failed "database backup failed; nothing changed"
    die "database backup failed"
fi
log "database backed up to $dump"

if ! $MDM_ENGINE pull "$image@$digest"; then
    report "$id" failed "could not pull $image@$digest; nothing changed"
    die "pull failed"
fi
$MDM_ENGINE tag "$image@$digest" "mydm/mdm:$version"
set_version "$version"
compose up -d mdm
if wait_ready "$version"; then
    report "$id" done "running $version; backup $dump"
    log "done"
    exit 0
fi
log "the new server did not become ready; going back to $previous"
set_version "$previous"
compose up -d mdm
if wait_ready "$previous"; then
    report "$id" rolled_back "$version did not start within ${MDM_UPDATE_WAIT}s; back on $previous; backup $dump"
else
    log "the previous version did not come back either; restore $dump by hand"
fi
exit 1
