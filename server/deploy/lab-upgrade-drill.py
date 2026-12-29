# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the upgrade and rollback drill (docs/design/backup-upgrade-and-rollback.md, "Upgrade and
rollback drill"; TODO.md phase 9), with the real images, the real Linux agents and the real host
updater, in Podman containers only.

    python server/deploy/lab-upgrade-drill.py --previous IMAGE --new IMAGE \\
        --agent-previous FILE --agent-older FILE [--postgres IMAGE] [--keep]
    python server/deploy/lab-upgrade-drill.py --check  (with the same options) only says what is missing
    python server/deploy/lab-upgrade-drill.py --down   removes what an interrupted run left

--previous        the last release's server image: a tag in Podman's store, or a `podman save` tar
--new             the server image built from this tree, the same way
--agent-previous  the static Linux agent (x86_64) of the last release
--agent-older     the static Linux agent of the release before that one

It never downloads anything: images and files that aren't there are listed, and nothing starts. A tar
is loaded only if its names aren't in the store yet, and removed again at the end.

What it does, on a network, volumes and containers of its own (`mydm-updrill-*`):

1. starts the last release against an empty PostgreSQL 17, sets up keys and CAs (lab-setup.sh), adds
   sample data (accounts, a session, an API token, device users, a file) and enrolls both agents;
2. takes an encrypted backup;
3. upgrades to the new image and checks it;
4. goes back to the last release on the upgraded database and checks that;
5. runs deploy/mdm-host-update.sh itself: a database backup that fails (nothing may change), a new
   image that never becomes ready (it must put the last release back) and the real one (forward again);
6. restores the backup of step 2 into a second, empty database and starts the last release on it.

Checked after each change of image: every service runs, the migrations, every row of the tables that
must not change (compared with a copy taken before), the audit chain, the session from before, the API
token, a new sign-in, no database errors in the log, and both agents: a new signed policy version is
applied and reported, and a signed command is carried out.

The host updater reaches containers through a small stand-in for `podman compose` that starts, dumps
and "pulls" only the drill's own containers and images. One loopback port inside the Podman machine is
used (DRILL_PORT, default 25170). SOAK is how many seconds each release runs before its log is read
(default 75, so the jobs that run every minute have run once). Needs about 3 GB of memory. Run it
behind the build lock like every heavy job (AGENTS.md "Build limits").

Prints PASS / FAIL lines and a total; removes everything at the end (`--keep` leaves it).
"""
import argparse
import base64
import glob
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
P = "mydm-updrill"
NET, DB, DB2, MDM, TOOL = P, f"{P}-db", f"{P}-db2", f"{P}-mdm", f"{P}-tool"
AGENTS = {"previous": f"{P}-agent-previous", "older": f"{P}-agent-older"}
VOLUMES = [f"{P}-{v}" for v in ("pgdata", "pgdata2", "data", "data2", "backups", "keys")]
WORK = f"/var/tmp/{P}"  # in the Podman machine: secrets (root only), table copies, the updater's folder
STATE = "/var/lib/mydm-drill"
PORT = int(os.environ.get("DRILL_PORT", "25170"))
SOAK = int(os.environ.get("SOAK", "75"))
BROKEN = "99.1.1"  # the version of the update that never becomes ready
CA_DIR = "/usr/local/share/ca-certificates"

# Columns of rows that no upgrade may change or drop. Rows added later are fine.
KEPT = {
    "audit_log": "id, hash_version, tenant_id, at, actor, action, target, detail, prev_hash, hash",
    "policies": "id, tenant_id, name",
    "policy_versions": "tenant_id, policy_id, version, payload_sha256, envelope, kid",
    "group_manifests": "tenant_id, group_id, revision, envelope, kid",
    "key_manifests": "tenant_id, version, body, kid, signature",
    "signing_keys": "id, tenant_id, role, version, kid, algorithm, public_key, status",
    "cert_authorities": "id, tenant_id, role, status, cert_pem",
    "issued_certs": "sha256, tenant_id, device_id, serial_hex, not_after, revoked_at",
    "device_groups": "id, tenant_id, name",
    "devices": "id, tenant_id, platform, status, device_group_id, enrolled_at",
    "device_commands": "id, tenant_id, device_id, type, envelope, kid",
    "device_reports": "id, tenant_id, device_id, merged_policy_sha256, settings",
    "end_users": "id, tenant_id, username, display_name, email",
    "admin_users": "id, tenant_id, username, password_hash, role",
    "admin_sessions": "id, tenant_id, token_hash, subject, role, expires_at, revoked_at",
    "api_tokens": "id, tenant_id, name, token_hash, role, expires_at, revoked_at",
    "content_blobs": "tenant_id, sha256, size, media_type",
    "server_setting_versions": "id, tenant_id, key, version, value",
}

passed = failed = 0


def ok(cond, what, detail=""):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what + (f" ({detail})" if detail and not cond else ""), flush=True)
    return bool(cond)


def note(text):
    print("  " + text, flush=True)


class Stop(Exception):
    """The drill can't go on; what follows would only repeat the same failure."""


def need(cond, what, detail=""):
    if not ok(cond, what, detail):
        raise Stop(what)


# ---- running things ----

def host(script, timeout=900):
    """Run a shell script in the Podman machine (on Linux: here). The script goes in on standard
    input, so nothing in it shows in a process list. Returns (exit code, output, errors)."""
    shell = ["sh"] if os.name != "nt" else ["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "-e", "sh"]
    # In braces, so the shell has read all of it before anything in it can read standard input.
    r = subprocess.run(shell, input=("{\n" + script + "\n} </dev/null\n").encode(), capture_output=True, timeout=timeout)
    return r.returncode, r.stdout.decode(errors="replace").strip(), r.stderr.decode(errors="replace").strip()


def b64(data):
    return base64.b64encode(data if isinstance(data, bytes) else data.encode()).decode()


def ct(name, script, timeout=900):
    """Run a shell script in a container; output and errors together. No secrets in the script."""
    _, out, err = host(f"podman exec {name} sh -c \"$(printf %s '{b64(script)}' | base64 -d)\" 2>&1", timeout)
    return out or err


def put(path, data, container=None):
    """Write a root-only file in the Podman machine or a container."""
    write = f"umask 077; cat > {path}"
    into = f"podman exec -i --user root {container} sh -c '{write}'" if container else f"( {write} )"
    code, _, err = host(f"printf %s '{b64(data)}' | base64 -d | {into}")
    if code:
        raise Stop(f"could not write {path}: {err}")


def wslpath(p):
    p = os.path.abspath(p)
    return p if os.name != "nt" else "/mnt/" + p[0].lower() + p[2:].replace("\\", "/")


def sql(query, db=DB):
    code, out, err = host(f"printf %s '{b64(query)}' | base64 -d | podman exec -i {db} psql -X -U mdm -d mdm -tA -v ON_ERROR_STOP=1 -f -")
    return out if code == 0 else f"ERROR {err}"


def call(method, path, body=None, auth="admin", content_type="application/json"):
    """An admin API call from the tool container; the credential is in a file there."""
    data = b"" if body is None else body if isinstance(body, bytes) else json.dumps(body).encode()
    send = "" if body is None else f"-H 'Content-Type: {content_type}' --data-binary @-"
    who = f"-H @/work/{auth}.hdr" if auth else ""
    code, out, err = host(f"printf %s '{b64(data)}' | base64 -d | podman exec -i {TOOL} curl -sS -m 60 -X {method} {who} {send} "
                          f"-w '\\n%{{http_code}}' 'http://mdm:8080{path}'")
    if code:
        return 0, err
    text, _, status = out.rpartition("\n")
    try:
        return int(status), (json.loads(text) if text.strip() else None)
    except ValueError:
        return int(status) if status.isdigit() else 0, text[:300]


def api(method, path, body=None, auth="admin"):
    status, answer = call(method, "/api/v1" + path, body, auth)
    if not 200 <= status < 300:
        raise Stop(f"{method} {path} answered {status}: {str(answer)[:300]}")
    return answer


def items(answer):
    return answer.get("items", []) if isinstance(answer, dict) else answer or []


def wait(what, f, seconds=180, every=3):
    end = time.time() + seconds
    while time.time() < end:
        r = f()
        if r:
            return r
        time.sleep(every)
    note(f"(timed out waiting for {what})")
    return None


def down():
    host(f"podman rm -f -t 5 {MDM} {TOOL} {' '.join(AGENTS.values())} {DB} {DB2} >/dev/null 2>&1; "
         f"podman volume rm -f {' '.join(VOLUMES)} >/dev/null 2>&1; podman network rm -f {NET} >/dev/null 2>&1; rm -rf {WORK}")


# ---- what must be there first ----

def image(given, what, missing, loaded):
    """The image to run for a tag or a `podman save` tar; adds to `missing` what isn't there."""
    if not given:
        missing.append(f"{what}: not given")
        return None
    if not os.path.isfile(given):
        if host(f"podman image exists '{given}'")[0]:
            missing.append(f"{what}: no image {given} in Podman's store, and no such file")
            return None
        return given
    try:
        with tarfile.open(given) as t:
            m = json.load(t.extractfile("manifest.json"))[0]
    except (KeyError, tarfile.TarError, OSError, ValueError):
        missing.append(f"{what}: {given} is not a `podman save` archive (docker-archive format)")
        return None
    ident = os.path.basename(m["Config"]).split(".")[0]
    if host(f"podman image exists {ident}")[0] == 0:
        return ident
    taken = [n for n in m.get("RepoTags") or [] if host(f"podman image exists '{n}'")[0] == 0]
    if taken:
        missing.append(f"{what}: loading {given} would take the name {taken[0]} from another image; load it yourself and give its tag")
        return None
    loaded.append((given, ident))
    return ident


def prepare(a):
    """Everything that must be there, checked before anything starts."""
    missing, loaded = [], []
    code, _, err = host("podman --version && command -v curl gzip comm")
    if code:
        sys.exit(f"Podman, curl, gzip and comm are needed in the Podman machine: {err}")
    prev = image(a.previous, "--previous (last release's server image)", missing, loaded)
    new = image(a.new, "--new (server image built from this tree)", missing, loaded)
    pg = image(a.postgres, "--postgres (PostgreSQL 17)", missing, loaded)
    for given, what in ((a.agent_previous, "--agent-previous (last release's static Linux agent)"),
                        (a.agent_older, "--agent-older (static Linux agent of the release before)")):
        if not given:
            missing.append(f"{what}: not given")
        elif not os.path.isfile(given):
            missing.append(f"{what}: no file {given}")
        else:
            with open(given, "rb") as f:
                if f.read(4) != b"\x7fELF":
                    missing.append(f"{what}: {given} is not a Linux program")
    if host("[ -e /etc/mdm/host-update.conf ]")[0] == 0:
        missing.append("the Podman machine has its own /etc/mdm/host-update.conf, which the host updater would read: move it away first")
    if missing:
        print("Missing, nothing was started (the drill never downloads):\n  - " + "\n  - ".join(missing))
        sys.exit(2)
    return prev, new, pg, loaded


# ---- the server ----

def run_command(img, name=MDM, env="server.env", data=f"{P}-data", extra="", args=""):
    """The shell commands that (re)start the server from an image."""
    return (f"podman rm -f -t 20 {name} >/dev/null 2>&1\n"
            f"exec podman run -d --pull=never --name {name} --network {NET} --network-alias mdm --memory 1536m "
            f"-p 127.0.0.1:{PORT}:8080 -v {data}:/var/lib/mdm -v {P}-backups:/backups "
            f"--env-file {WORK}/{env} {extra} {img} {args}\n")


def start(img, **kw):
    code, _, err = host("(\n" + run_command(img, **kw) + ")")
    if code:
        raise Stop(f"the server container did not start: {err}")
    return ready()


def ready(seconds=300):
    """The status page once every service runs and devices can connect, or None."""
    def f():
        s, st = call("GET", "/system/v1/status")
        good = (s == 200 and isinstance(st, dict) and st.get("state") == "running" and st.get("version")
                and st.get("services") and all(x["running"] and not x["failing"] for x in st["services"]))
        # The device API starts its TLS listener a moment after the process runs.
        return st if good and "v1" in ct(TOOL, "curl -sk -m 10 https://mdm:8443/device/discovery") else None
    st = wait("the server", f, seconds)
    if not st:
        note(host(f"podman logs --tail 40 {MDM} 2>&1")[1])
    return st


def snapshot(name, db=DB):
    """Copy the rows that must not change into files; returns the tables that are empty."""
    script = f"mkdir -p {WORK}/{name}\n"
    for table, cols in KEPT.items():
        script += (f"podman exec {db} psql -X -q -U mdm -d mdm -c 'COPY (SELECT {cols} FROM {table}) TO STDOUT' "
                   f"> {WORK}/{name}/{table}.raw || echo 'FAILED {table}'\n"
                   f"LC_ALL=C sort {WORK}/{name}/{table}.raw > {WORK}/{name}/{table}; rm {WORK}/{name}/{table}.raw\n"
                   f"[ -s {WORK}/{name}/{table} ] || echo 'empty {table}'\n")
    _, out, err = host(script)
    return [x for x in (out + "\n" + err).splitlines() if x.strip()]


def changed(before, after):
    """Tables with rows of `before` that are gone or different in `after`."""
    _, out, _ = host("\n".join(f"echo {t} $(LC_ALL=C comm -23 {WORK}/{before}/{t} {WORK}/{after}/{t} | wc -l)" for t in KEPT))
    counts = dict(x.split() for x in out.splitlines() if len(x.split()) == 2)
    return [f"{t}: {counts.get(t, '?')}" for t in KEPT if counts.get(t) != "0"]


def migrations(db=DB):
    out = sql("SELECT version FROM _sqlx_migrations WHERE success ORDER BY version", db)
    return [int(x) for x in out.split()] if not out.startswith("ERROR") else []


# ---- devices ----

class Drill:
    def __init__(self):
        self.version = 0
        self.last_hash = None
        self.merged = {}

    def enroll(self, group, ca):
        self.devices = {}
        for which, box in AGENTS.items():
            t = api("POST", "/enrollment-tokens", {"platform": "linux", "device_group_id": group})
            put("/root/token", t["token"], box)
            out = ct(box, f"/opt/mydm-agent --dir {STATE} enroll --server https://mdm:8443 --token-file /root/token --ca-sha256 {ca} 2>&1 | tail -3; rm -f /root/token")
            dev = ct(box, f"sed -n 's/.*\"device_id\": *\"\\([^\"]*\\)\".*/\\1/p' {STATE}/state.json | head -n1")
            need(len(dev) == 36, f"the {which} release's agent enrolled over TLS", out[-300:])
            self.devices[which] = dev

    def publish(self):
        """A new policy version that trusts another test CA; returns that file's name part."""
        self.version += 1
        der = base64.b64decode(ct(TOOL, "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null "
                                        f"-subj '/O=MyDM drill/CN=Drill CA {self.version}' -days 30 -outform DER 2>/dev/null | base64 -w0"))
        setting = {"type": "desktop.ca_certificates@1", "id": "drill",
                   "value": {"certificates": [{"name": f"Drill CA {self.version}", "x509": b64(der)}]}}
        v = api("POST", f"/policies/{self.policy}/versions", {"settings": [setting]})["version"]
        api("PUT", f"/device-groups/{self.group}/policies", {"assignments": [{"policy_id": self.policy, "version": v, "priority": 10}]})
        return hashlib.sha256(der).hexdigest()[:16]

    def check_agents(self, stage):
        cert = self.publish()
        for which, dev in self.devices.items():
            box = AGENTS[which]
            cmd = api("POST", f"/devices/{dev}/commands", {"type": "sync"})["id"]
            out = ct(box, f"/opt/mydm-agent --dir {STATE} sync 2>&1; echo \"exit $?\"")
            files = ct(box, f"ls {CA_DIR}")
            good = "exit 0" in out and cert in files and (self.last_hash is None or self.last_hash not in files)
            ok(good, f"{stage}: the {which} release's agent verified and applied the new policy version", out[-500:])
            report = max(items(api("GET", f"/devices/{dev}/reports")), key=lambda r: r["received_at"], default={})
            state = next((s.get("state") for s in report.get("settings", []) if s.get("id") == "drill"), None)
            merged = report.get("merged_policy_sha256")
            ok(state in ("applied", "compliant") and merged and merged != self.merged.get(which),
               f"{stage}: its report arrived for that version", f"state {state}, merged {merged}")
            self.merged[which] = merged
            ct(box, f"/opt/mydm-agent --dir {STATE} sync 2>&1")  # an ack may go out with the next round
            done = [c for c in items(api("GET", f"/devices/{dev}/commands")) if c["id"] == cmd]
            ok(done and done[0]["status"] == "done", f"{stage}: it carried out a signed command", str(done)[:300])
        self.last_hash = cert


def sign_in(password):
    """Sign in as the sample account (its second step is off in the drill); the session token."""
    _, c = call("POST", "/api/v1/auth/login", {"username": "drill", "password": password}, auth=None)
    if not isinstance(c, dict) or "challenge" not in c:
        return None
    _, t = call("POST", "/api/v1/auth/login/verify", {"challenge": c["challenge"], "kind": "skip", "code": ""}, auth=None)
    return t.get("token") if isinstance(t, dict) else None


def check_server(stage, st, before, password, blob, db=DB, data=f"{P}-data"):
    """What must hold after every change of image or database."""
    need(st is not None, f"{stage}: every service runs", "see the log above")
    note(f"version {st['version']}")
    after = f"snap-{int(time.time())}"
    trouble = [x for x in snapshot(after, db) if not x.startswith("empty")]
    ok(not trouble, f"{stage}: every checked table can be read", "; ".join(trouble)[:300])
    diff = changed(before, after)
    ok(not diff, f"{stage}: no row of {len(KEPT)} tables is gone or changed", ", ".join(diff))
    audit = api("GET", "/audit?limit=1")
    ok(audit.get("chain_ok") is True, f"{stage}: the audit chain holds", f"first bad entry {audit.get('first_bad_id')}")
    s, me = call("GET", "/api/v1/me", auth="session")
    ok(s == 200 and me.get("role") == "admin", f"{stage}: the session from before still works", f"{s}")
    ok(call("GET", "/api/v1/devices", auth="reader")[0] == 200, f"{stage}: the API token still works")
    ok(sign_in(password), f"{stage}: signing in with the password works")
    _, sums, _ = host(f"podman run --rm --pull=never --network none -v {data}:/d:ro --entrypoint sha256sum {TOOL_IMAGE} "
                      f"/d/content/sha256/{blob[:2]}/{blob[2:4]}/{blob}")
    ok(sums.startswith(blob), f"{stage}: the uploaded file is intact")


def check_log(stage):
    """Database errors a release makes when the schema doesn't fit it. PostgreSQL's notices (INFO), such as
    a policy that "does not exist, skipping" in a migration, are none."""
    time.sleep(SOAK)
    _, out, _ = host(f"podman logs {MDM} 2>&1 | grep -Ei 'permission denied|does not exist|violates|panicked|no column' | grep -v ' INFO' | head -n 5")
    ok(not out, f"{stage}: no database errors in the log after {SOAK} s", out[:600])


# ---- deploy/mdm-host-update.sh ----

# Stands in for podman or docker with compose: the updater's own commands, carried out on the drill's
# containers only. Nothing is pulled; the "pull" succeeds only for the digest the update names.
ENGINE = """#!/bin/sh
D=@WORK@
echo "$*" >> $D/engine.log
case "$1" in
  compose)
    shift
    while :; do case "$1" in -f|--env-file) shift 2 ;; *) break ;; esac; done
    case "$1" in
      exec)
        shift 3   # exec -T db
        if [ -e $D/dump-fails ]; then echo "drill: pg_dump fails" >&2; exit 1; fi
        exec podman exec @DB@ "$@" ;;
      up) exec sh "$D/up-$(sed -n 's/^MDM_VERSION=//p' $D/mdm.env)" ;;
    esac ;;
  pull) grep -qxF "$2" $D/pullable && exit 0 ;;
  tag) exit 0 ;;
esac
echo "drill: unexpected: $*" >&2
exit 1
"""


def host_update(version, digest, seconds):
    """Approve an update as an Owner's click does and run the real updater once."""
    # The console offers only versions of the publisher's signed index, which a drill doesn't have.
    ident = sql("INSERT INTO server_update_requests (id, tenant_id, version, image, digest, from_version, created_by) "
                f"SELECT gen_random_uuid(), id, '{version}', 'mydm-updrill.invalid/mydm', '{digest}', 'drill', 'lab:upgrade-drill' "
                "FROM tenants ORDER BY created_at LIMIT 1 RETURNING id").split("\n")[0]
    if len(ident) != 36:
        raise Stop(f"could not enter the update: {ident}")
    put(f"{WORK}/pullable", f"mydm-updrill.invalid/mydm@{digest}\n")
    code, out, err = host(f"MDM_URL=http://127.0.0.1:{PORT} MDM_UPDATER_TOKEN_FILE={WORK}/updater.token MDM_COMPOSE_DIR={WORK} "
                          f"MDM_ENV_FILE={WORK}/mdm.env MDM_BACKUP_DIR={WORK}/dumps MDM_ENGINE='sh {WORK}/engine' "
                          f"MDM_UPDATE_WAIT={seconds} sh '{wslpath(os.path.join(ROOT, 'deploy', 'mdm-host-update.sh'))}'", timeout=seconds * 3 + 300)
    status, _, message = sql(f"SELECT status || '|' || coalesce(message, '') FROM server_update_requests WHERE id = '{ident}'").partition("|")
    note(f"updater ended with {code}: {status}: {message}")
    return code, status, (out + "\n" + err)[-900:]


def env_version():
    return host(f"sed -n 's/^MDM_VERSION=//p' {WORK}/mdm.env")[1]


def host_updates(prev, new, old_version, new_version):
    digest = lambda c: "sha256:" + c * 64
    put(f"{WORK}/engine", ENGINE.replace("@WORK@", WORK).replace("@DB@", DB))
    put(f"{WORK}/mdm.env", f"MDM_VERSION={old_version}\n")
    put(f"{WORK}/up-{old_version}", run_command(prev))
    put(f"{WORK}/up-{new_version}", run_command(new))
    # The new image, but its services can't be started: the status page answers, the API never does.
    put(f"{WORK}/up-{BROKEN}", run_command(new, extra="-e MDM_BIN_DIR=/nonexistent"))

    host(f"touch {WORK}/dump-fails")
    began = host(f"podman inspect -f '{{{{.Id}}}}' {MDM}")[1]
    code, status, log = host_update(BROKEN, digest("a"), 60)
    host(f"rm -f {WORK}/dump-fails")
    ok(code and status == "failed" and env_version() == old_version
       and host(f"podman inspect -f '{{{{.Id}}}}' {MDM}")[1] == began,
       "host updater: without a database backup nothing changes and the update is reported failed", log)

    code, status, log = host_update(BROKEN, digest("b"), 120)
    ok(code and status == "rolled_back" and env_version() == old_version,
       "host updater: a new image that never becomes ready is rolled back by itself", log)
    st = ready()
    ok(st and st["version"] == old_version, "host updater: the last release runs again", str(st and st["version"]))
    ok(host(f"f=$(ls -t {WORK}/dumps/*.sql.gz | head -n1) && gzip -t \"$f\" && gzip -dc \"$f\" | tail -n 20 | grep -q 'database dump complete'")[0] == 0,
       "host updater: its database dump is complete")

    code, status, log = host_update(new_version, digest("c"), 300)
    ok(code == 0 and status == "done" and env_version() == new_version, "host updater: the real update is done and reported", log)
    actions = sql("SELECT string_agg(action, ' ' ORDER BY id) FROM audit_log WHERE action LIKE 'server_update.%'").split()
    ok(actions == ["server_update.started", "server_update.failed", "server_update.started", "server_update.rolled_back",
                   "server_update.started", "server_update.done"], "host updater: every step is in the audit log", " ".join(actions))


# ---- the drill ----

def start_db(name, volume, pg):
    code, _, err = host(f"podman run -d --pull=never --name {name} --network {NET} --memory 512m -v {volume}:/var/lib/postgresql/data "
                        f"--env-file {WORK}/db.env {pg}")
    if code:
        raise Stop(f"PostgreSQL did not start: {err}")
    # The image starts PostgreSQL once without a network address to set it up: ask over TCP.
    need(wait("PostgreSQL", lambda: "accepting" in ct(name, "pg_isready -h 127.0.0.1 -U mdm"), 90, 2), f"PostgreSQL is up ({name})")


def drill(a, prev, new, pg):
    rand = lambda n=24: base64.urlsafe_b64encode(os.urandom(n)).decode().rstrip("=")
    dbpass, admin, kek, password = rand(), rand(32), "kek-1:" + rand(32), rand(18)
    host(f"umask 077; mkdir -p {WORK}/dumps; podman network create {NET} >/dev/null")
    put(f"{WORK}/db.env", f"POSTGRES_USER=mdm\nPOSTGRES_PASSWORD={dbpass}\nPOSTGRES_DB=mdm\n")
    put(f"{WORK}/updater.token", admin + "\n")
    start_db(DB, f"{P}-pgdata", pg)
    # Tools and agents run in containers of the same image: it has curl, openssl and Debian's CA store.
    # DMI is hidden so two containers on one machine never look like the same hardware.
    for name, more in [(TOOL, f"-v {P}-keys:/keys -v '{wslpath(HERE)}':/deploy:ro")] + [(n, "") for n in AGENTS.values()]:
        code, _, err = host(f"podman run -d --pull=never --name {name} --hostname {name} --network {NET} --memory 256m --user root --no-healthcheck "
                            f"--security-opt mask=/sys/class/dmi/id:/sys/devices/virtual/dmi --entrypoint sleep {more} {TOOL_IMAGE} infinity")
        if code:
            raise Stop(f"container {name} did not start: {err}")
    for which, given in (("previous", a.agent_previous), ("older", a.agent_older)):
        host(f"podman cp '{wslpath(given)}' {AGENTS[which]}:/opt/mydm-agent")
        out = ct(AGENTS[which], "chmod 755 /opt/mydm-agent; /opt/mydm-agent --version")
        need("mydm-agent" in out or "mdm-agent" in out, f"the {which} release's agent runs: {out[:80]}")
    ct(TOOL, "mkdir -p -m 700 /work")
    put("/work/admin", admin, TOOL)
    put("/work/admin.hdr", f"Authorization: Bearer {admin}\n", TOOL)
    recipient = ct(TOOL, "mdm-keytool backup-key-new --kid backup-1 --out /keys/backup-1.txt 2>/dev/null | sed -n 's/^MDM_BACKUP_RECIPIENTS = //p'")
    need(recipient.startswith("backup-1:age1"), "backup key made (age)", recipient[:200])

    def server_env(database, ca):
        return (f"MDM_DATABASE_URL=postgres://mdm:{dbpass}@{database}:5432/mdm\nMDM_KEK={kek}\nMDM_ADMIN_TOKENS={admin}\n"
                "MDM_PUBLIC_URL=https://mdm:8443\nMDM_DEVICE_TLS_LISTEN=0.0.0.0:8443\nMDM_TLS_NAMES=mdm\n"
                f"MDM_BACKUP_DIR=/backups\nMDM_BACKUP_RECIPIENTS={recipient}\n"
                "MDM_STAGING=off\nMDM_DEFAULT_FEEDS=none\n" + (f"MDM_CA_SHA256={ca}\n" if ca else ""))

    print("== the last release, with sample data", flush=True)
    put(f"{WORK}/server.env", server_env(DB, ""))
    # Before the CAs exist mdm-device waits or restarts, so only the API is waited for here.
    host("(\n" + run_command(prev) + ")")
    need(wait("the API", lambda: call("GET", "/api/v1/me")[0] == 200, 300), "the last release's API answers on an empty database",
         host(f"podman logs --tail 30 {MDM} 2>&1")[1][-1500:])
    note(ct(TOOL, "API=http://mdm:8080 ADMIN=$(cat /work/admin) LAB=/keys/lab KEYTOOL=/usr/local/bin/mdm-keytool sh /deploy/lab-setup.sh 2>&1 | tail -n 2"))
    ca = ct(TOOL, "cat /keys/lab/ca_sha256.txt")
    need(len(ca) == 64, "trust root, key manifest, signing keys and CAs set up", ca[:200])
    put(f"{WORK}/server.env", server_env(DB, ca))
    st = start(prev)
    need(st, "the last release runs with TLS for devices")
    old_version = st["version"]
    note(f"version {old_version}")

    api("PATCH", "/settings", {"values": {"auth.require_second_factor": False, "backup.verify_every_run": True}})
    api("POST", "/users", {"username": "drill", "role": "admin", "password": password})
    for i in range(1, 4):
        api("POST", "/end-users", {"username": f"drill.person{i}", "display_name": f"Drill Person {i}", "email": f"person{i}@example.org"})
    token = api("POST", "/api-tokens", {"name": "drill reader", "role": "read_only", "ttl_days": 2})["token"]
    put("/work/reader.hdr", f"Authorization: Bearer {token}\n", TOOL)
    session = sign_in(password)
    need(session, "the sample account signs in")
    put("/work/session.hdr", f"Authorization: Bearer {session}\n", TOOL)
    payload = os.urandom(4096)
    status, answer = call("POST", "/api/v1/content", payload, content_type="application/octet-stream")
    blob = hashlib.sha256(payload).hexdigest()
    need(status == 201 and answer.get("sha256") == blob, "a file uploaded", str(answer)[:200])

    d = Drill()
    d.group = api("POST", "/device-groups", {"name": "Drill"})["id"]
    d.policy = api("POST", "/policies", {"name": "Drill"})["id"]
    d.enroll(d.group, ca)
    d.check_agents("last release")
    ok(api("GET", "/audit?limit=1").get("chain_ok") is True, "last release: the audit chain holds")

    print("== backup before the upgrade", flush=True)
    empty = snapshot("before-backup")
    need(not empty, f"sample data in all {len(KEPT)} checked tables", "; ".join(empty)[:300])
    api("POST", "/backups/run", {})
    b = wait("the backup", lambda: next((x for x in items(api("GET", "/backups"))[:1] if x["status"] != "running"), None), 300)
    need(b and b["status"] == "done" and b["verified_at"], "backup taken, encrypted and checked by a trial restore", str(b)[:300])
    old_migrations = migrations()

    print("== upgrade", flush=True)
    st = start(new)
    check_server("upgrade", st, "before-backup", password, blob)
    new_version = st["version"]
    # The part after "+" doesn't count: the server offers its host no update to the same version.
    ok(new_version.split("+")[0] != old_version.split("+")[0], "the new image is of another day than the last release", new_version)
    here = {int(os.path.basename(f).split("_")[0]) for f in glob.glob(os.path.join(ROOT, "server", "crates", "mdm-db", "migrations", "*.sql"))}
    new_migrations = migrations()
    ok(here <= set(new_migrations) and set(old_migrations) <= set(new_migrations),
       f"upgrade: every migration of this tree ran ({len(new_migrations) - len(old_migrations)} new)",
       f"not applied: {sorted(here - set(new_migrations))[:5]}; is --new built from this tree?")
    d.check_agents("upgrade")
    check_log("upgrade")

    print("== back to the last release on the upgraded database", flush=True)
    snapshot("before-rollback")
    st = start(prev)
    check_server("rollback", st, "before-rollback", password, blob)
    ok(st["version"] == old_version, "rollback: the last release's version runs", st["version"])
    ok(migrations() == new_migrations, "rollback: the newer migrations stay as they are")
    d.check_agents("rollback")
    check_log("rollback")

    print("== forward again, through deploy/mdm-host-update.sh", flush=True)
    snapshot("before-updater")
    host_updates(prev, new, old_version, new_version)
    st = ready()
    check_server("forward again", st, "before-updater", password, blob)
    ok(st["version"] == new_version, "forward again: the new version runs", st["version"])
    d.check_agents("forward again")
    check_log("forward again")

    print("== the backup restored into an empty database", flush=True)
    host(f"podman rm -f -t 20 {MDM}")
    start_db(DB2, f"{P}-pgdata2", pg)
    put(f"{WORK}/restored.env", server_env(DB2, ca))
    code, _, err = host(f"podman run --rm --pull=never --name {MDM} --network {NET} --memory 512m --user root --env-file {WORK}/restored.env "
                        f"-v {P}-backups:/backups:ro -v {P}-keys:/keys:ro -v {P}-data2:/var/lib/mdm {prev} "
                        f"restore --from /backups/{b['backup_id']} --identity /keys/backup-1.txt")
    need(code == 0, "restore: the last release restores its backup", err[-600:])
    ok(migrations(DB2) == old_migrations, "restore: the database is back at the last release's migrations")
    host(f"podman run --rm --pull=never --user root --network none -v {P}-data2:/d --entrypoint chown {TOOL_IMAGE} -R mdm:mdm /d")
    st = start(prev, env="restored.env", data=f"{P}-data2")
    check_server("restore", st, "before-backup", password, blob, db=DB2, data=f"{P}-data2")
    # The devices are ahead of a restored server: they hold newer policy versions and refuse older
    # ones until newer are published. What matters here is that they still talk to it.
    for which in AGENTS:
        out = ct(AGENTS[which], f"/opt/mydm-agent --dir {STATE} sync 2>&1; echo \"exit $?\"")
        ok("exit 0" in out, f"restore: the {which} release's agent still syncs", out[-400:])
    status, answer = call("POST", f"/api/v1/policies/{d.policy}/versions", {"settings": [{"type": "desktop.password@1", "value": {"min_length": 12}}]})
    ok(status in (200, 201), "restore: a new policy version can be signed with the restored keys", str(answer)[:300])
    check_log("restore")


def main():
    global TOOL_IMAGE
    p = argparse.ArgumentParser(description="Upgrade and rollback drill (lab only); see the top of this file.")
    for o in ("previous", "new", "agent-previous", "agent-older"):
        p.add_argument("--" + o)
    p.add_argument("--postgres", default="docker.io/library/postgres:17")
    for o in ("keep", "check", "down"):
        p.add_argument("--" + o, action="store_true")
    a = p.parse_args()
    if a.down:
        down()
        print("removed")
        return 0
    prev, new, pg, loaded = prepare(a)
    if a.check:
        print("everything the drill needs is there")
        return 0
    down()
    mine = []
    try:
        for path, ident in loaded:
            code, _, err = host(f"podman load -q -i '{wslpath(path)}'", 1800)
            if host(f"podman image exists {ident}")[0]:
                raise Stop(f"loading {path}: exit {code}: {err}")
            mine.append(ident)
        TOOL_IMAGE = new
        drill(a, prev, new, pg)
    except Stop as e:
        ok(False, f"stopped: {e}")
    finally:
        if a.keep:
            print(f"left running; remove with --down (secrets are in {WORK} in the Podman machine)")
        else:
            down()
            for ident in mine:
                host(f"podman rmi {ident}")
    print(f"{passed}/{passed + failed} passed", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
