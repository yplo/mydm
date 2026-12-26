#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the database backup of deploy/mdm-host-update.sh against a real PostgreSQL 17.

Run inside the Podman machine, as root (about a minute):

    wsl -d podman-machine-default -u root -- python3 /mnt/<folder>/server/deploy/lab-host-update-test.py [updater]

The updater runs as it is. Its container engine is a stand-in that passes pg_dump on to a
throwaway PostgreSQL container and only writes down `pull`, `tag` and `up`, and its server is a
stand-in that offers one update. Checked: a good backup restores to the same data and the update
goes on; when the database refuses the login, is down or the connection breaks in the middle
of the dump, the updater stops before it changes anything and reports the failure."""
import http.server, json, os, pathlib, shutil, subprocess, sys, tempfile, threading, time

DB = f"mydm-hostupd-{os.getpid()}"
UPDATER = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else
                       pathlib.Path(__file__).resolve().parents[2] / "deploy/mdm-host-update.sh")
DIGEST = "sha256:" + "a" * 64
work = pathlib.Path(tempfile.mkdtemp(prefix="mydm-hostupd-"))
reports, failed = [], []


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=120, **kw)


def sql(q, db="mdm"):
    r = sh(f"podman exec -i {DB} psql -U postgres -d {db} -qAt -v ON_ERROR_STOP=1", input=q)
    if r.returncode:
        sys.exit("psql: " + r.stderr)
    return r.stdout.strip()


def ok(cond, what, detail=""):
    print(("ok    " if cond else "FAIL  ") + what + ("" if cond else f"  {detail}"), flush=True)
    if not cond:
        failed.append(what)


class Server(http.server.BaseHTTPRequestHandler):
    def answer(self, body):
        data = json.dumps(body, separators=(",", ":")).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        now = (work / "mdm.env").read_text().split("MDM_VERSION=")[1].split()[0]
        if self.path == "/system/v1/status":
            return self.answer({"state": "running", "version": now})
        self.answer({"running": now, "update": {"id": "u1", "version": "26.12.99",
                                                "image": "example.invalid/mydm", "digest": DIGEST}})

    def do_POST(self):
        reports.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.answer({})

    def log_message(self, *a):
        pass


def wait_db():
    for _ in range(60):
        # Over TCP: the first start of the image answers on its socket before it is done.
        if sh(f"podman exec {DB} pg_isready -h 127.0.0.1 -U postgres").returncode == 0:
            return
        time.sleep(1)
    sys.exit("PostgreSQL didn't start")


def update(port):
    """One run of the updater: its exit code, what it asked the engine for, its dumps, its reports."""
    reports.clear()
    (work / "calls").write_text("")
    (work / "mdm.env").write_text("MDM_VERSION=26.12.26\n")
    shutil.rmtree(work / "backups", ignore_errors=True)
    env = {**os.environ, "MDM_URL": f"http://127.0.0.1:{port}", "MDM_ENGINE": str(work / "engine"),
           "MDM_UPDATER_TOKEN_FILE": str(work / "token"), "MDM_COMPOSE_DIR": str(work),
           "MDM_BACKUP_DIR": str(work / "backups"), "MDM_UPDATE_WAIT": "20"}
    r = subprocess.run(["sh", str(work / "updater.sh")], env=env, capture_output=True, text=True, timeout=120)
    files = sorted((work / "backups").iterdir()) if (work / "backups").exists() else []
    return r, (work / "calls").read_text().split("\n")[:-1], files, [x["status"] for x in reports]


def stopped(what, port):
    r, calls, files, said = update(port)
    ok(r.returncode != 0 and said == ["started", "failed"], f"{what}: stops and reports the failure",
       f"exit {r.returncode}, reports {said}")
    ok(calls == [] and "26.12.26" in (work / "mdm.env").read_text(), f"{what}: nothing pulled, started or changed", calls)
    ok(files == [], f"{what}: no useless backup left", [(f.name, f.stat().st_size) for f in files])


def main():
    (work / "updater.sh").write_bytes(UPDATER.read_bytes().replace(b"\r\n", b"\n"))
    (work / "token").write_text("lab-token\n")
    (work / "engine").write_text(f"""#!/bin/sh
case "$*" in
*"exec -T db pg_dump"*) while [ "$1" != pg_dump ]; do shift; done; exec podman exec {DB} "$@" ;;
*) echo "$*" >>{work}/calls ;;
esac
""")
    (work / "engine").chmod(0o755)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]

    r = sh(f"podman run -d --name {DB} --memory 1g -e POSTGRES_HOST_AUTH_METHOD=trust "
           "--tmpfs /var/lib/postgresql/data docker.io/library/postgres:17")
    if r.returncode:
        sys.exit(r.stderr)
    wait_db()
    sql("CREATE ROLE mdm LOGIN SUPERUSER", "postgres")
    sql("CREATE DATABASE mdm OWNER mdm", "postgres")
    sql("""CREATE TABLE devices (id int PRIMARY KEY, name text, info jsonb);
           INSERT INTO devices SELECT g, 'PC ' || g || ' é', jsonb_build_object('n', g) FROM generate_series(1, 20000) g;
           CREATE TABLE history (id bigserial PRIMARY KEY, body text);
           INSERT INTO history (body) SELECT repeat(md5(g::text), 20) FROM generate_series(1, 300000) g;""")
    digest = "SELECT (SELECT md5(string_agg(d::text, ',' ORDER BY id)) FROM devices d) || (SELECT md5(string_agg(md5(h::text), '' ORDER BY id)) FROM history h)"
    before = sql(digest)

    r, calls, files, said = update(port)
    ok(r.returncode == 0 and said == ["started", "done"], "a good backup: the update goes on", f"{r.returncode} {said} {r.stderr}")
    ok(any(c.startswith("pull ") for c in calls) and any(c.endswith("up -d mdm") for c in calls), "a good backup: new image pulled and started", calls)
    ok(len(files) == 1, "a good backup: one file and nothing beside it", files)
    if files:
        sql("CREATE DATABASE restored OWNER mdm", "postgres")
        x = sh(f"gunzip -c {files[0]} | podman exec -i {DB} psql -U mdm -d restored -q -v ON_ERROR_STOP=1")
        ok(x.returncode == 0 and sql(digest, "restored") == before, "a good backup: restores to the same data", x.stderr[:300])
        c = sh(f"gunzip -c {files[0]} | tail -n 5 | grep 'database dump complete'")
        ok(c.returncode == 0, "a good backup: the check in the upgrade notes accepts it")

    # The database refuses the login: pg_dump fails before it writes anything.
    sql("ALTER ROLE mdm NOLOGIN")
    stopped("a refused login", port)
    sql("ALTER ROLE mdm LOGIN")

    # The connection breaks while the big table is being copied: the file is half a backup.
    cut = subprocess.Popen(["podman", "exec", DB, "psql", "-U", "postgres", "-d", "mdm", "-c", """DO $$ BEGIN
        LOOP PERFORM pg_stat_clear_snapshot();
             PERFORM pg_terminate_backend(pid) FROM pg_stat_activity WHERE query LIKE 'COPY public.history%';
             EXIT WHEN FOUND; PERFORM pg_sleep(0.01); END LOOP; END $$"""],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    stopped("a connection cut in the middle", port)
    ok(cut.wait(20) == 0, "a connection cut in the middle: it was cut during the copy")

    sh(f"podman stop -t 5 {DB}")
    stopped("a database that is down", port)


try:
    main()
finally:
    sh(f"podman rm -f -t 2 {DB}")
    shutil.rmtree(work, ignore_errors=True)
print(f"{len(failed)} failed" if failed else "all passed")
sys.exit(1 if failed else 0)
