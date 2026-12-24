# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: log forwarding (docs/WEB-ADMIN.md "Log forwarding",
docs/design/syslog-and-siem-forwarding.md) from the real mdm-api to a real rsyslog.

    python server/deploy/lab-syslog-test.py build      # mdm-api in rust:1-bookworm
    python server/deploy/lab-syslog-test.py            # the run
    python server/deploy/lab-syslog-test.py --down

`build` is a heavy job: run it through scripts/with-build-lock.ps1 (VOL names another podman volume
that already holds a Linux build). The run starts one debian:bookworm container on the Podman
machine's network with Debian's rsyslog (TLS on 18806, TCP 18807, UDP 18808, all on loopback) and
mdm-api (18805, database mdm_syslog_lab). It checks that

1. the test message arrives over TLS, and a server whose certificate comes from another authority is
   refused;
2. rsyslog reads host, application, message ID, facility and severity from each message, and the
   entries are those of the audit log, none missing;
3. entries written while rsyslog is stopped, or killed in the middle, all arrive once it is back;
4. an entry of more than 8 KB arrives whole over TLS;
5. TCP and UDP work, and CEF;
6. turning it off is the last entry sent.

Prints PASS / FAIL lines and a total; removes the container and database at the end (KEEP=1 not).
"""
import json
import os
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
API = "http://127.0.0.1:18805"
TLS, TCP, UDP = "127.0.0.1:18806", "127.0.0.1:18807", "127.0.0.1:18808"
DB = "mdm_syslog_lab"
CT = "mydm-syslog"
VOL = os.environ.get("VOL", "mydm-syslog-target")
ADMIN = os.urandom(32).hex()
passed = failed = 0

RSYSLOG = """
global(maxMessageSize="64k" workDirectory="/tmp")
global(defaultNetstreamDriverCAFile="/tls/ca.pem" defaultNetstreamDriverCertFile="/tls/server.pem"
       defaultNetstreamDriverKeyFile="/tls/server.key")
module(load="imtcp")
module(load="imudp")
template(name="line" type="string"
         string="%inputname% %hostname% %app-name% %msgid% %syslogfacility% %syslogseverity% %msg%\\n")
ruleset(name="in") { action(type="omfile" file="/tmp/seen.log" template="line") }
input(type="imtcp" port="18806" address="127.0.0.1" name="tls" ruleset="in"
      streamDriver.name="gtls" streamDriver.mode="1" streamDriver.authMode="anon")
input(type="imtcp" port="18807" address="127.0.0.1" name="tcp" ruleset="in")
input(type="imudp" port="18808" address="127.0.0.1" name="udp" ruleset="in")
"""


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def wsl(cmd, timeout=900, stdin=""):
    r = subprocess.run(["wsl", "-d", "podman-machine-default", "-u", "root", "-e", "sh", "-c", cmd],
                       capture_output=True, timeout=timeout, input=stdin.encode())
    return (r.stdout + r.stderr).decode(errors="replace").strip()


def ct(cmd, timeout=900, stdin=""):
    return wsl(f"podman exec -i {CT} sh -c {shlex.quote(cmd)}", timeout, stdin)


def wslpath(p):
    p = os.path.abspath(p).replace("\\", "/")
    return "/mnt/" + p[0].lower() + p[2:]


def build():
    print(wsl("nice -n 10 podman run --rm -e CARGO_BUILD_JOBS=2 -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_TARGET_DIR=/target "
              f"-v {wslpath(ROOT)}:/src -v mydm-cargo:/usr/local/cargo/registry -v {VOL}:/target "
              "-w /src/server docker.io/library/rust:1-bookworm "
              "sh -c 'cargo build --locked -p mdm-api --bins 2>&1 | tail -5'", timeout=10800))


def down():
    wsl(f"podman rm -f {CT} >/dev/null 2>&1; "
        f"podman exec mdm-db psql -U mdm -d mdm -c 'DROP DATABASE IF EXISTS {DB} WITH (FORCE)'")


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {ADMIN}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{path}: HTTP {e.code} {e.read().decode(errors='replace')[:300]}") from e


def settings(**values):
    api("/settings", {"values": {"syslog." + k: v for k, v in values.items()}}, "PATCH")


def wait(f, seconds=60, every=1):
    end = time.time() + seconds
    while time.time() < end:
        if r := f():
            return r
        time.sleep(every)
    return None


def seen():
    """What rsyslog wrote: (input, host, application, message ID, facility, severity, message)."""
    lines = ct("cat /tmp/seen.log 2>/dev/null").splitlines()
    return [tuple(line.split(" ", 6)) for line in lines if line.count(" ") >= 6]


def entries(source=None):
    out = []
    for m in seen():
        if source in (None, m[0]) and m[6].strip().startswith("{"):
            out.append((m, json.loads(m[6])))
    return out


def in_database():
    out = ct_db("SELECT id FROM audit_log ORDER BY id")
    return [int(x) for x in out.split() if x.isdigit()]


def ct_db(sql):
    return wsl(f"podman exec mdm-db psql -U mdm -d {DB} -Atc {shlex.quote(sql)}")


def start_rsyslog():
    ct("rm -f /tmp/rsyslog.pid; rsyslogd -f /etc/lab.conf -i /tmp/rsyslog.pid")


def make(n, what):
    for i in range(n):
        api("/device-groups", {"name": f"{what} {i}"})


def all_arrived(first):
    """Every audit entry from `first` on is in rsyslog's file."""
    got = {e["id"] for _, e in entries() if "id" in e}
    return all(i in got for i in in_database() if i >= first)


if len(sys.argv) > 1:
    {"build": build, "--down": down}[sys.argv[1]]()
    sys.exit(0)

try:
    down()
    wsl(f"podman exec mdm-db psql -U mdm -d mdm -c 'CREATE DATABASE {DB} OWNER mdm'")
    wsl(f"podman run -d --name {CT} --network host -v {VOL}:/target:ro docker.io/library/debian:bookworm sleep infinity")
    ct("apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q "
       "rsyslog rsyslog-gnutls openssl curl ca-certificates >/dev/null 2>&1", timeout=1800)
    ct("mkdir -p /tls && cd /tls && for n in ca other; do openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 "
       "-nodes -days 30 -subj /CN=$n -keyout $n.key -out $n.pem; done; "
       "openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=logs -keyout server.key -out s.csr; "
       "printf 'subjectAltName=IP:127.0.0.1\\nbasicConstraints=CA:FALSE\\n' > ext; "
       "openssl x509 -req -in s.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile ext -out server.pem")
    ct("cat > /etc/lab.conf", stdin=RSYSLOG)
    check = ct("rsyslogd -N1 -f /etc/lab.conf 2>&1 | tail -3")
    start_rsyslog()
    ok(wait(lambda: ct("pgrep rsyslogd"), 10), f"rsyslog runs ({check.splitlines()[-1] if check else ''})")
    ca, other = ct("cat /tls/ca.pem"), ct("cat /tls/other.pem")

    env = (f"MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/{DB} MDM_API_LISTEN=127.0.0.1:18805 "
           f"MDM_ADMIN_TOKENS={ADMIN} MDM_PUBLIC_URL=https://mdm.lab MDM_CONTENT_DIR=/tmp/content MDM_DEFAULT_FEEDS=none")
    ct(f"mkdir -p /tmp/content; {env} nohup /target/debug/mdm-api > /tmp/api.log 2>&1 &")
    up = wait(lambda: "v1" in ct("curl -fsS http://127.0.0.1:18805/api/versions"), 120)
    ok(up, "mdm-api runs")

    # 1. The test message, and certificates.
    settings(address=TLS, transport="tls", ca=other)
    r = api("/syslog/test", {})
    ok(not r["ok"] and "TLS" in r["error"], f"a certificate from another authority is refused ({r['error']})")
    settings(ca="")
    r = api("/syslog/test", {})
    ok(not r["ok"], f"so is one the system doesn't trust ({r['error']})")
    settings(ca=ca)
    r = api("/syslog/test", {})
    ok(r["ok"] and r["confirmed"], "the test message is taken over TLS")
    ok(wait(lambda: any(e.get("test") for _, e in entries("tls")), 15), "and is in rsyslog's file")

    # 2. The audit log.
    settings(enabled=True)
    first = int(ct_db("SELECT max(id) FROM audit_log"))
    make(20, "Live")
    ok(wait(lambda: all_arrived(first), 40), "every entry since it was turned on arrives")
    live = [(m, e) for m, e in entries("tls") if e.get("action") == "device_group.create"]
    ok(live and {m[1:6] for m, _ in live} == {("mdm.lab", "mydm", "device_group.create", "13", "5")},
       f"rsyslog reads host, application, action, facility and severity ({live[0][0][1:6] if live else None})")
    ids = [e["id"] for _, e in entries() if "id" in e]
    ok(ids == sorted(set(ids)) and min(ids) == first, "in order, each once, none from before")
    hashes = dict(x.split("|") for x in ct_db("SELECT id, hash FROM audit_log").split())
    ok(all(hashes[str(e["id"])] == e["hash"] for _, e in entries() if "id" in e), "with the hashes of the audit log")
    warn = [m[5] for m, e in entries() if e.get("detail", {}).get("key") == "syslog.enabled"]
    ok(warn == ["4"], "a change of the forwarding itself is a warning")

    # 3. A log server that goes away.
    ct("kill $(cat /tmp/rsyslog.pid)")
    wait(lambda: not ct("pgrep rsyslogd"), 20)
    make(30, "Away")
    s = wait(lambda: (lambda v: v if v["last_error"] else None)(api("/syslog")), 40)
    ok(s and s["waiting"] >= 1 and s["error_since"], f"while it is stopped entries wait ({s and s['last_error']})")
    start_rsyslog()
    ok(wait(lambda: all_arrived(first), 120), "and arrive when it is back")
    for i in range(3):
        make(15, f"Killed {i}")
        ct("kill -9 $(cat /tmp/rsyslog.pid)")
        make(15, f"Dead {i}")
        start_rsyslog()
    ok(wait(lambda: all_arrived(first), 400, 3), "nothing is lost when it is killed three times")
    s = wait(lambda: (lambda v: v if v["waiting"] == 0 and not v["last_error"] else None)(api("/syslog")), 60)
    ok(s is not None, "then nothing waits and no error is left")

    # 4. A long entry: the authority's certificate, many times over.
    settings(ca="\n".join([ca] * 16))
    big = wait(lambda: [len(m[6]) for m, e in entries("tls") if len(m[6]) > 8192 and "detail_left_out" not in m[6]], 90)
    ok(big, f"an entry of {big and big[0]} bytes arrives whole over TLS")
    settings(ca=ca)

    # 5. TCP, UDP and CEF.
    for name, address in (("tcp", TCP), ("udp", UDP)):
        settings(address=address, transport=name)
        time.sleep(7)  # until the next look at the settings, entries go to the previous server
        make(3, name)
        ok(wait(lambda: any(e.get("action") == "device_group.create" for _, e in entries(name)), 60), f"{name.upper()} works")
    settings(format="rfc5424_cef")
    time.sleep(7)
    make(1, "CEF")
    cef = wait(lambda: [m[6] for m in seen() if m[6].strip().startswith("CEF:0|MyDM|MyDM|") and "device_group.create" in m[6]], 60)
    ok(cef, f"CEF works ({cef and cef[0].strip()[:90]}...)")

    # 6. Off.
    settings(enabled=False)
    last = wait(lambda: [m for m in seen()[-1:] if "syslog.enabled" in m[6]], 30)
    ok(last, "turning it off is the last entry sent")
    count = len(seen())
    make(3, "After")
    time.sleep(12)
    ok(len(seen()) == count, "and nothing follows")
    ok("panicked" not in ct("cat /tmp/api.log"), "mdm-api never panicked")
finally:
    if failed:
        print(ct("grep -i syslog /tmp/api.log | tail -15; tail -3 /tmp/api.log"))
    if not os.environ.get("KEEP"):
        down()
print(f"{passed}/{passed + failed} passed")
sys.exit(1 if failed else 0)
