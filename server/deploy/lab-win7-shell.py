# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: a command channel to a Windows 7 lab VM, which has no OpenSSH and no supported VMware
Tools (lab-win7-vm.sh, lab-win7-setup.ps1). The VM polls this server for commands, runs them as
SYSTEM in Windows PowerShell and posts the output back. Every guest request carries the token from
the VM's config ISO; commands are queued only from this host (loopback).

    python server/deploy/lab-win7-shell.py serve <listen ip>[:port] <token file> <log file>
    python server/deploy/lab-win7-shell.py run "<PowerShell command>" [timeout seconds]

`serve` listens on <listen ip>:8098 for the VM (the VMware NAT host address, e.g. 192.168.243.1; the
port is the one in the setup.ps1 on its config ISO, 8096 for mdm-win81)
and on 127.0.0.1:8097 for `run`, which prints the command's output (ending in `exit=<code>`).
Progress lines the setup script posts go to <log file>.
"""
import http.server
import queue
import sys
import threading
import urllib.parse
import urllib.request

GUEST_PORT, CONTROL_PORT = 8098, 8097


def serve(listen, token_file, log_file):
    token = open(token_file).read().strip()
    jobs = queue.Queue()
    results, done = {}, {}
    counter = [0]
    lock = threading.Lock()

    class Guest(http.server.BaseHTTPRequestHandler):
        def _ok(self):
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            return q if q.get("t", [""])[0] == token else None

        def _send(self, body=b""):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self._ok() is None:
                return self.send_error(404)
            try:
                jid, cmd = jobs.get(timeout=20)
                # Nobody waits any more for what was asked while the VM restarted.
                while jid not in done:
                    jid, cmd = jobs.get(timeout=20)
                self._send(f"{jid}\n{cmd}".encode())
            except queue.Empty:
                self._send()

        def do_POST(self):
            q = self._ok()
            if q is None:
                return self.send_error(404)
            n = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(min(n, 20_000_000)).decode("utf-8", "replace")
            path = urllib.parse.urlparse(self.path).path
            if path == "/log":
                with open(log_file, "a", encoding="utf-8") as f:
                    f.write(body.rstrip() + "\n")
            elif path == "/result":
                jid = int(q.get("id", ["0"])[0])
                waiter = done.get(jid)
                if waiter:
                    results[jid] = body
                    waiter.set()
            self._send()

        def log_message(self, *a):
            pass

    class Control(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            cmd = self.rfile.read(n).decode()
            timeout = float(self.headers.get("X-Timeout", "600"))
            with lock:
                counter[0] += 1
                jid = counter[0]
            done[jid] = threading.Event()
            jobs.put((jid, cmd))
            ok = done[jid].wait(timeout)
            done.pop(jid, None)
            body = (results.pop(jid, "") if ok else "TIMEOUT\nexit=-2").encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    ip, _, port = listen.partition(":")
    g = http.server.ThreadingHTTPServer((ip, int(port or GUEST_PORT)), Guest)
    c = http.server.ThreadingHTTPServer(("127.0.0.1", CONTROL_PORT), Control)
    threading.Thread(target=c.serve_forever, daemon=True).start()
    g.serve_forever()


def run(cmd, timeout=600):
    req = urllib.request.Request(f"http://127.0.0.1:{CONTROL_PORT}/", data=cmd.encode(),
                                 headers={"X-Timeout": str(timeout)}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout + 30) as r:
        return r.read().decode("utf-8", "replace")


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        print(run(sys.argv[2], float(sys.argv[3]) if len(sys.argv) > 3 else 600))
