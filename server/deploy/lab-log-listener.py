# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: receives progress lines that lab VMs POST while they set themselves up, so a VM
without SSH can still be diagnosed. Appends each request body to the given file.

    python server/deploy/lab-log-listener.py 0.0.0.0:8099 <log file>
"""
import http.server
import sys

addr, path = sys.argv[1], sys.argv[2]
host, port = addr.rsplit(":", 1)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(min(n, 1_000_000)).decode("utf-8", "replace")
        with open(path, "a", encoding="utf-8") as f:
            f.write(f"[{self.client_address[0]}] {body}\n")
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):
        pass


http.server.ThreadingHTTPServer((host, int(port)), Handler).serve_forever()
