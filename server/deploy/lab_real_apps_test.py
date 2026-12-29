#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Tests of lab_real_apps.py against a small server on 127.0.0.1; nothing leaves the machine.

    python server/deploy/lab_real_apps_test.py
"""
import contextlib
import hashlib
import http.server
import io
import json
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lab_real_apps as lab  # noqa: E402

PACKAGE, ICON = b"a real package" * 100, "1c" * 32


class Fake(http.server.BaseHTTPRequestHandler):
    """The publisher's site (/files) and the few MyDM routes the script uses."""

    def log_message(self, *a):
        pass

    def answer(self, body, code=200, **headers):
        body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_any(self):
        s, body = self.server.state, self.rfile.read(int(self.headers.get("Content-Length") or 0))
        key = f"{self.command} {self.path}"
        s["asked"].append(key)
        if self.path == "/files/away":
            return self.answer(b"", 302, Location="http://example.invalid/x")
        if self.path.startswith("/files/"):
            return self.answer(s["file"]) if s["file"] is not None else self.answer(b"", 503)
        sha = hashlib.sha256(PACKAGE).hexdigest()
        if key == "POST /apps/android":
            s["uploaded"] = hashlib.sha256(body).hexdigest()
            return self.answer({"app": {"id": "app-1"}, "setting": {"packageName": "org.example", "mdm": {"sha256": s["uploaded"]}}})
        if key == "GET /openapi.json":
            return self.answer({"paths": {} if s["old"] else {"/package-jobs/{package}": {}}})
        if key == f"GET /content/images/{ICON}":
            return self.answer(b"png")
        if key == f"GET /package-jobs/{sha}":
            return self.answer({"done": s["done"], "icon_sha256": s["icon"], "waiting": None}, 200 if s["uploaded"] else 404)
        if key == f"POST /package-jobs/{sha}/run":
            return self.answer({}, 404)
        if key == "GET /apps?limit=500":
            return self.answer([{"id": "app-1", "platform": "android", "identifier": "org.example", "icon_sha256": s["icon"]}])
        if key == "GET /apps/app-1/icon":
            return self.answer(b"png", ETag=s["etag"])
        if key == "GET /policies":
            return self.answer([{"id": "p", "name": lab.POLICY}] if s["versions"] else [])
        if key == "POST /policies":
            return self.answer({"id": "p"})
        if key == "GET /policies/p":
            return self.answer({"versions": [{"version": n + 1} for n in range(len(s["versions"]))]})
        if key == "POST /policies/p/versions":
            settings = json.loads(body)["settings"]
            for x in settings:
                if s["stamp"]:
                    x["value"]["mdm"]["icon"] = {"sha256": s["icon"]}
            s["versions"].append(settings)
            return self.answer({"version": len(s["versions"])})
        if self.path.startswith("/policies/p/versions/"):
            return self.answer({"policy": {"settings": s["versions"][int(self.path.rsplit("/", 1)[1]) - 1]}})
        if self.path.startswith("/device-groups"):
            return self.answer([] if self.command == "GET" else {"id": "g"})
        return self.answer(b"", 404)

    do_GET = do_POST = do_PUT = handle_any


class RealApps(unittest.TestCase):
    def setUp(self):
        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        self.http.state = self.s = {
            "asked": [], "file": PACKAGE, "uploaded": None, "done": True, "icon": ICON,
            "etag": f'"{ICON}-512"', "versions": [], "stamp": True, "old": False,
        }
        threading.Thread(target=self.http.serve_forever, args=(0.01,), daemon=True).start()
        self.base = f"http://127.0.0.1:{self.http.server_port}"
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(self.http.server_close)
        self.addCleanup(self.http.shutdown)
        self.cache = os.path.join(folder.name, "cache")
        self.app = {
            "id": "org.example", "name": "Example", "publisher": "E", "category": "Media", "platform": "android",
            "version": "1", "file": "example.apk", "size": len(PACKAGE),
            "sha256": hashlib.sha256(PACKAGE).hexdigest(), "urls": [self.base + "/files/example.apk"],
        }
        self.server = lab.Server(self.base, "token")

    def quiet(self, f, *a, **kw):
        with contextlib.redirect_stdout(io.StringIO()):
            return f(*a, **kw)

    def files(self, **kw):
        return self.quiet(lab.files, [self.app], self.cache, **kw)

    def seed(self, **kw):
        return self.quiet(lab.seed, self.server, [self.app], self.files(), **kw)

    def assertProblem(self, text, f, *a, **kw):
        with self.assertRaises(lab.Problem) as e:
            f(*a, **kw)
        self.assertIn(text, str(e.exception))

    def test_downloads_once_and_works_offline_from_the_cache(self):
        self.files()
        self.assertEqual(os.listdir(self.cache), ["example.apk"])
        asked = len(self.s["asked"])
        self.files(offline=True)
        self.files()
        self.assertEqual(len(self.s["asked"]), asked)

    def test_a_wrong_hash_stops_and_leaves_nothing(self):
        self.s["file"] = b"x" * len(PACKAGE)
        self.assertProblem("WRONG SHA-256", self.files)
        self.assertEqual(os.listdir(self.cache), [])

    def test_a_larger_or_shorter_file_is_refused(self):
        self.s["file"] = PACKAGE + b"x"
        self.assertProblem("sends more than", self.files)
        self.s["file"] = PACKAGE[:-1]
        self.assertProblem("ended after", self.files)
        self.assertEqual(os.listdir(self.cache), [])

    def test_a_damaged_file_in_the_cache_is_fetched_again(self):
        path = self.files()["org.example"]
        with open(path, "wb") as f:
            f.write(b"y" * len(PACKAGE))
        self.assertProblem("example.apk", self.files, offline=True)
        self.files()
        self.assertEqual(lab.sha256_of(path), self.app["sha256"])

    def test_offline_and_a_dead_site_name_the_missing_files(self):
        self.assertProblem("offline, and not in the cache", self.files, offline=True)
        self.assertEqual(self.s["asked"], [])
        self.s["file"] = None
        self.assertProblem("example.apk (Example 1)", self.files)

    def test_the_next_address_is_tried(self):
        self.app["urls"] = ["http://127.0.0.1:1/gone", self.base + "/files/example.apk"]
        self.assertTrue(self.files()["org.example"])

    def test_only_https_also_after_a_redirect(self):
        self.app["urls"] = ["http://example.invalid/x"]
        self.assertProblem("not an HTTPS address", self.files)
        self.app["urls"] = [self.base + "/files/away"]
        self.assertProblem("without HTTPS", self.files)

    def test_a_time_limit_ends_a_download(self):
        self.assertProblem("not finished after", self.files, seconds=-1)

    def test_seeds_once_and_then_changes_nothing(self):
        self.assertTrue(self.seed())
        self.assertEqual(self.s["uploaded"], self.app["sha256"])
        self.s["asked"].clear()
        self.assertFalse(self.seed())
        self.assertFalse([a for a in self.s["asked"] if a.startswith(("PUT", "POST")) and not a.endswith("/run")])
        self.assertEqual(len(self.s["versions"]), 1)

    def test_an_older_server_reads_icons_at_the_upload(self):
        self.s["old"] = True
        self.assertTrue(self.seed())
        self.assertFalse(self.seed())
        self.assertFalse([a for a in self.s["asked"] if "package-jobs" in a])

    def test_icons_without_an_offer(self):
        icons = self.quiet(lab.package_icons, self.server, [self.app], self.files())
        self.assertEqual((icons, self.s["versions"]), ({"org.example": b"png"}, []))

    def test_own_icons_and_stand_ins(self):
        for etag, own in ((f'"{ICON}-128"', True), (f'W/"{ICON}"', True), ('"material-media"', False), ("", False), (None, False)):
            self.assertEqual(lab.is_own_icon(etag), own, etag)

    def test_a_package_without_an_icon_stops_before_publishing(self):
        self.s["icon"] = None
        self.assertProblem("Example: the server found no icon", self.seed)
        self.assertEqual(self.s["versions"], [])

    def test_a_package_never_read_is_named(self):
        self.s["done"] = False
        self.assertProblem("no real icon after 0 seconds: Example", self.seed, seconds=0)

    def test_a_stand_in_in_the_catalog_is_named(self):
        self.s["etag"] = '"material-media"'
        self.assertProblem("still shows a stand-in for: Example", self.seed)

    def test_a_policy_without_the_icon_is_named(self):
        self.s["stamp"] = False
        self.assertProblem("doesn't carry the real icon of: Example", self.seed)

    def test_the_list_is_complete(self):
        apps = lab.load_list()
        self.assertEqual(len({a["id"] for a in apps}), len(apps))
        for a in apps:
            with self.subTest(a["id"]):
                self.assertRegex(a["sha256"], r"^[0-9a-f]{64}$")
                self.assertTrue(0 < a["size"] < 150_000_000 and a["checksum_from"] and a["publisher"] and a["category"])
                self.assertIn(a["platform"], ("windows", "linux", "android"))
                self.assertEqual(os.path.basename(a["file"]), a["file"])
                for u in a["urls"]:
                    self.assertTrue(u.startswith("https://") and "latest" not in u, u)
        self.assertProblem("nope", lab.load_list, only=["nope"])


if __name__ == "__main__":
    unittest.main()
