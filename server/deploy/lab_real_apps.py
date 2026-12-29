#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: real apps with their real icons on a lab or demo server (docs/LAB-SETUP.md, "Pictures
for the guides").

Gets the packages of lab-real-apps.json from their publishers, checks their SHA-256, uploads them,
offers them to the device group "Real apps (lab)" and waits until the server has read every icon.
Running it again changes nothing. A downloaded package is never run on this PC.

    sh server/deploy/lab.sh apps <topic>                      # the lab server of a worktree
    python server/deploy/lab_real_apps.py --api http://127.0.0.1:8080/api/v1 --token-file .lab/admin.txt

    --only 7-zip,vlc    these apps only        --offline     from the cache, no download
    --cache <folder>    the cache folder       --download    fill the cache and stop
    --list              the apps and whether they are in the cache

Cache folder: --cache, MDM_APP_CACHE, else mydm-app-cache in E:\\BuildCache where that exists, else
the user's cache folder. Exit code 0 only when every app shows its own icon. lab-store-seed.py and
lab-docs-icons-seed.py use the same functions.
"""
import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
LIST = os.path.join(HERE, "lab-real-apps.json")
STORE_SCHEMA = os.path.join(HERE, "..", "..", "schema", "settings", "desktop.store_app@1.schema.json")
GROUP = POLICY = "Real apps (lab)"
HASH = re.compile(r"[0-9a-f]{64}")


class Problem(Exception):
    """Something to tell the person who ran this; ends the run with exit code 1."""


def load_list(path=LIST, only=None):
    with open(path, encoding="utf-8") as f:
        apps = json.load(f)["apps"]
    if only:
        unknown = set(only) - {a["id"] for a in apps}
        if unknown:
            raise Problem(f"not in {os.path.basename(path)}: {', '.join(sorted(unknown))}")
        apps = [a for a in apps if a["id"] in only]
    return apps


# ---- Cache and downloads ---------------------------------------------------------------------


def cache_folder(given=None):
    if given or os.environ.get("MDM_APP_CACHE"):
        return given or os.environ["MDM_APP_CACHE"]
    for build_cache in ("E:\\BuildCache", "/mnt/e/BuildCache"):
        if os.path.isdir(build_cache):
            return os.path.join(build_cache, "mydm-app-cache")
    base = os.environ.get("LOCALAPPDATA") if os.name == "nt" else os.environ.get("XDG_CACHE_HOME")
    return os.path.join(base or os.path.join(os.path.expanduser("~"), ".cache"), "mydm-app-cache")


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for part in iter(lambda: f.read(1 << 20), b""):
            h.update(part)
    return h.hexdigest()


def cached(app, cache):
    """The app's file in the cache, or None. A damaged one is deleted, so it is downloaded again."""
    path = os.path.join(cache, app["file"])
    if not os.path.isfile(path):
        return None
    if os.path.getsize(path) == app["size"] and sha256_of(path) == app["sha256"]:
        return path
    print(f"{app['file']} in the cache is damaged: deleted", flush=True)
    os.remove(path)
    return None


def _allowed(url):
    u = urllib.parse.urlsplit(url)
    return u.scheme == "https" or (u.scheme == "http" and u.hostname == "127.0.0.1")


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _allowed(newurl):
            raise Problem(f"redirected to an address without HTTPS: {newurl[:200]}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(app, cache, seconds=900):
    """Fetch the app into the cache. The file gets its name only once its SHA-256 is right."""
    os.makedirs(cache, exist_ok=True)
    path = os.path.join(cache, app["file"])
    part = f"{path}.{os.getpid()}.part"
    opener = urllib.request.build_opener(_Redirects)
    failures = []
    for url in app["urls"]:
        if not _allowed(url):
            raise Problem(f"{app['name']}: {url} is not an HTTPS address")
        end, h, got = time.monotonic() + seconds, hashlib.sha256(), 0
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "mydm-lab"})
            with opener.open(req, timeout=60) as r, open(part, "wb") as f:
                # read1: what has arrived, so that a slow server can't get around the time limit.
                while chunk := r.read1(1 << 16):
                    got += len(chunk)
                    if got > app["size"]:
                        raise Problem(f"{app['name']}: {url} sends more than the {app['size']} bytes in the list")
                    if time.monotonic() > end:
                        raise TimeoutError(f"not finished after {seconds} seconds")
                    f.write(chunk)
                    h.update(chunk)
            if got < app["size"]:
                raise OSError(f"ended after {got} of {app['size']} bytes")
            if h.hexdigest() != app["sha256"]:
                raise Problem(
                    f"{app['name']}: WRONG SHA-256 from {url}\n  expected {app['sha256']}\n  got      {h.hexdigest()}\n"
                    "  The file was deleted and nothing was uploaded."
                )
            os.replace(part, path)
            return path
        except (OSError, urllib.error.URLError) as e:
            failures.append(f"{url}: {e}")
        finally:
            if os.path.exists(part):
                os.remove(part)
    raise OSError("; ".join(failures))


def files(apps, cache, offline=False, seconds=900):
    """Every app's file by its ID, downloaded where the cache lacks it."""
    out = {a["id"]: cached(a, cache) for a in apps}
    failures = []
    for a in apps:
        if out[a["id"]]:
            continue
        if offline:
            failures.append(f"  {a['file']} ({a['name']} {a['version']})")
            continue
        print(f"downloading {a['name']} {a['version']} ({a['size'] / 1e6:.0f} MB)", flush=True)
        try:
            out[a["id"]] = download(a, cache, seconds)
        except OSError as e:
            failures.append(f"  {a['file']} ({a['name']} {a['version']}): {e}")
    if failures:
        why = "offline, and not in the cache" if offline else "not in the cache, and the download failed"
        raise Problem(f"{why} ({cache}):\n" + "\n".join(failures))
    return out


# ---- Server ----------------------------------------------------------------------------------


class Server:
    def __init__(self, api, token):
        self.api, self._token, self._jobs = api.rstrip("/"), token, None

    def open(self, path, body=None, method=None, data=None, filename=None):
        headers = {"Authorization": "Bearer " + self._token}
        if data is not None:
            headers |= {"Content-Type": "application/octet-stream", "X-Filename": filename}
        elif body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        req = urllib.request.Request(self.api + path, data=data, headers=headers, method=method)
        try:
            return urllib.request.urlopen(req, timeout=300)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise Problem(f"{path}: {e.code} {e.read().decode(errors='replace')[:400]}") from None
        except OSError as e:
            raise Problem(f"{self.api} does not answer: {e}") from None

    def reads_later(self):
        """Whether the server reads icons in the background and says so at /package-jobs. Looked up
        in its API description: asking for an address a server doesn't know can get this PC banned."""
        if self._jobs is None:
            with self.open("/openapi.json") as r:
                self._jobs = b"/package-jobs/" in r.read()
        return self._jobs

    def call(self, path, **kw):
        """The answer; None for 404."""
        r = self.open(path, **kw)
        if r is None:
            return None
        with r:
            text = r.read()
        return json.loads(text) if text else {}


def upload(server, app, path):
    """Upload the package as an admin does: (setting value of a store offer, its icon's hash when the
    server read it at once, as versions before 27 Dec 2026 do)."""
    kind = "android" if app["platform"] == "android" else "desktop"
    with open(path, "rb") as f:
        up = server.call(f"/apps/{kind}", data=f.read(), filename=app["file"], method="POST")
    if up is None:
        raise Problem(f"the server has no /apps/{kind}")
    value, icon = up["setting"].get("value", up["setting"]), up.get("icon_sha256")
    if kind == "android":
        value["installType"] = "AVAILABLE"
        value.setdefault("mdm", {})["category"] = app["category"]
        return value, icon
    with open(STORE_SCHEMA, encoding="utf-8") as f:
        known = json.load(f)["properties"]
    value |= {"name": app["name"], "publisher": app["publisher"], "category": app["category"]} | app.get("setting", {})
    return {k: v for k, v in value.items() if k in known}, icon


def real_icon(server, app, known=None):
    """The SHA-256 of the icon the server read from the package; None while it hasn't. A package
    without one is a problem: the App Store would show a drawing. `known`: the icon where the
    server keeps no list of the packages it read (older versions)."""
    j = server.call(f"/package-jobs/{app['sha256']}") if server.reads_later() else None
    if j is None:
        return known or (catalog_app(server, app) or {}).get("icon_sha256")
    if not j["done"]:
        return None
    if not j.get("icon_sha256"):
        raise Problem(f"{app['name']}: the server found no icon in {app['file']}")
    return j["icon_sha256"]


def wait_for_icons(server, apps, known, seconds=300, every=2.0):
    """Wait until the server has read every package: icon hash by app ID (`known`: see real_icon)."""
    for a in apps if server.reads_later() else []:
        # Large packages wait for a quiet server otherwise. 404: it was read already.
        server.call(f"/package-jobs/{a['sha256']}/run", method="POST", body={})
    end, icons = time.monotonic() + seconds, {}
    while True:
        for a in apps:
            if a["id"] not in icons and (icon := real_icon(server, a, known.get(a["id"]))):
                icons[a["id"]] = icon
        missing = [a["name"] for a in apps if a["id"] not in icons]
        if not missing:
            return icons
        if time.monotonic() > end:
            raise Problem(f"no real icon after {seconds} seconds: {', '.join(missing)}")
        time.sleep(every)


def is_own_icon(etag):
    """Whether this ETag of an app's icon is a picture of its own: the server names a stand-in by
    icon set and category ("material-media"), an own icon by its SHA-256."""
    return bool(HASH.match(re.sub(r'^(W/)?"', "", etag or "")))


def package_icons(server, apps, paths, seconds=300):
    """Upload the packages without offering them: each app's icon (PNG) by its ID."""
    known = {a["id"]: upload(server, a, paths[a["id"]])[1] for a in apps}
    out = {}
    for ident, sha in wait_for_icons(server, apps, known, seconds).items():
        with server.open(f"/content/images/{sha}") as r:
            out[ident] = r.read()
    return out


def shows_real_icon(server, app_id):
    r = server.open(f"/apps/{app_id}/icon")
    if r is None:
        return False
    with r:
        return is_own_icon(r.headers.get("ETag"))


def offered(server, policy_id, version):
    """What a policy version offers: package hash -> icon hash or None."""
    settings = server.call(f"/policies/{policy_id}/versions/{version}")["policy"]["settings"]
    out = {}
    for s in settings:
        mdm = s["value"].get("mdm") or {}
        if mdm.get("sha256"):
            out[mdm["sha256"]] = (mdm.get("icon") or {}).get("sha256")
    return out


def _named(items, name):
    items = items["items"] if isinstance(items, dict) else items
    return next((i for i in items if i["name"] == name), None)


def catalog_app(server, app):
    """The catalog's entry of an Android app; uploaded desktop packages have none."""
    if app["platform"] != "android":
        return None
    apps = server.call("/apps?limit=500")
    apps = apps["items"] if isinstance(apps, dict) else apps
    return next((x for x in apps if x["platform"] == "android" and x["identifier"] == app["id"]), None)


def seed(server, apps, paths, seconds=300):
    """Upload what the server lacks, offer the apps and check every icon. Returns True when
    something was published, False when everything was there."""
    policy = _named(server.call("/policies"), POLICY)
    newest, now = 0, {}
    if policy:
        newest = max((v["version"] for v in server.call(f"/policies/{policy['id']}")["versions"]), default=0)
        now = offered(server, policy["id"], newest) if newest else {}
    published = False
    if {a["sha256"] for a in apps} - set(now):
        settings, known = [], {}
        for a in apps:
            print(f"uploading {a['name']} {a['version']}", flush=True)
            value, known[a["id"]] = upload(server, a, paths[a["id"]])
            kind = "android.applications@1" if a["platform"] == "android" else "desktop.store_app@1"
            settings.append({"type": kind, "id": a["id"], "platforms": [a["platform"]], "value": value})
        # First the icons, then the policy: it carries them from its first version on.
        wait_for_icons(server, apps, known, seconds)
        # Apps offered before and not asked for this time stay.
        if newest:
            mine = {(s["type"], s["id"]) for s in settings}
            old = server.call(f"/policies/{policy['id']}/versions/{newest}")["policy"]["settings"]
            settings = [s for s in old if (s["type"], s["id"]) not in mine] + settings
        policy = policy or server.call("/policies", body={"name": POLICY}, method="POST")
        newest = server.call(f"/policies/{policy['id']}/versions", body={"settings": settings}, method="POST")["version"]
        group = _named(server.call("/device-groups"), GROUP) or server.call("/device-groups", body={"name": GROUP}, method="POST")
        server.call(
            f"/device-groups/{group['id']}/policies",
            body={"assignments": [{"policy_id": policy["id"], "version": newest, "priority": 10}]},
            method="PUT",
        )
        now, published = offered(server, policy["id"], newest), True
    icons = wait_for_icons(server, apps, {a["id"]: now.get(a["sha256"]) for a in apps}, seconds)
    bad = [a["name"] for a in apps if now.get(a["sha256"]) != icons[a["id"]]]
    if bad:
        raise Problem(f"the policy \"{POLICY}\" doesn't carry the real icon of: {', '.join(bad)}")
    bad = [a["name"] for a in apps if a["platform"] == "android" and not shows_real_icon(server, catalog_app(server, a)["id"])]
    if bad:
        raise Problem(f"the catalog still shows a stand-in for: {', '.join(bad)}")
    return published


def main(argv=None):
    p = argparse.ArgumentParser(description="Real apps with their real icons on a lab server.")
    p.add_argument("--api", default=os.environ.get("API", "http://127.0.0.1:8080/api/v1"))
    p.add_argument("--token-file", help="file with an admin token (default: admin.txt in LAB, else .lab)")
    p.add_argument("--cache")
    p.add_argument("--only", type=lambda s: [x for x in s.split(",") if x])
    p.add_argument("--offline", action="store_true")
    p.add_argument("--download", action="store_true")
    p.add_argument("--list", action="store_true")
    p.add_argument("--apps", default=LIST, help="another list of apps")
    p.add_argument("--wait", type=int, default=300, help="seconds the server has to read the icons")
    a = p.parse_args(argv)
    cache = cache_folder(a.cache)
    try:
        apps = load_list(a.apps, a.only)
        if a.list:
            for x in apps:
                print(f"{x['id']:32} {x['version']:12} {x['platform']:8} {'cached' if cached(x, cache) else 'missing'}")
            return 0
        paths = files(apps, cache, a.offline)
        if a.download:
            print(f"{len(apps)} packages in {cache}")
            return 0
        token = a.token_file or os.path.join(os.environ.get("LAB", ".lab"), "admin.txt")
        try:
            with open(token, encoding="utf-8") as f:
                server = Server(a.api, f.read().strip())
        except OSError as e:
            raise Problem(f"no admin token: {e}") from None
        changed = seed(server, apps, paths, a.wait)
        print(f"{'done' if changed else 'nothing to do'}: {len(apps)} apps with their own icons, group and policy \"{GROUP}\"")
        return 0
    except Problem as e:
        print(f"lab_real_apps.py: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
