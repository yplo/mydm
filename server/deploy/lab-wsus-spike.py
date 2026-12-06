#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab spike for the built-in WSUS endpoint (README phase 14, spec milestone 1).

A throwaway MS-WUSP responder that logs every request a real Windows Update client makes, so
the Rust endpoint in mdm-updates can be written against recorded traffic. Not product code.

    python server/deploy/lab-wsus-spike.py [port] [logdir] [export.json] [content dir]

Defaults: port 8530 (the WSUS HTTP port), logs in .lab/wsus-spike/. Point the lab VM at it with
server/deploy/lab-wsus-client.ps1 (WUServer / WUStatusServer = http://<host>:8530, UseWUServer = 1)
and run a scan.

Answers: GetConfig, GetAuthorizationCookie, GetCookie, RegisterComputer, SyncUpdates,
GetExtendedUpdateInfo, ReportEventBatch; everything else is logged and answered with a SOAP
fault so it shows up in the client's log. With an export from
`cargo run -p mdm-wsus --example export -- <wsusscn2.cab> <update id>` it offers that update
(approved for install) with its prerequisites, and serves its files from the content store
directory (blobs found by the SHA-1 digest the metadata names).
"""
import base64
import datetime as dt
import hashlib
import http.server
import itertools
import json
import os
import re
import socketserver
import sys
import threading
from xml.sax.saxutils import escape

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8530
LOGDIR = sys.argv[2] if len(sys.argv) > 2 else os.path.join(".lab", "wsus-spike")
EXPORT = sys.argv[3] if len(sys.argv) > 3 else None
CONTENT = sys.argv[4] if len(sys.argv) > 4 else os.path.join(".lab", "content")
os.makedirs(LOGDIR, exist_ok=True)
SEQ = itertools.count(1)
LOCK = threading.Lock()

CWS = "http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService"
AUTH = "http://www.microsoft.com/SoftwareDistribution/Server/SimpleAuthWebService"
REP = "http://www.microsoft.com/SoftwareDistribution"
LAST_CHANGE = "2026-11-01T00:00:00Z"

UPDATES = {}  # revision id -> exported update
BY_UID = {}  # update id (lower case) -> revision id
TARGET = [None]
URLS = {}  # SHA-1 hex (upper case) -> path of the content-store blob
HOST = {}


def load():
    if not EXPORT:
        return
    d = json.load(open(EXPORT, encoding="utf-8"))
    TARGET[0] = d["target"]
    for u in d["updates"]:
        UPDATES[u["revision_id"]] = u
        BY_UID[u["update_id"].lower()] = u["revision_id"]
    wanted = {f["digest"] for u in d["updates"] for f in u["files"]}
    found = 0
    for root, _, names in os.walk(CONTENT):
        for n in names:
            path = os.path.join(root, n)
            if os.path.getsize(path) > 300 * 1024 * 1024:
                continue
            h = hashlib.sha1()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            if base64.b64encode(h.digest()).decode() in wanted:
                URLS[h.hexdigest().upper()] = path
                found += 1
    print(f"offering revision {TARGET[0]}: {len(UPDATES)} revisions, {found}/{len(wanted)} files found", flush=True)


def now(days=0):
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def envelope(body):
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
        'xmlns:xsd="http://www.w3.org/2001/XMLSchema">'
        f"<soap:Body>{body}</soap:Body></soap:Envelope>"
    )


def cookie():
    data = base64.b64encode(b"mydm-spike-cookie:" + now().encode()).decode()
    return f"<Expiration>{now(days=5)}</Expiration><EncryptedData>{data}</EncryptedData>"


def frag(text):
    return escape((text or "").lstrip(chr(0xFEFF)))


def action(u):
    if u["revision_id"] == TARGET[0]:
        return "Install"
    if TARGET[0] in u["bundled_by"]:
        return "Bundle"
    return "Evaluate"


INT_RE = re.compile(rb"<int>(\d+)</int>")


def ints(req, tag):
    m = re.search(rb"<" + tag + rb">(.*?)</" + tag + rb">", req, re.S)
    return {int(x) for x in INT_RE.findall(m.group(1))} if m else set()


def get_config(_req):
    props = {
        "MaxExtendedUpdatesPerRequest": "50",
        "PackageServerShaHashSupport": "yes",
        "IsInventoryRequired": "0",
        "ClientReportingLevel": "2",
        "ProtocolVersion": "1.20",
    }
    p = "".join(f"<ConfigurationProperty><Name>{k}</Name><Value>{v}</Value></ConfigurationProperty>" for k, v in props.items())
    events = "".join(f"<int>{i}</int>" for i in range(1, 400))
    return envelope(
        f'<GetConfigResponse xmlns="{CWS}"><GetConfigResult>'
        f"<LastChange>{LAST_CHANGE}</LastChange><IsRegistrationRequired>true</IsRegistrationRequired>"
        "<AuthInfo><AuthPlugInInfo><PlugInID>SimpleTargeting</PlugInID>"
        "<ServiceUrl>SimpleAuthWebService/SimpleAuth.asmx</ServiceUrl><Parameter /></AuthPlugInInfo></AuthInfo>"
        f"<AllowedEventIds>{events}</AllowedEventIds><Properties>{p}</Properties>"
        "</GetConfigResult></GetConfigResponse>"
    )


def get_auth_cookie(_req):
    data = base64.b64encode(b"mydm-spike-auth").decode()
    return envelope(
        f'<GetAuthorizationCookieResponse xmlns="{AUTH}"><GetAuthorizationCookieResult>'
        f"<PlugInId>SimpleTargeting</PlugInId><CookieData>{data}</CookieData>"
        "</GetAuthorizationCookieResult></GetAuthorizationCookieResponse>"
    )


def get_cookie(_req):
    return envelope(f'<GetCookieResponse xmlns="{CWS}"><GetCookieResult>{cookie()}</GetCookieResult></GetCookieResponse>')


def register(_req):
    return envelope(f'<RegisterComputerResponse xmlns="{CWS}" />')


def sync_updates(req):
    if b"<SystemSpec>" in req:
        # The driver round: no drivers offered.
        print("     driver sync: nothing", flush=True)
        return envelope(
            f'<SyncUpdatesResponse xmlns="{CWS}"><SyncUpdatesResult>'
            f"<NewUpdates /><Truncated>false</Truncated><NewCookie>{cookie()}</NewCookie>"
            "<DriverSyncNotNeeded>true</DriverSyncNotNeeded></SyncUpdatesResult></SyncUpdatesResponse>"
        )
    installed = ints(req, b"InstalledNonLeafUpdateIDs")
    cached = ints(req, b"OtherCachedUpdateIDs")
    offer = []
    for rev, u in sorted(UPDATES.items()):
        if rev in installed or rev in cached:
            continue
        prereqs = [BY_UID.get(p.lower()) for p in u["prerequisites"]]
        if all(p is not None and p in installed for p in prereqs):
            offer.append(u)
    items = "".join(
        f"<UpdateInfo><ID>{u['revision_id']}</ID><Deployment><ID>{100000 + u['revision_id'] % 100000}</ID>"
        f"<Action>{action(u)}</Action><IsAssigned>true</IsAssigned><LastChangeTime>2026-11-01</LastChangeTime>"
        "<AutoSelect>0</AutoSelect><AutoDownload>0</AutoDownload><SupersedenceBehavior>0</SupersedenceBehavior>"
        f"</Deployment><IsLeaf>{str(u['is_leaf']).lower()}</IsLeaf><Xml>{frag(u['core'])}</Xml></UpdateInfo>"
        for u in offer
    )
    print(f"     installed={sorted(installed)} cached={sorted(cached)} offer={[u['revision_id'] for u in offer]}", flush=True)
    new = f"<NewUpdates>{items}</NewUpdates>" if items else "<NewUpdates />"
    return envelope(
        f'<SyncUpdatesResponse xmlns="{CWS}"><SyncUpdatesResult>'
        f"{new}<Truncated>false</Truncated><NewCookie>{cookie()}</NewCookie>"
        "<DriverSyncNotNeeded>true</DriverSyncNotNeeded>"
        "</SyncUpdatesResult></SyncUpdatesResponse>"
    )


def extended(req):
    revs = ints(req, b"revisionIDs")
    # A bundle's children travel with it: their extended metadata and files.
    revs |= {r for r, u in UPDATES.items() if any(b in revs for b in u["bundled_by"])}
    types = set(re.findall(rb"<XmlUpdateFragmentType>(\w+)</XmlUpdateFragmentType>", req))
    host = HOST.get("host", "localhost")
    ups, locs = [], []
    for r in sorted(revs):
        u = UPDATES.get(r)
        if not u:
            continue
        if b"Extended" in types and u["extended"]:
            ups.append(f"<Update><ID>{r}</ID><Xml>{frag(u['extended'])}</Xml></Update>")
        loc = u["localized"]
        if not loc:
            # wsusscn2.cab carries no localized properties for bundled children, but the COM API
            # refuses an update without them: borrow the bundle's (title and description only).
            parent = next((UPDATES[b] for b in u["bundled_by"] if b in UPDATES), None)
            loc = parent["localized"] if parent else None
        if b"LocalizedProperties" in types and loc:
            ups.append(f"<Update><ID>{r}</ID><Xml>{frag(loc)}</Xml></Update>")
        for f in u["files"]:
            hexd = base64.b64decode(f["digest"]).hex().upper()
            locs.append(
                f"<FileLocation><FileDigest>{f['digest']}</FileDigest>"
                f"<Url>http://{host}/Content/{hexd[-2:]}/{hexd}.cab</Url></FileLocation>"
            )
    print(f"     extended revs={sorted(revs)} types={sorted(t.decode() for t in types)} files={len(locs)}", flush=True)
    return envelope(
        f'<GetExtendedUpdateInfoResponse xmlns="{CWS}"><GetExtendedUpdateInfoResult>'
        f"<Updates>{''.join(ups)}</Updates><FileLocations>{''.join(locs)}</FileLocations>"
        "</GetExtendedUpdateInfoResult></GetExtendedUpdateInfoResponse>"
    )


def report(_req):
    return envelope(f'<ReportEventBatchResponse xmlns="{REP}"><ReportEventBatchResult>true</ReportEventBatchResult></ReportEventBatchResponse>')


HANDLERS = {
    "GetConfig": get_config,
    "GetConfig2": get_config,
    "GetAuthorizationCookie": get_auth_cookie,
    "GetCookie": get_cookie,
    "RegisterComputer": register,
    "SyncUpdates": sync_updates,
    "GetExtendedUpdateInfo": extended,
    "GetExtendedUpdateInfo2": extended,
    "ReportEventBatch": report,
}


def fault(method):
    return envelope(
        "<soap:Fault><faultcode>soap:Server</faultcode>"
        f"<faultstring>mydm spike: {method} not implemented</faultstring></soap:Fault>"
    )


CONTENT_RE = re.compile(r"^/Content/[0-9A-Fa-f]{2}/([0-9A-Fa-f]{40})\.\w+$")
BODY_RE = re.compile(rb"<(?:\w+:)?Body[^>]*>\s*<(?:\w+:)?(\w+)")


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log(self, method, req, status, resp):
        with LOCK:
            n = next(SEQ)
        name = os.path.join(LOGDIR, f"{n:04d}-{self.command}-{method}")
        with open(name + ".req.txt", "wb") as f:
            f.write(f"{self.command} {self.path}\n{self.headers}\n".encode() + req)
        with open(name + ".resp.txt", "wb") as f:
            f.write(f"{status}\n".encode() + resp)
        print(f"{n:04d} {self.client_address[0]} {self.command} {self.path} {method} -> {status}", flush=True)

    def send(self, status, body, ctype="text/xml; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def content(self, head):
        m = CONTENT_RE.match(self.path)
        path = URLS.get(m.group(1).upper()) if m else None
        if not path:
            return False
        size = os.path.getsize(path)
        # Windows Update downloads in ranges (BITS / Delivery Optimization style).
        start, end, status = 0, size - 1, 200
        rng = re.match(r"bytes=(\d*)-(\d*)$", self.headers.get("Range", ""))
        if rng and (rng.group(1) or rng.group(2)):
            if rng.group(1):
                start = int(rng.group(1))
                end = min(int(rng.group(2)), size - 1) if rng.group(2) else size - 1
            else:
                start = max(size - int(rng.group(2)), 0)
            status = 206
        self.log("content", b"", status, f"{path} {start}-{end}/{size}".encode())
        self.send_response(status)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(end - start + 1))
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.end_headers()
        if not head:
            with open(path, "rb") as f:
                f.seek(start)
                left = end - start + 1
                while left > 0 and (chunk := f.read(min(1 << 20, left))):
                    self.wfile.write(chunk)
                    left -= len(chunk)
        return True

    def do_GET(self):
        if self.content(False):
            return
        self.log("get", b"", 404, b"")
        self.send(404, b"", "text/plain")

    def do_HEAD(self):
        if self.content(True):
            return
        self.log("head", b"", 404, b"")
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        req = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        HOST["host"] = self.headers.get("Host", "localhost")
        m = BODY_RE.search(req)
        method = m.group(1).decode() if m else "unknown"
        h = HANDLERS.get(method)
        if h:
            status, body = 200, h(req).encode()
        else:
            status, body = 500, fault(method).encode()
        self.log(method, req, status, body)
        self.send(status, body)

    def log_message(self, *_):
        pass


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    load()
    print(f"mydm WSUS spike on :{PORT}, logging to {LOGDIR}", flush=True)
    Server(("0.0.0.0", PORT), Handler).serve_forever()
