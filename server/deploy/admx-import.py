#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Import Administrative Templates (ADMX with their ADML files) from a PolicyDefinitions folder into
an MDM server, as the console's "Import a folder" does (docs/contracts/v1.md §16).

By default it takes the templates of the PC it runs on (C:\\Windows\\PolicyDefinitions), so the
server offers exactly the policies that Windows build knows. Microsoft's files are not part of
MyDM: each site imports its own copy (this PC, the Administrative Templates download for a newer
Windows release, Edge, Office, Chrome...). Importing a file again replaces it.

  ADMIN=<token> python server/deploy/admx-import.py [--api http://127.0.0.1:8080]
      [--dir C:\\Windows\\PolicyDefinitions] [--langs en-US,de-DE]
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request


def decode(b: bytes) -> str:
    if b[:2] == b"\xff\xfe":
        return b[2:].decode("utf-16-le")
    if b[:2] == b"\xfe\xff":
        return b[2:].decode("utf-16-be")
    if b[:3] == b"\xef\xbb\xbf":
        return b[3:].decode("utf-8")
    if b[:2] == b"<\x00":
        return b.decode("utf-16-le")
    return b.decode("utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--api", default=os.environ.get("API", "http://127.0.0.1:8080"))
    windir = os.environ.get("SystemRoot", r"C:\Windows")
    ap.add_argument("--dir", default=os.path.join(windir, "PolicyDefinitions"))
    ap.add_argument("--langs", default="en-US", help="language folders to import, comma-separated")
    a = ap.parse_args()
    token = os.environ.get("ADMIN")
    if not token:
        print("set ADMIN to an admin token (never pass it on the command line)", file=sys.stderr)
        return 2
    langs = [l.strip() for l in a.langs.split(",") if l.strip()]
    ok = bad = policies = 0
    t0 = time.time()
    for f in sorted(os.listdir(a.dir)):
        if not f.lower().endswith(".admx"):
            continue
        with open(os.path.join(a.dir, f), "rb") as fh:
            admx = decode(fh.read())
        adml = {}
        for lang in langs:
            p = os.path.join(a.dir, lang, f[:-5] + ".adml")
            if os.path.exists(p):
                with open(p, "rb") as fh:
                    adml[lang] = decode(fh.read())
        req = urllib.request.Request(
            f"{a.api.rstrip('/')}/api/v1/admx/{f}",
            data=json.dumps({"admx": admx, "adml": adml}).encode(),
            method="PUT",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req) as r:
                policies += json.load(r).get("policy_count", 0)
            ok += 1
        except urllib.error.HTTPError as e:
            bad += 1
            print(f"{f}: HTTP {e.code} {e.read()[:300].decode(errors='replace')}", file=sys.stderr)
    print(f"imported {ok} templates ({policies} policies), {bad} failed, {time.time() - t0:.1f}s")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
