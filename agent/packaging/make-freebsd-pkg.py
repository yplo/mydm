#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Write a FreeBSD package (.pkg) without FreeBSD's `pkg create` (docs/design/freebsd-agent.md).

  make-freebsd-pkg.py <manifest.json> <plist> <root> <out.pkg>

A .pkg is a compressed tar whose first members are +COMPACT_MANIFEST and +MANIFEST (JSON; the
second also lists every file with its checksum), followed by the files under their full paths.
`plist` names the files relative to the manifest's prefix, `root` holds them staged. Owner is
root:wheel and the mode comes from the staged file. The time is SOURCE_DATE_EPOCH, or the
manifest's own, so the same input gives the same package.
"""
import hashlib
import io
import json
import os
import sys
import tarfile


def member(name, data, mode, mtime):
    t = tarfile.TarInfo(name)
    t.size, t.mode, t.mtime, t.uname, t.gname = len(data), mode, mtime, "root", "wheel"
    return t, io.BytesIO(data)


def main(manifest, plist, root, out):
    with open(manifest, encoding="utf-8") as f:
        m = json.load(f)
    mtime = int(os.environ.get("SOURCE_DATE_EPOCH") or os.stat(manifest).st_mtime)
    prefix = m["prefix"].rstrip("/")
    files = []
    with open(plist, encoding="utf-8") as f:
        for line in f.read().split("\n"):
            if not line:
                continue
            if line.startswith("@"):
                sys.exit(f"make-freebsd-pkg.py: plist keyword not supported: {line}")
            path = f"{prefix}/{line}"
            staged = root + path
            with open(staged, "rb") as g:
                # `install -m` in build-freebsd.sh sets the modes the package gets.
                files.append((path, g.read(), os.stat(staged).st_mode & 0o7777))
    m["arch"] = m["abi"].lower().replace(":amd64", ":x86:64").replace(":aarch64", ":aarch64:64")
    m["flatsize"] = sum(len(d) for _, d, _ in files)
    compact = dict(m)
    scripts = compact.pop("scripts", {})
    full = dict(compact, files={}, scripts=scripts)
    for path, data, mode in files:
        full["files"][path] = {
            # "1$": SHA-256 in hex.
            "sum": "1$" + hashlib.sha256(data).hexdigest(),
            "uname": "root",
            "gname": "wheel",
            "perm": f"{mode:04o}",
            "mtime": mtime,
        }
    dump = lambda v: json.dumps(v, separators=(",", ":")).encode()
    with tarfile.open(out, "w:xz", format=tarfile.USTAR_FORMAT) as t:
        t.addfile(*member("+COMPACT_MANIFEST", dump(compact), 0o644, 0))
        t.addfile(*member("+MANIFEST", dump(full), 0o644, 0))
        for path, data, mode in files:
            t.addfile(*member(path, data, mode, mtime))


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    main(*sys.argv[1:])
