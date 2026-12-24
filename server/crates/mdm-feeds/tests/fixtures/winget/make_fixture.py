# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Make a small winget source package (source2.msix) for tests/winget_catalog.rs.

Same tables as the real `Public/index.db` (schema 2.1), but 600 made-up packages and
512-byte pages, so the reader has to walk interior pages, a WITHOUT ROWID index b-tree
(tags2_map) and an overflow chain (one package with a very long name). Run from anywhere:

    python make_fixture.py

Writes source2.msix and expected.txt (row count and a few rows) next to this script.
"""

import os
import sqlite3
import tempfile
import zipfile

here = os.path.dirname(os.path.abspath(__file__))
tmp = tempfile.mkdtemp()
db_path = os.path.join(tmp, "index.db")
c = sqlite3.connect(db_path)
c.execute("PRAGMA page_size = 512")
c.executescript(
    """
CREATE TABLE [metadata]([name] TEXT PRIMARY KEY NOT NULL, [value] TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE [packages](rowid INTEGER PRIMARY KEY, [id] TEXT NOT NULL, [name] TEXT NOT NULL,
  [moniker] TEXT, [latest_version] TEXT NOT NULL, [arp_min_version] TEXT, [arp_max_version] TEXT, [hash] BLOB);
CREATE TABLE [tags2](rowid INTEGER PRIMARY KEY, [tag] TEXT NOT NULL);
CREATE TABLE [tags2_map]([tag] INT64 NOT NULL, [package] INT64 NOT NULL, PRIMARY KEY([tag], [package])) WITHOUT ROWID;
CREATE TABLE [productcodes2]([productcode] TEXT NOT NULL, [package] INT64 NOT NULL, PRIMARY KEY([productcode], [package])) WITHOUT ROWID;
CREATE TABLE [norm_publishers2]([norm_publisher] TEXT NOT NULL, [package] INT64 NOT NULL, PRIMARY KEY([norm_publisher], [package])) WITHOUT ROWID;
"""
)
c.execute("INSERT INTO metadata VALUES ('majorVersion', '2'), ('minorVersion', '1')")
pkgs = [
    ("7zip.7zip", "7-Zip", "7zip", "26.06"),
    ("M2Team.NanaZip", "NanaZip", "nanazip", "6.0.1630.0"),
    ("Notepad++.Notepad++", "Notepad++", "notepad++", "8.8.1"),
    ("Long.Name", "L" + "o" * 3000 + "ng", None, "1.0"),
]
for i in range(596):
    pkgs.append((f"Vendor{i:03}.App{i:03}", f"App {i:03}", None, f"1.{i}"))
for n, (pid, name, moniker, ver) in enumerate(pkgs, start=1):
    c.execute(
        "INSERT INTO packages VALUES (?, ?, ?, ?, ?, NULL, NULL, ?)",
        (n, pid, name, moniker, ver, bytes(32)),
    )
tags = ["archiver", "compression", "zip", "editor"]
for n, t in enumerate(tags, start=1):
    c.execute("INSERT INTO tags2 VALUES (?, ?)", (n, t))
for t, p in [(1, 1), (2, 1), (3, 1), (1, 2), (3, 2), (4, 3)] + [(4, p) for p in range(5, 601)]:
    c.execute("INSERT INTO tags2_map VALUES (?, ?)", (t, p))
# As in the real index: some codes start with blanks, and publishers can be empty.
c.executemany(
    "INSERT INTO productcodes2 VALUES (?, ?)",
    [("  {23170F69-40C1-2702-2409-000001000000}", 1), ("7-zip", 1)],
)
c.executemany("INSERT INTO norm_publishers2 VALUES (?, ?)", [("igorpavlov", 1), ("", 2)])
c.commit()
c.close()

with zipfile.ZipFile(os.path.join(here, "source2.msix"), "w", zipfile.ZIP_DEFLATED) as z:
    z.write(db_path, "Public/index.db")
    z.writestr("AppxManifest.xml", "<Package/>")
with open(os.path.join(here, "expected.txt"), "w", newline="\n") as f:
    f.write(f"{len(pkgs)}\n")
os.remove(db_path)
os.rmdir(tmp)
