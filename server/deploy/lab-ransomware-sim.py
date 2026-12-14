#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""A harmless stand-in for ransomware, for lab runs on Linux VMs (docs/design/ransomware-protection.md).

It scrambles only files it made itself: `make` fills a new folder with sample documents and a marker
file that lists them, and `run` touches nothing but the files on that list, and refuses a folder
without the marker, links, and files whose size is no longer the one it wrote. It never looks for
files, never leaves the folder, uses no network and doesn't start itself again. What it scrambles is
thrown away, so there is no key and nothing to pay for: delete the folder when done.

    python3 lab-ransomware-sim.py make ~/Documents/mydm-sim
    python3 lab-ransomware-sim.py run ~/Documents/mydm-sim [--how rewrite|rename] [--delay 0.05]
    python3 lab-ransomware-sim.py count ~/Documents/mydm-sim     # how many are still whole
"""
import argparse
import json
import os
import sys
import time
from pathlib import Path

MARKER = "MYDM-LAB-SIMULATION.json"
TEXT = b"Sample document of MyDM's ransomware lab run. Nothing of value.\n" * 200


def make(folder, files, ending):
    folder.mkdir(parents=True)  # fails when it exists: never somebody's own folder
    names = []
    for i in range(files):
        name = f"d{i % 8}/sample-{i}.{ending}"
        path = folder / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(TEXT)
        names.append(name)
    (folder / MARKER).write_text(json.dumps({"files": names, "size": len(TEXT)}))


def ours(folder):
    """The files this program made, checked one by one."""
    marker = folder / MARKER
    if folder.is_symlink() or marker.is_symlink() or not marker.is_file():
        sys.exit(f"{folder} isn't a folder made by `make`: nothing done")
    listed = json.loads(marker.read_text())
    root = folder.resolve()
    for name in listed["files"]:
        path = folder / name
        if path.is_symlink() or root not in path.resolve().parents:
            sys.exit(f"{name} leads out of the folder: nothing more done")
        yield path, listed["size"]


def run(folder, how, delay):
    done = 0
    for path, size in list(ours(folder)):
        if not path.is_file() or path.stat().st_size != size:
            continue
        with open(path, "r+b") as f:
            f.write(os.urandom(size))
        if how == "rename":
            path.rename(path.with_name(path.name + ".mydmsim"))
        done += 1
        print(done, flush=True)
        time.sleep(delay)


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    p.add_argument("what", choices=["make", "run", "count"])
    p.add_argument("folder", type=Path)
    p.add_argument("--files", type=int, default=200)
    p.add_argument("--ending", default="txt", help="of the samples, e.g. rs for source code")
    p.add_argument("--how", choices=["rewrite", "rename"], default="rename")
    p.add_argument("--delay", type=float, default=0.05)
    a = p.parse_args()
    if a.what == "make":
        make(a.folder, min(a.files, 2000), a.ending)
    elif a.what == "run":
        run(a.folder, a.how, a.delay)
    else:
        print(sum(1 for f, _ in ours(a.folder) if f.is_file() and f.read_bytes() == TEXT))


if __name__ == "__main__":
    main()
