#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""The table of agent files for a release's notes, from its agent-index.json: one line per file with
its platform, processor and the systems it is made for (schema/agents/variants.json).

    python3 scripts/agent-table.py dist/agent-index.json
"""
import json
import sys

PLATFORMS = {"windows": "Windows", "linux": "Linux", "freebsd": "FreeBSD", "android": "Android"}


def system(s):
    """As `systemText` in console/src/agentPackages.tsx."""
    low = s.get("min_name") or s.get("min_version")
    high = s.get("max_name") or s.get("max_version")
    if low and high:
        return f"{s['name']} {low}" if low == high else f"{s['name']} {low} to {high}"
    if high:
        return f"{s['name']} up to {high}"
    return f"{s['name']} {low} and later" if low else s["name"]


def table(index):
    release = index["agents"][0]
    files = release["packages"] + release.get("other_downloads", [])
    order = list(PLATFORMS)
    files.sort(key=lambda p: (order.index(p["platform"]), p["url"]))
    lines = ["| Platform | Processor | File | Made for |", "| --- | --- | --- | --- |"]
    for p in files:
        name = p["url"].rsplit("/", 1)[-1]
        made_for = ", ".join(system(s) for s in p["supports"])
        if p.get("note"):
            made_for = f"{made_for}. {p['note']}"
        lines.append(f"| {PLATFORMS[p['platform']]} | {p['arch']} | [{name}]({p['url']}) | {made_for} |")
    return "\n".join(lines)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1], encoding="utf-8") as f:
        sys.stdout.buffer.write((table(json.load(f)) + "\n").encode())
