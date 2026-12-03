#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-2.1-only
"""Check (or add, with --fix) the copyright header on MyDM's own source files.

Every source file tracked by git with one of the extensions below must carry, near its top:

    SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
    SPDX-License-Identifier: LGPL-2.1-only

in the file's comment style (the year the file was added; any year is accepted). The copyright line names the project and its repository, so the LGPL's duty to keep
copyright notices intact (sections 1 and 2) also keeps the reference back to MyDM. See NOTICE.

    python3 scripts/check-copyright.py          # exit 1 and list files without the header
    python3 scripts/check-copyright.py --fix    # add the header where it is missing

Files that are generated, copied from elsewhere (third-party) or must stay byte-for-byte
(sqlx migrations are checksummed by installed servers) are skipped: see SKIP below.
"""
import re
import subprocess
import sys
from datetime import date

HOLDER = "MyDM contributors <https://github.com/yplo/mydm>"
LICENSE = "LGPL-2.1-only"

# Comment style per file kind: (line prefix, line suffix).
SLASH = ("// ", "")
HASH = ("# ", "")
BLOCK = ("/* ", " */")
HTML = ("<!-- ", " -->")
STYLES = {
    ".rs": SLASH, ".java": SLASH, ".kt": SLASH, ".kts": SLASH, ".gradle": SLASH,
    ".ts": SLASH, ".tsx": SLASH, ".js": SLASH, ".mjs": SLASH, ".cjs": SLASH,
    ".c": SLASH, ".h": SLASH, ".cpp": SLASH, ".hpp": SLASH,
    ".sh": HASH, ".py": HASH, ".ps1": HASH, ".psm1": HASH, ".bb": HASH, ".bbappend": HASH,
    ".css": BLOCK, ".html": HTML,
}
NAMES = {"Containerfile": HASH, "Dockerfile": HASH}

# Paths (prefix match, forward slashes) that are not checked.
SKIP = (
    "server/crates/mdm-db/migrations/",  # sqlx checksums every applied migration
    "server/crates/mdm-feeds/tests/fixtures/msucatalog/",  # copies of Microsoft's pages
)

MARK = "SPDX-License-Identifier:"


def style_for(path):
    name = path.rsplit("/", 1)[-1]
    if name in NAMES or name.endswith(".Containerfile"):
        return NAMES.get(name, HASH)
    m = re.search(r"(\.[A-Za-z0-9]+)$", name)
    return STYLES.get(m.group(1)) if m else None


def tracked():
    out = subprocess.run(["git", "ls-files", "-z"], check=True, capture_output=True).stdout
    return [p for p in out.decode("utf-8").split("\0") if p]


def has_header(text):
    return MARK in "\n".join(text.splitlines()[:15])


def header(style, year):
    pre, suf = style
    return [f"{pre}SPDX-FileCopyrightText: {year} {HOLDER}{suf}",
            f"{pre}SPDX-License-Identifier: {LICENSE}{suf}"]


def add_header(path, style):
    raw = open(path, "rb").read()
    bom = raw.startswith(b"\xef\xbb\xbf")
    text = raw[3:].decode("utf-8") if bom else raw.decode("utf-8")
    nl = "\r\n" if "\r\n" in text else "\n"
    lines = text.split(nl)
    at = 0
    # Keep lines that must come first: shebang, Python coding line, HTML doctype, XML declaration.
    if lines and lines[0].startswith("#!"):
        at = 1
    if style == HASH and len(lines) > at and re.match(r"#.*coding[:=]", lines[at]):
        at += 1
    if style == HTML and lines and re.match(r"(?i)<!doctype", lines[0]):
        at = 1
    year = date.today().year
    new = lines[:at] + header(style, year) + lines[at:]
    data = nl.join(new).encode("utf-8")
    with open(path, "wb") as f:
        f.write((b"\xef\xbb\xbf" if bom else b"") + data)


def main():
    fix = "--fix" in sys.argv[1:]
    missing = []
    for path in tracked():
        if path.startswith(SKIP):
            continue
        style = style_for(path)
        if style is None:
            continue
        try:
            text = open(path, encoding="utf-8-sig").read()
        except (UnicodeDecodeError, FileNotFoundError):
            continue
        if has_header(text):
            continue
        if fix:
            add_header(path, style)
        missing.append(path)
    if fix:
        print(f"added the header to {len(missing)} file(s)")
        return 0
    if missing:
        print("These files lack the MyDM copyright header "
              "(run `python3 scripts/check-copyright.py --fix`; AGENTS.md, Copyright headers):")
        for p in missing:
            print("  " + p)
        return 1
    print("copyright headers: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
