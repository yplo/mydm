#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Check (or add, with --fix) the copyright header on MyDM's own source files.

Every source file tracked by git with one of the extensions below must carry, near its top and
in the file's comment style:

    SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
    SPDX-License-Identifier: LGPL-3.0-only
    Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.

(the year the file was added; any year is accepted). The third line is the notice GPL-3.0
section 7 asks for in every source file an additional term applies to: it says where the
attribution term is. See NOTICE.

    python3 scripts/check-copyright.py          # exit 1 and list files without the header
    python3 scripts/check-copyright.py --fix    # add the header, or bring an older one up to date

Files that are generated, copied from elsewhere (third-party) or must stay byte-for-byte
(sqlx migrations are checksummed by installed servers) are skipped: see SKIP below.
"""
import re
import subprocess
import sys
from datetime import date

HOLDER = "MyDM contributors <https://github.com/yplo/mydm>"
LICENSE = "LGPL-3.0-only"
TERMS = "Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE."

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
    "android/launcher3/upstream/",  # AOSP Launcher3 (Apache-2.0), launcher3/NOTICE.txt
    "android/launcher3-icons/upstream/",  # AOSP iconloaderlib (Apache-2.0)
)

HEAD_LINES = 15


def style_for(path):
    name = path.rsplit("/", 1)[-1]
    if name in NAMES or name.endswith(".Containerfile"):
        return NAMES.get(name, HASH)
    m = re.search(r"(\.[A-Za-z0-9]+)$", name)
    return STYLES.get(m.group(1)) if m else None


def tracked():
    out = subprocess.run(["git", "ls-files", "-z"], check=True, capture_output=True).stdout
    return [p for p in out.decode("utf-8").split("\0") if p]


def line(style, text):
    pre, suf = style
    return f"{pre}{text}{suf}"


def header(style, year):
    return [line(style, f"SPDX-FileCopyrightText: {year} {HOLDER}"),
            line(style, f"SPDX-License-Identifier: {LICENSE}"),
            line(style, TERMS)]


def has_header(lines):
    head = lines[:HEAD_LINES]
    for i, ln in enumerate(head):
        if f"SPDX-License-Identifier: {LICENSE}" in ln:
            return i + 1 < len(lines) and TERMS in lines[i + 1] and "SPDX-FileCopyrightText:" in "".join(head[:i])
    return False


def fix_file(path, style):
    raw = open(path, "rb").read()
    bom = raw.startswith(b"\xef\xbb\xbf")
    text = raw[3:].decode("utf-8") if bom else raw.decode("utf-8")
    nl = "\r\n" if "\r\n" in text else "\n"
    lines = text.split(nl)
    old = next((i for i, ln in enumerate(lines[:HEAD_LINES]) if "SPDX-License-Identifier:" in ln), None)
    if old is not None:
        # An older header: set the licence and add the terms line after it.
        lines[old] = line(style, f"SPDX-License-Identifier: {LICENSE}")
        if not (old + 1 < len(lines) and TERMS in lines[old + 1]):
            lines.insert(old + 1, line(style, TERMS))
    else:
        at = 0
        # Keep lines that must come first: shebang, Python coding line, HTML doctype.
        if lines and lines[0].startswith("#!"):
            at = 1
        if style == HASH and len(lines) > at and re.match(r"#.*coding[:=]", lines[at]):
            at += 1
        if style == HTML and lines and re.match(r"(?i)<!doctype", lines[0]):
            at = 1
        lines = lines[:at] + header(style, date.today().year) + lines[at:]
    with open(path, "wb") as f:
        f.write((b"\xef\xbb\xbf" if bom else b"") + nl.join(lines).encode("utf-8"))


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
        if has_header(text.splitlines()):
            continue
        if fix:
            fix_file(path, style)
        missing.append(path)
    if fix:
        print(f"fixed the header of {len(missing)} file(s)")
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
