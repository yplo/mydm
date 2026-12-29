#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Check that every kind of key in the code has a row in the rotation drill's table.

The table is in docs/design/key-inventory-and-rotation.md between the key-drill markers. Its
first column holds the ID of a key class, its last one the tests that rotate it. The script
fails when

- the code knows a key class the table doesn't: a role of `KeyRole` (`role:<role>`, and
  `role:<role>/ml-dsa-65` for the roles that sign), or a value the migrations allow in
  `secret_keys.purpose`, `signing_certs.purpose` or `cert_authorities.role`
  (`secret_keys:<purpose>`, `signing_certs:<purpose>`, `ca:<role>`);
- a row of one of these kinds names something the code no longer knows;
- a row names neither a test nor "no test yet", or names a test that doesn't exist.

Rows with an ID that starts with `other:` are for keys kept elsewhere; only their tests are
checked. A new key purpose therefore needs one row, with "no test yet" until it has a test.

    python3 scripts/check-key-drill.py
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOC = "docs/design/key-inventory-and-rotation.md"
KEYS = "server/crates/mdm-core/src/keys.rs"
MIGRATIONS = "server/crates/mdm-db/migrations"
BEGIN, END = "<!-- key-drill:begin -->", "<!-- key-drill:end -->"
NO_TEST = "no test yet"
# (table, column, ID prefix) of the columns whose CHECK constraint lists kinds of keys.
COLUMNS = [
    ("signing_keys", "role", "role"),
    ("secret_keys", "purpose", "secret_keys"),
    ("signing_certs", "purpose", "signing_certs"),
    ("cert_authorities", "role", "ca"),
]
# Roles whose keys sign no envelope here, so they have no ML-DSA partner. The publisher's ML-DSA key
# is a setting of the server, not a key of this role (`other:agent_index_key`).
NOT_SIGNING = {"vault", "publisher"}


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def roles():
    """The names of KeyRole's variants, from its as_str."""
    body = re.search(r"impl KeyRole \{.*?fn as_str\(self\).*?\n    \}", read(KEYS), re.S)
    found = set(re.findall(r'KeyRole::\w+ => "(\w+)"', body.group(0))) if body else set()
    return found - {"unknown"}


def allowed(table, column):
    """The values the newest CHECK constraint on a column allows."""
    values = set()
    listed = r"(?:IN\s*\(|ARRAY\s*\[)([^)\]]*)"
    create = re.compile(
        rf"CREATE TABLE (?:IF NOT EXISTS )?(?:public\.)?{table} \((.*?)\n\);", re.S)
    # No comma between the column and its list, so the list belongs to this column.
    of_column = re.compile(rf"\b{column}\b[^,]*?{listed}", re.S)
    altered = re.compile(rf"ADD CONSTRAINT {table}_{column}_check\s+CHECK\b[^;]*?{listed}", re.S)
    for path in sorted((ROOT / MIGRATIONS).glob("*.sql")):
        sql = re.sub(r"--[^\n]*", "", path.read_text(encoding="utf-8"))
        lists = [m.group(1) for t in create.finditer(sql) for m in of_column.finditer(t.group(1))]
        lists += [m.group(1) for m in altered.finditer(sql)]
        for text in lists:
            values = set(re.findall(r"'([^']+)'", text))
    return values


def test_exists(path, name):
    """Whether the file has a test function of that name."""
    file = ROOT / path
    if not file.is_file():
        return False
    text = file.read_text(encoding="utf-8")
    if path.endswith(".java"):
        return re.search(rf"@Test[^{{;]*\bvoid {name}\(", text) is not None
    at = re.search(rf"^([ \t]*)(?:pub )?(?:async )?fn {name}\b", text, re.M)
    if not at:
        return False
    # The attributes right above the function.
    above = text[:at.start()].rstrip("\n").split("\n")
    for line in reversed(above):
        if re.match(r"\s*#\[(?:\w+::)?test\b", line):
            return True
        if not line.strip() or line.strip() == "}":
            return False
    return False


def rows():
    text = read(DOC)
    if text.count(BEGIN) != 1 or text.count(END) != 1:
        sys.exit(f"{DOC}: the markers {BEGIN} and {END} must each be there once")
    table = text.split(BEGIN)[1].split(END)[0]
    out = []
    for line in table.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        ident = re.fullmatch(r"`([^`]+)`", cells[0])
        if ident:
            out.append((ident.group(1), cells[-1]))
    return out


def main():
    code = set()
    for role in roles():
        code.add(f"role:{role}")
    for table, column, prefix in COLUMNS:
        found = allowed(table, column)
        if not found:
            sys.exit(f"no CHECK constraint found for {table}.{column} in {MIGRATIONS}")
        code |= {f"{prefix}:{v}" for v in found}
    code |= {f"{i}/ml-dsa-65" for i in code
             if i.startswith("role:") and i.split(":")[1] not in NOT_SIGNING}

    problems = []
    listed = rows()
    ids = [i for i, _ in listed]
    for i in sorted({i for i in ids if ids.count(i) > 1}):
        problems.append(f"{i}: listed twice")
    for i in sorted(code - set(ids)):
        problems.append(f"{i}: in the code, but without a row (add one, with \"{NO_TEST}\" "
                        "until a test rotates it)")
    for i in ids:
        if not i.startswith("other:") and i not in code:
            problems.append(f"{i}: in the table, but not in the code")
    for i, cell in listed:
        tests = re.findall(r"`([\w./-]+\.(?:rs|java))::(\w+)`", cell)
        if not tests and NO_TEST not in cell.lower():
            problems.append(f"{i}: names neither a test nor \"{NO_TEST}\"")
        for path, name in tests:
            if not test_exists(path, name):
                problems.append(f"{i}: no test {name} in {path}")
    if problems:
        print(f"The key drill's table in {DOC} is out of step:")
        for p in problems:
            print(f"  {p}")
        return 1
    print(f"key drill: {len(ids)} key classes, "
          f"{sum(NO_TEST in c.lower() for _, c in listed)} with something still untested")
    return 0


if __name__ == "__main__":
    sys.exit(main())
