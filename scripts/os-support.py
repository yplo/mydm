#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Which operating systems each feature and setting type works on, from one data file.

`docs/os-support.json` holds the operating system columns (with their releases), every setting
type with its support per column and notes, and every feature section of FEATURES.md with its
guide, screenshot and setting types. This script writes from it:

- SETTING-TYPES.md: the "Setting types by platform" table (linked from README.md and FEATURES.md);
- FEATURES.md: under every feature section a block with a table of operating systems, its guide
  and its screenshot;
- OPERATING-SYSTEMS.md: one section per operating system, listing its releases, agent, guides,
  features and setting types.

It also checks the data against the code, so the tables can't claim more than the agents do:
every setting schema in `schema/settings/` has a row and every row a schema; a desktop column
is marked only where the agent has a plugin for that type on that OS (`impl Plugin`, its
`platforms()`, and `winver::needs_windows_10` for Windows 7 to 8.1); the Android column only
where the Android agent names the type; both agree with the platforms the schema offers the
setting on (`x-platforms`), or `not_yet` says why not; every FEATURES.md section has an entry; guides and
images exist.

    python3 scripts/os-support.py --write    # update SETTING-TYPES.md, FEATURES.md, OPERATING-SYSTEMS.md
    python3 scripts/os-support.py --check    # CI: fail when they are out of date or wrong
"""
import importlib.util
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "docs" / "os-support.json"
FEATURES = ROOT / "FEATURES.md"
OSES = ROOT / "OPERATING-SYSTEMS.md"
TYPES_MD = ROOT / "SETTING-TYPES.md"
AGENT = ROOT / "agent" / "mdm-agent" / "src"
MARKS = ("✓", "◐", "—")
RANK = {"✓": 2, "◐": 1, "—": 0}
LEGEND = "✓ supported · ◐ partly, or only where the tools named in the notes are installed · — not available (reported `unsupported`, or not for that platform)"
# Desktop columns and the agent platform each belongs to.
DESKTOP = {
    "windows": "Windows",
    "windows_legacy": "Windows",
    "debian": "Linux",
    "rhel": "Linux",
    "suse": "Linux",
    "alpine": "Linux",
    "yocto": "Linux",
    "freebsd": "Freebsd",
}


def doc_tables():
    spec = importlib.util.spec_from_file_location("doc_tables", ROOT / "scripts" / "doc-tables.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def slug(text):
    """GitHub/GitLab heading anchor (as md-toc.py makes them)."""
    s = re.sub(r"[`*_]", "", text.strip().lower())
    s = re.sub(r"[^\w\- ]", "", s)
    return s.replace(" ", "-")


def plugins(dt):
    """Setting type (without major) -> (platforms, unavailable on Windows 7 to 8.1)."""
    out = {}
    for name, (where, _majors, plats) in dt.rust_plugins().items():
        module, struct = re.match(r"(\S+) `(\w+)`", where).groups()
        src = (AGENT / module).read_text(encoding="utf-8")
        m = re.search(r"impl\s+(?:crate::plugins::)?Plugin\s+for\s+" + struct + r"\b", src)
        body = src[m.end():]
        nxt = re.search(r"\nimpl\b", body)
        body = body[: nxt.start()] if nxt else body
        out[name] = ({p.strip() for p in plats.split(",") if p.strip()}, "needs_windows_10" in body)
    return out


def sections():
    """FEATURES.md feature sections in order: (area, title)."""
    area, out = None, []
    for line in FEATURES.read_text(encoding="utf-8").split("\n"):
        if line.startswith("## "):
            area = line[3:].strip()
        elif line.startswith("### "):
            out.append((area, line[4:].strip()))
    return out


def schema_errors(rows, data):
    """The platforms a schema offers a setting on (`x-platforms`) are the ones the table marks.
    `not_yet` names the ones a schema lists before an agent carries them out, with the reason."""
    errors = []
    not_yet = data.get("not_yet", {})
    for t in rows:
        path = ROOT / "schema" / "settings" / f"{t['type']}.schema.json"
        if not path.exists():
            continue
        offered = json.loads(path.read_text(encoding="utf-8")).get("x-platforms")
        if not offered:
            continue
        marked = {DESKTOP.get(c, c).lower() for c, v in t["support"].items() if v != "—"}
        waits = set(not_yet.get(t["type"], {}))
        for p in sorted(set(offered) - marked - waits):
            errors.append(f"{t['type']}: its schema lists {p}, but the table marks no support there (or say why in not_yet)")
        for p in sorted(marked - set(offered)):
            errors.append(f"{t['type']}: marked for {p}, but its schema's x-platforms leaves it out")
        for p in sorted(waits & marked):
            errors.append(f"{t['type']}: not_yet names {p}, but the table marks it")
    return errors


def check(data, dt):
    errors = []
    cols = [c["id"] for c in data["columns"]]
    rows = [t for g in data["setting_types"] for t in g["types"]]
    names = [t["type"] for t in rows]
    schemas = sorted(p.name[: -len(".schema.json")] for p in (ROOT / "schema" / "settings").glob("*.schema.json"))
    for s in schemas:
        if s not in names:
            errors.append(f"{s}: a setting schema without a row in {DATA.name}")
    for n in names:
        if n not in schemas:
            errors.append(f"{n}: no schema/settings/{n}.schema.json")
        if names.count(n) > 1:
            errors.append(f"{n}: listed twice")
    errors += schema_errors(rows, data)
    plug = plugins(dt)
    elsewhere = data.get("not_in_agent", {})
    for t in rows:
        n, base = t["type"], t["type"].split("@")[0]
        sup = t["support"]
        if sorted(sup) != sorted(cols) or any(v not in MARKS for v in sup.values()):
            errors.append(f"{n}: support needs one of {' '.join(MARKS)} for each of {', '.join(cols)}")
            continue
        plats, legacy_off = plug.get(base, (None, False))
        for col, platform in DESKTOP.items():
            if sup[col] == "—":
                continue
            if plats is None:
                if n not in elsewhere:
                    errors.append(f"{n}: marked {sup[col]} for {col}, but the agent has no plugin for it (or say where it is handled in not_in_agent)")
            elif platform not in plats:
                errors.append(f"{n}: marked {sup[col]} for {col}, but its agent plugin runs on {', '.join(sorted(plats))} only")
            elif col == "windows_legacy" and legacy_off:
                errors.append(f"{n}: marked {sup[col]} for Windows 7 to 8.1, but its plugin needs Windows 10")
        named = dt.java_users(n) or dt.java_users(base)
        if sup["android"] != "—" and not named and n not in elsewhere:
            errors.append(f"{n}: marked {sup['android']} for Android, but the Android agent never names it")
    feats = {f["section"]: f for f in data["features"]}
    titles = [s for _, s in sections()]
    for _, title in sections():
        if title not in feats:
            errors.append(f"FEATURES.md ### {title}: no entry in features")
    for f in data["features"]:
        if f["section"] not in titles:
            errors.append(f"feature {f['section']!r}: no such ### section in FEATURES.md")
        for t in f.get("types", []):
            if t not in names:
                errors.append(f"feature {f['section']!r}: unknown setting type {t}")
        for g in f.get("guides", []):
            path = g.split("#")[0]
            if not (ROOT / path).exists():
                errors.append(f"feature {f['section']!r}: guide {path} doesn't exist")
        for img in f.get("images", []):
            if not (ROOT / img).exists():
                errors.append(f"feature {f['section']!r}: image {img} doesn't exist")
        sup = f.get("support")
        if isinstance(sup, dict) and sorted(sup) != sorted(cols):
            errors.append(f"feature {f['section']!r}: support needs every column")
    for c in data["columns"]:
        for g in c.get("guides", []):
            if not (ROOT / g.split("#")[0]).exists():
                errors.append(f"column {c['id']}: guide {g} doesn't exist")
    return errors


def feature_support(f, data):
    """Column -> mark for a feature, or None for a feature of the server alone."""
    cols = [c["id"] for c in data["columns"]]
    sup = f.get("support")
    if isinstance(sup, dict):
        return sup
    if isinstance(sup, str):
        return {c: sup for c in cols}
    if f.get("types"):
        rows = {t["type"]: t for g in data["setting_types"] for t in g["types"]}
        out = {}
        for c in cols:
            best = max((rows[t]["support"][c] for t in f["types"]), key=lambda m: RANK[m])
            out[c] = best
        return out
    return None


def guide_label(path):
    """`docs/KIOSK.md#x` -> the guide's title."""
    p = ROOT / path.split("#")[0]
    first = p.read_text(encoding="utf-8").split("\n", 1)[0]
    return first.lstrip("# ").strip() or p.stem


def feature_block(f, data, prefix=""):
    lines = []
    sup = feature_support(f, data)
    if sup is None:
        lines.append(f"Runs on the server: works the same for devices of every operating system.")
    else:
        heads = [c["short"] for c in data["columns"]]
        lines.append("| " + " | ".join(heads) + " |")
        lines.append("|" + " :-: |" * len(heads))
        lines.append("| " + " | ".join(sup[c["id"]] for c in data["columns"]) + " |")
    extra = []
    if f.get("guides"):
        extra.append("**Guide:** " + ", ".join(f"[{guide_label(g)}]({prefix}{g})" for g in f["guides"]))
    if f.get("types"):
        extra.append("**Setting types:** " + ", ".join(f"`{t}`" for t in f["types"]))
    if extra:
        lines += ["", " · ".join(extra)]
    for img in f.get("images", []):
        alt = f.get("alt") or f["section"]
        lines += ["", f"![{alt}]({prefix}{img})"]
    return "\n".join(lines)


def types_table(data):
    cols = data["columns"]
    lines = [
        "| Setting type | " + " | ".join(c["title"] for c in cols) + " | Notes |",
        "| --- |" + " :-: |" * len(cols) + " --- |",
    ]
    for g in data["setting_types"]:
        lines.append(f"| **{g['group']}** |" + "  |" * (len(cols) + 1))
        for t in g["types"]:
            marks = " | ".join(t["support"][c["id"]] for c in cols)
            lines.append(f"| `{t['type']}` {t['title']} | {marks} | {t['notes']} |".replace("|  |", "|  |"))
    lines += ["", LEGEND, ""]
    lines += [c["footnote"] for c in cols if c.get("footnote")]
    return "\n".join(lines)


def replace_block(text, name, body):
    begin, end = f"<!-- {name}:begin -->", f"<!-- {name}:end -->"
    block = f"{begin}\n{body}\n{end}"
    if begin in text:
        return re.sub(re.escape(begin) + r".*?" + re.escape(end), lambda _: block, text, count=1, flags=re.S)
    return None


def types_md(data):
    text = TYPES_MD.read_text(encoding="utf-8")
    new = replace_block(text, "setting-types", types_table(data))
    if new is None:
        raise SystemExit("SETTING-TYPES.md: no <!-- setting-types:begin --> block")
    return new


def features_md(data):
    text = FEATURES.read_text(encoding="utf-8")
    for f in data["features"]:
        if f.get("no_block"):
            continue
        name = "os:" + slug(f["section"])
        body = feature_block(f, data)
        new = replace_block(text, name, body)
        if new is not None:
            text = new
            continue
        # First run: the block goes at the end of the section, before the next heading.
        m = re.search(r"^### " + re.escape(f["section"]) + r"\n", text, flags=re.M)
        nxt = re.search(r"^#{2,3} ", text[m.end():], flags=re.M)
        at = m.end() + (nxt.start() if nxt else len(text) - m.end())
        head = text[:at].rstrip("\n")
        text = head + f"\n\n<!-- {name}:begin -->\n{body}\n<!-- {name}:end -->\n\n" + text[at:].lstrip("\n")
    return text


def oses_md(data):
    text = OSES.read_text(encoding="utf-8")
    areas = {}
    for area, title in sections():
        areas.setdefault(area, []).append(title)
    feats = {f["section"]: f for f in data["features"]}
    out = []
    for c in data["columns"]:
        out.append(f"## {c['heading']}")
        out.append("")
        out.append(c["about"])
        out.append("")
        out.append("**Releases:**")
        out.append("")
        out += [f"- {r}" for r in c["releases"]]
        out.append("")
        out.append(f"**Agent:** {c['agent']}")
        if c.get("guides"):
            out.append("")
            out.append("**Guides:** " + ", ".join(f"[{guide_label(g)}]({g})" for g in c["guides"]))
        out.append("")
        out.append(f"### Features on {c['short']}")
        out.append("")
        out.append("| Area | Supported | Partly |")
        out.append("| --- | --- | --- |")
        for area, titles in areas.items():
            full, part = [], []
            for t in titles:
                f = feats.get(t)
                if not f or f.get("hide_in_os"):
                    continue
                sup = feature_support(f, data)
                mark = "✓" if sup is None else sup[c["id"]]
                link = f"[{t}](FEATURES.md#{slug(t)})"
                if mark == "✓":
                    full.append(link)
                elif mark == "◐":
                    part.append(link)
            if full or part:
                out.append(f"| {area} | {' · '.join(full) or '—'} | {' · '.join(part) or '—'} |")
        out.append("")
        out.append(f"### Setting types on {c['short']}")
        out.append("")
        for g in data["setting_types"]:
            have = [t for t in g["types"] if t["support"][c["id"]] != "—"]
            if not have:
                continue
            items = ", ".join(
                f"`{t['type']}`" + (" (partly)" if t["support"][c["id"]] == "◐" else "") for t in have
            )
            out.append(f"- **{g['group']}:** {items}")
        out.append("")
        out.append("Notes on each setting type: [Setting types by platform](SETTING-TYPES.md).")
        out.append("")
    new = replace_block(text, "os-list", "\n".join(out).rstrip("\n"))
    if new is None:
        raise SystemExit("OPERATING-SYSTEMS.md: no <!-- os-list:begin --> block")
    return new


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    write = "--write" in sys.argv
    data = json.loads(DATA.read_text(encoding="utf-8"))
    dt = doc_tables()
    errors = check(data, dt)
    if errors:
        print("\n".join(errors))
        sys.exit(1)
    stale = []
    for path, new in ((TYPES_MD, types_md(data)), (FEATURES, features_md(data)), (OSES, oses_md(data))):
        old = path.read_text(encoding="utf-8")
        if old != new:
            stale.append(path.name)
            if write:
                path.write_text(new, encoding="utf-8", newline="\n")
    if stale and not write:
        print("out of date: " + ", ".join(stale))
        print("run: python3 scripts/os-support.py --write")
        sys.exit(1)


if __name__ == "__main__":
    main()
