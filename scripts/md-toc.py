#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Tables of contents for every Markdown file, and PLAN.md's progress figures.

Every tracked Markdown file with at least two sections gets a table of contents at the top (before
its first `##` heading) between `<!-- toc:begin -->` and `<!-- toc:end -->`, listing its `##` and
`###` headings with GitHub/GitLab anchors. A hand-written "Contents" section is replaced by it.
PLAN.md's "Progress: N of M work items done" lines are counted from TODO.md's checkboxes under
the phase of the same name.

    python3 scripts/md-toc.py --write    # update the files
    python3 scripts/md-toc.py --check    # CI: fail when a file is out of date
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BEGIN, END = "<!-- toc:begin -->", "<!-- toc:end -->"
# Test fixtures and third-party text keep their own layout.
SKIP = ("server/crates/mdm-feeds/tests/fixtures/",)


def files():
    out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "*.md"], cwd=ROOT,
                         capture_output=True, text=True, check=True).stdout.split("\n")
    return [ROOT / f for f in out if f and not f.startswith(SKIP) and (ROOT / f).exists()]


def slug(text):
    t = re.sub(r"<[^>]+>", "", text)
    t = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", t)  # links: keep the text
    t = t.strip().lower()
    t = re.sub(r"[^\w\- ]", "", t, flags=re.UNICODE)
    return t.replace(" ", "-")


def headings(text):
    """(level, title, anchor) of ## and ### headings outside code fences."""
    out, seen, fence = [], {}, False
    for line in text.split("\n"):
        if line.lstrip().startswith("```"):
            fence = not fence
            continue
        if fence:
            continue
        m = re.match(r"^(#{1,6}) (.+?)\s*#*\s*$", line)
        if not m:
            continue
        a = slug(m.group(2))
        n = seen.get(a, 0)
        seen[a] = n + 1
        if n:
            a = f"{a}-{n}"
        if len(m.group(1)) in (2, 3):
            out.append((len(m.group(1)), m.group(2), a))
    return out


def label(title):
    return re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title).strip()


def toc_block(text):
    hs = [h for h in headings(text) if label(h[1]).lower() != "contents"]
    lines = [BEGIN, "**Contents**", ""]
    for level, title, a in hs:
        lines.append(f"{'  ' * (level - 2)}- [{label(title)}](#{a})")
    lines.append(END)
    return "\n".join(lines)


def with_toc(text):
    if sum(1 for h in headings(text) if h[0] == 2) < 2:
        # Too short for a table of contents: leave it (and drop empty markers).
        return re.sub(rf"\n?{re.escape(BEGIN)}.*?{re.escape(END)}\n?", "\n", text, flags=re.S) if BEGIN in text else text
    # A hand-written "## Contents" section made of a list only becomes the markers.
    text = re.sub(r"(?ms)^## Contents\n\n(?:[ \t]*- \[[^\n]*\n)+\n?", f"{BEGIN}\n{END}\n\n", text, count=1)
    if BEGIN not in text:
        m = re.search(r"(?m)^## ", text)
        fence_before = text[: m.start()].count("```") % 2 if m else 0
        if not m or fence_before:
            return text
        text = text[: m.start()] + f"{BEGIN}\n{END}\n\n" + text[m.start():]
    block = toc_block(text)
    return re.sub(rf"{re.escape(BEGIN)}.*?{re.escape(END)}", lambda _: block, text, count=1, flags=re.S)


def plan_progress(plan, todo):
    """Fill PLAN.md's progress lines from TODO.md's checkboxes, phase by phase."""
    counts, cur = {}, None
    for line in todo.split("\n"):
        m = re.match(r"^### (Phase .+)$", line)
        if m:
            cur = m.group(1).strip()
            counts[cur] = [0, 0]
            continue
        if line.startswith("## "):
            cur = None
        if cur and re.match(r"^- \[[ xX]\] ", line) and not line.startswith(("- [ ] Exit test", "- [x] Exit test")):
            counts[cur][1] += 1
            if line[3] in "xX":
                counts[cur][0] += 1
    out, cur = [], None
    for line in plan.split("\n"):
        m = re.match(r"^### (Phase .+)$", line)
        if m:
            cur = m.group(1).strip()
        if cur in counts and line.startswith("Progress: "):
            d, t = counts[cur]
            line = re.sub(r"^Progress: \d+ of \d+", f"Progress: {d} of {t}", line)
        out.append(line)
    return "\n".join(out)


def main():
    write = "--write" in sys.argv
    stale = []
    for f in files():
        old = f.read_text(encoding="utf-8")
        new = with_toc(old)
        if f.name == "PLAN.md" and f.parent == ROOT:
            new = plan_progress(new, (ROOT / "TODO.md").read_text(encoding="utf-8"))
        if new != old:
            stale.append(f.relative_to(ROOT))
            if write:
                f.write_text(new, encoding="utf-8", newline="\n")
    for s in stale:
        print(("updated " if write else "out of date: ") + str(s))
    if stale and not write:
        print("run: python3 scripts/md-toc.py --write")
        sys.exit(1)


if __name__ == "__main__":
    main()
