#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Check that relative links in the repository's Markdown files point at files that exist, and that
every PNG under docs/ is intact (CI job `docs`). A PNG whose CR LF bytes were rewritten (a line-ending
fix run over every changed file) fails its signature or chunk CRCs and shows as a broken image."""
import os, re, struct, sys, zlib
root = sys.argv[1] if len(sys.argv) > 1 else "."
bad = 0
link = re.compile(r'\]\(([^)\s]+)\)')
for dp, dns, fns in os.walk(root):
    dns[:] = [d for d in dns if d not in ('.git','node_modules','target','build','.gradle')]
    for fn in fns:
        if not fn.endswith('.md'): continue
        p = os.path.join(dp, fn)
        txt = open(p, encoding='utf-8').read()
        txt = re.sub(r'```.*?```', '', txt, flags=re.S)
        for m in link.finditer(txt):
            t = m.group(1).split('#')[0]
            if not t or re.match(r'^[a-z]+:', t): continue
            if not os.path.exists(os.path.normpath(os.path.join(dp, t))):
                bad += 1; print(os.path.relpath(p, root), '->', m.group(1))

def png_ok(path):
    b = open(path, 'rb').read()
    if b[:8] != bytes.fromhex('89504e470d0a1a0a'): return False
    i = 8
    while i + 12 <= len(b):
        n = struct.unpack('>I', b[i:i+4])[0]
        if i + 12 + n > len(b): return False
        if zlib.crc32(b[i+4:i+8+n]) & 0xffffffff != struct.unpack('>I', b[i+8+n:i+12+n])[0]: return False
        if b[i+4:i+8] == b'IEND': return True
        i += 12 + n
    return False

broken_png = 0
for dp, dns, fns in os.walk(os.path.join(root, 'docs')):
    for fn in fns:
        if fn.lower().endswith('.png') and not png_ok(os.path.join(dp, fn)):
            broken_png += 1; print('damaged PNG:', os.path.relpath(os.path.join(dp, fn), root))
print(bad, "broken links,", broken_png, "damaged images")
sys.exit(1 if bad or broken_png else 0)
