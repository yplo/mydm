# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Writes a tiny Windows update catalog in the layout of wsusscn2.cab, as stored cabinets
(called by make_fixture.sh in its container): python3 make_fixture.py <out.cab> <updates>."""

import struct
import sys

SECURITY = "0fa1201d-4330-4fa8-8ae9-b877473b6441"
PRODUCT = "aaaaaaaa-0000-4000-8000-000000000011"


def cab(files):
    """One folder, no compression; blocks of at most 32 KB."""
    data = b"".join(b for _, b in files)
    blocks = [data[i : i + 32768] for i in range(0, len(data), 32768)]
    entries, offset = b"", 0
    for name, body in files:
        entries += struct.pack("<IIHHHH", len(body), offset, 0, 0x5C21, 0, 0x20)
        entries += name.encode() + b"\0"
        offset += len(body)
    first_file = 36 + 8
    first_data = first_file + len(entries)
    out = b"".join(struct.pack("<IHH", 0, len(b), len(b)) + b for b in blocks)
    head = b"MSCF" + struct.pack(
        "<IIIIIBBHHHHH", 0, first_data + len(out), 0, first_file, 0, 3, 1, 1, len(files), 0, 1, 0
    )
    return head + struct.pack("<IHH", first_data, len(blocks), 0) + entries + out


def category(kind, id):
    return f'<Category Type="{kind}" Id="{id}" />'


def main(out, count):
    updates = [
        f'<Update UpdateId="{SECURITY}" RevisionNumber="1" RevisionId="1" />',
        f'<Update UpdateId="{PRODUCT}" RevisionNumber="1" RevisionId="2" />',
    ]
    details = [("1", "Security Updates", None), ("2", "Test Windows", None)]
    for n in range(count):
        rev = 100 + n
        updates.append(
            f'<Update UpdateId="bbbbbbbb-0000-4000-8000-{n:012d}" RevisionNumber="200" '
            f'RevisionId="{rev}" IsBundle="true" IsLeaf="true" CreationDate="2026-12-08T18:00:00Z">'
            f"<Categories>{category('UpdateClassification', SECURITY)}{category('Product', PRODUCT)}"
            "</Categories></Update>"
        )
        details.append((str(rev), f"Test security update {n} (KB990000{n})", f"990000{n}"))
    package = (
        '<OfflineSyncPackage CreationDate="2026-12-08T18:00:00Z" PackageVersion="1.1">'
        f"<Updates>{''.join(updates)}</Updates><FileLocations /></OfflineSyncPackage>"
    )
    parts = []
    for rev, title, kb in details:
        if kb:
            extended = (
                f'<ExtendedProperties MsrcSeverity="Critical"><KBArticleID>{kb}</KBArticleID>'
                "</ExtendedProperties>"
            )
            parts.append((f"x\\{rev}", extended.encode()))
        parts.append(
            (
                f"l\\en\\{rev}",
                f"<LocalizedProperties><Title>{title}</Title></LocalizedProperties>".encode(),
            )
        )
    index = (
        '<INDEX VERSION="1"><CABLIST XOR="0"><CAB NAME="package.cab" />'
        '<CAB NAME="package2.cab" RANGESTART="0" FILESDIR="1" /></CABLIST></INDEX>'
    )
    with open(out, "wb") as f:
        f.write(
            cab(
                [
                    ("index.xml", index.encode()),
                    ("package.cab", cab([("package.xml", package.encode())])),
                    ("package2.cab", cab(parts)),
                ]
            )
        )


main(sys.argv[1], int(sys.argv[2]))
