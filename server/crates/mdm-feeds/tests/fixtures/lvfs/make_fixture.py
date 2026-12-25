# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""The files make_fixture.sh signs, and the signature files around its signatures."""
import gzip
import hashlib
import json
import pathlib
import subprocess
import sys

GUID = "2082b5e0-7a64-478a-b1b2-e3404fab6dad"
CAB = b"this stands for the dock's cabinet\n"

COMPONENT = """<component type="firmware">
  <id>com.example.dock.firmware</id>
  <name>Dock</name>
  <developer_name>Example</developer_name>
  <provides><firmware type="flashed">{guid}</firmware></provides>
  <requires><id compare="ge" version="1.9.1">org.freedesktop.fwupd</id></requires>
  <custom><value key="LVFS::VersionFormat">triplet</value></custom>
  <releases>{releases}</releases>
</component>
"""
RELEASE = """
    <release version="{v}" timestamp="{t}" urgency="{u}">
      <location>dock-{v}.cab</location>
      <checksum type="sha256" filename="dock.bin" target="content">{other}</checksum>
      <description><p>Fixes the {v} thing.</p></description>
      <artifacts><artifact type="binary">
        <location>https://fwupd.org/downloads/dock-{v}.cab</location>
        <checksum type="sha256">{sha}</checksum>
        <size type="installed">11</size><size type="download">{size}</size>
      </artifact></artifacts>
    </release>"""


def write(name, data):
    pathlib.Path(name).write_bytes(data)


def zstd(data):
    js = "process.stdout.write(require('zlib').zstdCompressSync(require('fs').readFileSync(0)))"
    return subprocess.run(["node", "-e", js], input=data, stdout=subprocess.PIPE, check=True).stdout


def files():
    rel = [
        RELEASE.format(v=v, t=t, u=u, other="0" * 64, sha=hashlib.sha256(CAB + v.encode()).hexdigest(), size=len(CAB) + 5)
        for v, t, u in [("1.2.4", 1700000000, "critical"), ("1.2.3", 1600000000, "low")]
    ]
    xml = '<?xml version="1.0"?>\n<components origin="lvfs" version="0.9">\n%s</components>\n' % COMPONENT.format(
        guid=GUID, releases="".join(rel)
    )
    write("list.xml.zst", zstd(xml.encode()))
    write("dock.metainfo.xml", COMPONENT.format(guid=GUID, releases=rel[0]).encode())
    write("dock.bin", b"\x01\x02firmware\n")


def jcat(name, items):
    out = {"JcatVersionMajor": 0, "JcatVersionMinor": 2, "Items": []}
    for ident, aliases, kind, data in items:
        out["Items"].append(
            {"Id": ident, "AliasIds": aliases, "Blobs": [{"Kind": kind, "Flags": 1, "Data": data}]}
        )
    # The LVFS puts these bytes after its files.
    write(name, gzip.compress(json.dumps(out).encode(), mtime=0) + b"IHATECDN")


def jcats(tmp):
    p7 = lambda n: (pathlib.Path(tmp) / n).read_text()
    for n in ["list", "direct", "foreign"]:
        jcat(n + ".jcat", [("firmware-123.xml.zst", ["firmware.xml.zst"], 3, p7(n + ".p7"))])
    sha = hashlib.sha256(pathlib.Path("list.xml.zst").read_bytes()).hexdigest()
    jcat("checksum.jcat", [("firmware.xml.zst", [], 1, sha)])
    jcat("dock.jcat", [("dock.metainfo.xml", [], 3, p7("meta.p7")), ("dock.bin", [], 3, p7("bin.p7"))])


if sys.argv[1] == "files":
    files()
else:
    jcats(sys.argv[2])
