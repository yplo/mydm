"""Write the unsigned part of the rpm test repository (make_fixture.sh signs it).

One package, hello-1.0-1.el9.x86_64.rpm: a lead and headers only (like
mdm_pkginfo::build::rpm), so the package reader finds its name and version. Plus an aarch64
build the x86_64 feed must ignore, and a noarch package. primary.xml is gzip-compressed and
named by its SHA-256, as createrepo_c does.
"""

import gzip
import hashlib
import os
import struct

here = os.path.dirname(os.path.abspath(__file__))


def header(entries):
    index = b""
    store = b""
    for tag, value in entries:
        index += struct.pack(">IIII", tag, 6, len(store), 1)
        store += value.encode() + b"\0"
    return bytes([0x8E, 0xAD, 0xE8, 1, 0, 0, 0, 0]) + struct.pack(">II", len(entries), len(store)) + index + store


def rpm(name, version, release, arch):
    lead = bytes([0xED, 0xAB, 0xEE, 0xDB, 3, 0, 0, 0, 0, 1]) + name.encode().ljust(66, b"\0") + bytes([0, 1, 0, 5])
    lead = lead.ljust(96, b"\0")
    out = lead + header([])
    out += b"\0" * (-len(out) % 8)
    out += header([(1000, name), (1001, version), (1002, release), (1011, "MyDM tests"), (1022, arch)])
    return out


hello = rpm("hello", "1.0", "1.el9", "x86_64")
os.makedirs(os.path.join(here, "Packages/h"), exist_ok=True)
with open(os.path.join(here, "Packages/h/hello-1.0-1.el9.x86_64.rpm"), "wb") as f:
    f.write(hello)
sha = hashlib.sha256(hello).hexdigest()

primary = f"""<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="3">
<package type="rpm">
  <name>hello</name>
  <arch>x86_64</arch>
  <version epoch="0" ver="1.0" rel="1.el9"/>
  <checksum type="sha256" pkgid="YES">{sha}</checksum>
  <summary>Prints a friendly greeting</summary>
  <description>The GNU hello program.</description>
  <packager>MyDM tests &lt;rpm@test.invalid&gt;</packager>
  <url>https://www.gnu.org/software/hello/</url>
  <time file="1764000000" build="1764000000"/>
  <size package="{len(hello)}" installed="0" archive="0"/>
  <location href="Packages/h/hello-1.0-1.el9.x86_64.rpm"/>
  <format>
    <rpm:license>GPL-3.0-or-later</rpm:license>
    <rpm:requires><rpm:entry name="glibc"/><rpm:entry name="libc.so.6()(64bit)"/></rpm:requires>
  </format>
</package>
<package type="rpm">
  <name>hello</name>
  <arch>aarch64</arch>
  <version epoch="0" ver="9.0" rel="1.el9"/>
  <checksum type="sha256" pkgid="YES">{"0" * 64}</checksum>
  <location href="Packages/h/hello-9.0-1.el9.aarch64.rpm"/>
</package>
<package type="rpm">
  <name>tzdata</name>
  <arch>noarch</arch>
  <version epoch="0" ver="2026a" rel="1.el9"/>
  <checksum type="sha256" pkgid="YES">{"1" * 64}</checksum>
  <summary>Timezone data</summary>
  <location href="Packages/t/tzdata-2026a-1.el9.noarch.rpm"/>
</package>
</metadata>
"""
gz = gzip.compress(primary.encode(), mtime=0)
gsha = hashlib.sha256(gz).hexdigest()
os.makedirs(os.path.join(here, "repodata"), exist_ok=True)
for f in os.listdir(os.path.join(here, "repodata")):
    os.remove(os.path.join(here, "repodata", f))
name = f"repodata/{gsha}-primary.xml.gz"
with open(os.path.join(here, name), "wb") as f:
    f.write(gz)
repomd = f"""<?xml version="1.0" encoding="UTF-8"?>
<repomd xmlns="http://linux.duke.edu/metadata/repo" xmlns:rpm="http://linux.duke.edu/metadata/rpm">
  <revision>1764000000</revision>
  <data type="primary">
    <checksum type="sha256">{gsha}</checksum>
    <open-checksum type="sha256">{hashlib.sha256(primary.encode()).hexdigest()}</open-checksum>
    <location href="{name}"/>
    <timestamp>1764000000</timestamp>
    <size>{len(gz)}</size>
  </data>
</repomd>
"""
with open(os.path.join(here, "repodata/repomd.xml"), "w", newline="\n") as f:
    f.write(repomd)
with open(os.path.join(here, "primary_name.txt"), "w", newline="\n") as f:
    f.write(name + "\n")
