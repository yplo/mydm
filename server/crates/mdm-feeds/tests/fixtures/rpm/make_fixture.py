# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Write the unsigned part of the rpm test repository (make_fixture.sh signs it).

One package, hello-1.0-1.el9.x86_64.rpm: a lead, a signature header with an OpenPGP
signature over the main header (made by make_fixture.sh with key.asc), the main header with
name, version and a payload digest (as rpm 4.14+ writes it), and a small stand-in payload. Plus an aarch64
build the x86_64 feed must ignore, and a noarch package. primary.xml is gzip-compressed and
named by its SHA-256, as createrepo_c does.
"""

import gzip
import hashlib
import os
import struct
import sys

here = os.path.dirname(os.path.abspath(__file__))


def header(entries):
    """An rpm header structure; entries are (tag, type, value): 6 string, 8 string array,
    4 int32, 7 binary. Values are aligned as rpm aligns them (int32 to 4 bytes)."""
    index = b""
    store = b""
    for tag, ty, value in entries:
        if ty == 4:
            store += b"\0" * (-len(store) % 4)
            data, count = struct.pack(">I", value), 1
        elif ty == 7:
            data, count = value, len(value)
        elif ty == 8:
            data, count = b"".join(v.encode() + b"\0" for v in value), len(value)
        else:
            data, count = value.encode() + b"\0", 1
        index += struct.pack(">IIII", tag, ty, len(store), count)
        store += data
    return bytes([0x8E, 0xAD, 0xE8, 1, 0, 0, 0, 0]) + struct.pack(">II", len(entries), len(store)) + index + store


PAYLOAD = b"MyDM test payload (stands in for the compressed cpio archive)\n" * 4


def main_header(name, version, release, arch):
    return header([
        (1000, 6, name), (1001, 6, version), (1002, 6, release), (1011, 6, "MyDM tests"),
        (1022, 6, arch),
        # PAYLOADDIGEST (SHA-256 of the payload) and PAYLOADDIGESTALGO (8 = SHA-256), as rpm 4.14+.
        (5092, 8, [hashlib.sha256(PAYLOAD).hexdigest()]), (5093, 4, 8),
    ])


def rpm(name, version, release, arch, sig=None):
    lead = bytes([0xED, 0xAB, 0xEE, 0xDB, 3, 0, 0, 0, 0, 1]) + name.encode().ljust(66, b"\0") + bytes([0, 1, 0, 5])
    lead = lead.ljust(96, b"\0")
    # Tag 267 (DSAHEADER): rpm's tag for header signatures by DSA, ECDSA and EdDSA keys (the
    # test key is Ed25519); RSA keys use 268.
    out = lead + header([(267, 7, sig)] if sig else [])
    out += b"\0" * (-len(out) % 8)
    out += main_header(name, version, release, arch)
    return out + PAYLOAD


# Phase 1 (make_fixture.sh): write the main header for gpg to sign, then stop.
if len(sys.argv) > 2 and sys.argv[1] == "header":
    with open(sys.argv[2], "wb") as f:
        f.write(main_header("hello", "1.0", "1.el9", "x86_64"))
    sys.exit(0)

# Phase 2: the package, signed over its main header by key.asc when the signature is given.
sig = open(sys.argv[1], "rb").read() if len(sys.argv) > 1 else None
hello = rpm("hello", "1.0", "1.el9", "x86_64", sig)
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
