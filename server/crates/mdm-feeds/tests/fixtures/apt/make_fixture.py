# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Write the unsigned part of the apt test repository: a real .deb (`hello` 1.0-1), the
Packages index (plain and .gz) and Release. `make_fixture.sh` runs this, then signs.
"""

import gzip
import hashlib
import io
import os
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
MTIME = 1796000000


def tar_gz(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as t:
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = MTIME
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def ar(members):
    out = b"!<arch>\n"
    for name, data in members:
        hdr = f"{name:<16}{MTIME:<12}{0:<6}{0:<6}{0o100644:<8o}{len(data):<10}`\n".encode()
        out += hdr + data
        if len(data) % 2:
            out += b"\n"
    return out


def deb(package, version):
    control = (
        f"Package: {package}\nVersion: {version}\nArchitecture: amd64\n"
        "Maintainer: Test <t@test.invalid>\nDescription: example package\n"
    ).encode()
    return ar(
        [
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", tar_gz([("./control", control)])),
            ("data.tar.gz", tar_gz([("./usr/share/doc/hello/README", b"hello\n")])),
        ]
    )


def write(path, data):
    full = os.path.join(HERE, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "wb") as f:
        f.write(data)


def main():
    pkg = deb("hello", "1.0-1")
    write("pool/main/h/hello_1.0-1_amd64.deb", pkg)
    sha = hashlib.sha256(pkg).hexdigest()
    packages = (
        "Package: hello\nVersion: 1.0-1\nArchitecture: amd64\nMaintainer: Test <t@test.invalid>\n"
        f"Description: example package\nFilename: pool/main/h/hello_1.0-1_amd64.deb\nSize: {len(pkg)}\nSHA256: {sha}\n\n"
        "Package: hello\nVersion: 0.9-1\nArchitecture: amd64\nDescription: example package\n"
        f"Filename: pool/main/h/hello_0.9-1_amd64.deb\nSize: {len(pkg)}\nSHA256: {sha}\n"
    ).encode()
    gz = gzip.compress(packages, mtime=0)
    write("dists/stable/main/binary-amd64/Packages", packages)
    write("dists/stable/main/binary-amd64/Packages.gz", gz)
    release = (
        "Origin: MyDM test\nSuite: stable\nDate: Sat, 30 Nov 2026 10:00:00 UTC\n"
        "Architectures: amd64\nComponents: main\nSHA256:\n"
        f" {hashlib.sha256(packages).hexdigest()} {len(packages)} main/binary-amd64/Packages\n"
        f" {hashlib.sha256(gz).hexdigest()} {len(gz)} main/binary-amd64/Packages.gz\n"
    ).encode()
    write("dists/stable/Release", release)


if __name__ == "__main__":
    main()


