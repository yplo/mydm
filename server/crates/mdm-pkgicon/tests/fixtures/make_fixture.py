#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Make the small test packages with icons in this folder.

icon.apk: an adaptive icon (gradient background, vector foreground with a moved group) and nothing
else, so the server has to draw it. icon.deb, icon.rpm: a 128-pixel PNG and a 16-pixel one, named by
a visible desktop file after a hidden one. icon.exe: a program with a 32-pixel icon resource, icons.exe one with three.
nsis-*.exe, inno-*.exe, 7z.exe: icon.exe with icons.exe packed behind it as those installers do, after a DLL with
more icons and beside a tool with one.
The pictures are plain colours. Needs the Android SDK's aapt2 (ANDROID_HOME, or the usual folder):
    python server/crates/mdm-pkgicon/tests/fixtures/make_fixture.py
"""
import gzip, io, lzma, os, pathlib, struct, subprocess, tarfile, tempfile, zlib

HERE = pathlib.Path(__file__).resolve().parent


def png(px, rgb):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    rows = (b"\0" + bytes(rgb) * px) * px
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", px, px, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b""))


GREEN, RED, BLUE = (0, 160, 64), (200, 0, 0), (0, 64, 200)
FILES = [
    ("usr/share/applications/aaa-helper.desktop",
     b"[Desktop Entry]\nType=Application\nName=Helper\nIcon=helper\nNoDisplay=true\n"),
    ("usr/share/applications/hello.desktop", b"[Desktop Entry]\nType=Application\nName=Hello\nIcon=hello\n"),
    ("usr/share/icons/hicolor/128x128/apps/hello.png", png(128, GREEN)),
    ("usr/share/icons/hicolor/16x16/apps/hello.png", png(16, RED)),
    ("usr/share/icons/hicolor/256x256/apps/helper.png", png(256, RED)),
]


def tar_gz(files):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as t:
        for name, data in files:
            info = tarfile.TarInfo("./" + name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), 9, mtime=0)


def deb():
    control = b"Package: hello-icon\nVersion: 1.0\nArchitecture: all\nMaintainer: Test <test@example.org>\nDescription: Icon test\n"
    out = b"!<arch>\n"
    for name, data in [("debian-binary", b"2.0\n"), ("control.tar.gz", tar_gz([("control", control)])),
                       ("data.tar.gz", tar_gz(FILES))]:
        out += f"{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(data):<10}`\n".encode() + data + b"\n" * (len(data) % 2)
    return out


def rpm():
    cpio = b""
    for i, (name, data) in enumerate([("./" + n, d) for n, d in FILES] + [("TRAILER!!!", b"")]):
        n = name.encode() + b"\0"
        mode = 0o100644 if data else 0
        fields = [i, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(n), 0]
        cpio += b"070701" + b"".join(b"%08x" % f for f in fields) + n
        cpio += b"\0" * (-len(cpio) % 4) + data
        cpio += b"\0" * (-len(cpio) % 4)
    empty = b"\x8e\xad\xe8\x01" + b"\0" * 12
    return b"\xed\xab\xee\xdb" + b"\0" * 92 + empty + empty + gzip.compress(cpio, 9, mtime=0)


def exe(colours=(BLUE,), flags=0x22):
    """A program with an icon of one picture per colour."""
    images = [png(32, c) for c in colours]
    n = len(images)
    groups = [struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHIH", 32, 32, 0, 0, 1, 32, len(d), i + 1)
              for i, d in enumerate(images)]
    base = 0x1000

    def directory(entries):  # (id, offset, is a directory)
        return (struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(entries))
                + b"".join(struct.pack("<II", i, o | (0x80000000 if d else 0)) for i, o, d in entries))

    # root | type 3 | type 14 | a directory of languages per resource | data entries | data
    each = 16 + 8 * n
    languages = 32 + 2 * each
    entries = languages + 2 * n * 24
    data_at = entries + 2 * n * 16
    rsrc = directory([(3, 32, True), (14, 32 + each, True)])
    for t in range(2):
        rsrc += directory([(i + 1, languages + (t * n + i) * 24, True) for i in range(n)])
    for i in range(2 * n):
        rsrc += directory([(1033, entries + i * 16, False)])
    for d in images + groups:
        rsrc += struct.pack("<IIII", base + data_at, len(d), 0, 0)
        data_at += len(d)
    rsrc += b"".join(images + groups)
    dos = b"MZ" + b"\0" * 58 + struct.pack("<I", 64)
    coff = b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, flags)
    opt = struct.pack("<H", 0x20B) + b"\0" * 110 + b"\0" * 16 + struct.pack("<II", base, len(rsrc)) + b"\0" * 104
    at = 64 + len(coff) + len(opt) + 40
    section = b".rsrc\0\0\0" + struct.pack("<IIII", len(rsrc), base, len(rsrc), at) + b"\0" * 16
    return dos + coff + opt + section + rsrc


def lzma1(data, *filters):
    """(settings, data packed with LZMA, after the filters)"""
    f = {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 23, "lc": 3, "lp": 0, "pb": 2}
    for start in filters:
        data = start(data)
    return b"\x5d" + struct.pack("<I", 1 << 23), lzma.compress(data, lzma.FORMAT_RAW, filters=[f])


def raw_deflate(data):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def nsis(files, solid, pack):
    files = [b"\1" * 300] + files  # the script first
    if solid:
        body = pack(b"".join(struct.pack("<I", len(f)) + f for f in files))
    else:
        body = b"".join(struct.pack("<I", len(p) | 0x80000000) + p for p in map(pack, files))
    return struct.pack("<I", 0) + b"\xef\xbe\xad\xdeNullsoftInst" + struct.pack("<II", 300, 28 + len(body)) + body


def inno_calls(data):
    """What Inno Setup does to programs before it packs them: call addresses counted from the file's start."""
    b = bytearray(data)
    for block in range(0, len(b), 0x10000):
        i, end = block, min(block + 0x10000, len(b))
        while i + 5 <= end:
            if b[i] not in (0xE8, 0xE9):
                i += 1
                continue
            if b[i + 4] in (0, 0xFF):
                rel = int.from_bytes(b[i + 1:i + 4], "little")
                if rel & 0x800000:
                    b[i + 4] ^= 0xFF
                b[i + 1:i + 4] = ((rel + i + 5) & 0xFFFFFF).to_bytes(3, "little")
            i += 5
    return bytes(b)


def inno(files, lzma2):
    data = b"a text\r\n" + b"".join(map(inno_calls, files)) + b"the end"
    if lzma2:
        f = [{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20}]
        return b"zlb\x1a\x10" + lzma.compress(data, lzma.FORMAT_RAW, filters=f)
    return b"zlb\x1a" + b"".join(lzma1(data))


def sevenz(files):
    """One folder: the x86 filter, then LZMA. The header is packed as well."""
    def number(n):
        return bytes([n]) if n < 0x80 else bytes([0xC0]) + struct.pack("<H", n)

    def streams(at, packed, folder, sizes, more=b""):
        return (b"\x06" + number(at) + b"\x01\x09" + number(len(packed)) + b"\x00\x07\x0b\x01\x00" + folder + b"\x0c"
                + b"".join(map(number, sizes)) + b"\x00" + more + b"\x00")

    raw = b"".join(files)
    x86 = [{"id": lzma.FILTER_X86}, {"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20}]
    filtered = lzma.decompress(lzma.compress(raw, lzma.FORMAT_RAW, filters=x86), lzma.FORMAT_RAW, filters=x86[1:])
    props, packed = lzma1(filtered)
    coder = b"\x23\x03\x01\x01\x05" + props
    folder = b"\x02\x04\x03\x03\x01\x03" + coder + b"\x00\x01"
    names = b"".join(n.encode("utf-16le") + b"\0\0" for n in ["a.dll", "tool.exe", "app.exe"][:len(files)])
    header = (b"\x01\x04" + streams(0, packed, folder, [len(raw)] * 2, b"\x08\x0d" + number(len(files)) + b"\x09"
              + b"".join(number(len(f)) for f in files[:-1]) + b"\x00")
              + b"\x05" + number(len(files)) + b"\x11" + number(len(names) + 1) + b"\x00" + names + b"\x00\x00")
    props, small = lzma1(header)
    last = b"\x17" + streams(len(packed), small, b"\x01\x23\x03\x01\x01\x05" + props, [len(header)])
    start = struct.pack("<QQI", len(packed) + len(small), len(last), zlib.crc32(last))
    return b"7z\xbc\xaf\x27\x1c\0\4" + struct.pack("<I", zlib.crc32(start)) + start + packed + small + last


def installers():
    many = [(i, 0, 0) for i in range(40, 240, 40)]
    inside = [exe(many, 0x2022), exe((RED,)), exe((GREEN, RED, BLUE))]
    lzma_stream = lambda d: b"".join(lzma1(d))
    return {
        "nsis-lzma.exe": nsis(inside, True, lzma_stream),
        "nsis-deflate.exe": nsis(inside, True, raw_deflate),
        "nsis-files.exe": nsis(inside, False, lzma_stream),
        "nsis-files-deflate.exe": nsis(inside, False, raw_deflate),
        "inno-lzma.exe": inno(inside, False),
        "inno-lzma2.exe": inno(inside, True),
        "7z.exe": sevenz(inside),
    }


ANDROID = 'xmlns:android="http://schemas.android.com/apk/res/android"'
APK = {
    "AndroidManifest.xml": f"""<manifest {ANDROID} package="org.example.icon" android:versionCode="1" android:versionName="1.0">
    <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="35" />
    <application android:label="Icon" android:icon="@mipmap/ic_launcher" android:hasCode="false" /></manifest>""",
    "res/mipmap-anydpi-v26/ic_launcher.xml": f"""<adaptive-icon {ANDROID}>
    <background android:drawable="@drawable/background" /><foreground android:drawable="@drawable/foreground" /></adaptive-icon>""",
    "res/drawable/background.xml": f"""<shape {ANDROID}><solid android:color="@color/back" /></shape>""",
    "res/values/colors.xml": """<resources><color name="back">#0040C8</color></resources>""",
    # A white 36x36 square in the middle, drawn at the corner and moved there by its group.
    "res/drawable/foreground.xml": f"""<vector {ANDROID} android:width="108dp" android:height="108dp"
    android:viewportWidth="108" android:viewportHeight="108"><group android:translateX="36" android:translateY="36">
    <path android:fillColor="#FFFFFF" android:pathData="M0,0h36v36h-36z" /></group></vector>""",
}


def apk(out):
    sdk = pathlib.Path(os.environ.get("ANDROID_HOME") or pathlib.Path(os.environ["LOCALAPPDATA"]) / "Android/Sdk")
    aapt2 = next(p for p in sorted(sdk.glob("build-tools/*/aapt2*"), reverse=True))
    jar = sorted(sdk.glob("platforms/android-35*/android.jar"))[0]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        for name, text in APK.items():
            p = tmp / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text('<?xml version="1.0" encoding="utf-8"?>\n' + text, encoding="utf-8")
        subprocess.run([aapt2, "compile", "--dir", tmp / "res", "-o", tmp / "res.zip"], check=True)
        subprocess.run([aapt2, "link", "-o", out, "-I", jar, "--manifest", tmp / "AndroidManifest.xml", tmp / "res.zip"],
                       check=True)


(HERE / "icon.deb").write_bytes(deb())
(HERE / "icon.rpm").write_bytes(rpm())
(HERE / "icon.exe").write_bytes(exe())
(HERE / "icons.exe").write_bytes(exe((GREEN, RED, BLUE)))
apk(HERE / "icon.apk")
for name, packed in installers().items():
    (HERE / name).write_bytes(exe() + packed)
for p in sorted({*HERE.glob("*.exe"), *HERE.glob("icon.*")}):
    print(p.name, p.stat().st_size)
