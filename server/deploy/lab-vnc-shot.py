# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab: take a screenshot of a VMware VM over its built-in VNC server (no password, lab only).

Enable in the .vmx while the VM is off: RemoteDisplay.vnc.enabled = "TRUE" and
RemoteDisplay.vnc.port = "59xx". Then: python lab-vnc-shot.py 127.0.0.1 5911 shot.png
Speaks just enough RFB 3.8 (security type None, raw encoding, 32-bit pixels) to grab one frame,
so it needs nothing beyond the Python standard library. Optional `--keys TEXT` types text first
(`\\n` for Enter) to drive a boot menu; optional `--click X,Y` clicks there first (before the keys).
"""
import socket
import struct
import sys
import time
import os
import zlib


def recvn(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise EOFError("VNC server closed the connection")
        b += c
    return b


def connect(host, port):
    s = socket.create_connection((host, port), timeout=20)
    recvn(s, 12)
    s.sendall(b"RFB 003.008\n")
    n = recvn(s, 1)[0]
    types = recvn(s, n)
    if 1 not in types:
        raise SystemExit(f"VNC needs authentication (types {list(types)}); lab VMs use none")
    s.sendall(b"\x01")
    if struct.unpack(">I", recvn(s, 4))[0] != 0:
        raise SystemExit("VNC security handshake failed")
    s.sendall(b"\x01")  # shared
    w, h = struct.unpack(">HH", recvn(s, 4))
    recvn(s, 16)
    name_len = struct.unpack(">I", recvn(s, 4))[0]
    recvn(s, name_len)
    # 32 bpp, depth 24, little endian, true colour, RGB at shifts 16/8/0.
    s.sendall(struct.pack(">BxxxBBBBHHHBBBxxx", 0, 32, 24, 0, 1, 255, 255, 255, 16, 8, 0))
    s.sendall(struct.pack(">BxHi", 2, 1, 0))  # raw encoding only
    return s, w, h


KEYSYM = {"\n": 0xFF0D, "\b": 0xFF08, "\t": 0xFF09}


NAMED = {"{down}": 0xFF54, "{up}": 0xFF52, "{enter}": 0xFF0D, "{esc}": 0xFF1B, "{tab}": 0xFF09,
         "{space}": 0x20, "{left}": 0xFF51, "{right}": 0xFF53, "{backspace}": 0xFF08}
# Key combinations: modifiers held while the last key is pressed (Windows sign-in, Run box).
COMBOS = {"{ctrlaltdel}": (0xFFE3, 0xFFE9, 0xFFFF), "{winr}": (0xFFEB, ord("r")), "{winb}": (0xFFEB, ord("b")),
          "{altf4}": (0xFFE9, 0xFFC1), "{alttab}": (0xFFE9, 0xFF09), "{shifttab}": (0xFFE1, 0xFF09),
          "{ctrlb}": (0xFFE3, ord("b")),  # tmux prefix (Anaconda's log panes)
          "{ctrlaltf3}": (0xFFE3, 0xFFE9, 0xFFC0), "{ctrlaltf1}": (0xFFE3, 0xFFE9, 0xFFBE),
          "{ctrlaltf2}": (0xFFE3, 0xFFE9, 0xFFBF), "{super}": (0xFFEB,)}  # Linux text console and back


def type_text(s, text):
    import re
    for tok in re.findall(r"\{[a-z0-9]+\}|.", text, re.S):
        if tok in COMBOS:
            keys = COMBOS[tok]
            for k in keys:
                s.sendall(struct.pack(">BBxxI", 4, 1, k))
                time.sleep(0.05)
            for k in reversed(keys):
                s.sendall(struct.pack(">BBxxI", 4, 0, k))
            time.sleep(float(os.environ.get("VNC_KEY_DELAY", "0.05")))
            continue
        k = NAMED.get(tok) or KEYSYM.get(tok, ord(tok[0]))
        # VMware's VNC server types the unshifted key for a shifted keysym: hold Shift (US layout).
        shifted = len(tok) == 1 and (tok.isupper() or tok in '~!@#$%^&*()_+{}|:"<>?')
        if shifted:
            s.sendall(struct.pack(">BBxxI", 4, 1, 0xFFE1))
        for down in (1, 0):
            s.sendall(struct.pack(">BBxxI", 4, down, k))
        if shifted:
            s.sendall(struct.pack(">BBxxI", 4, 0, 0xFFE1))
        time.sleep(float(os.environ.get("VNC_KEY_DELAY", "0.05")))


def frame(s, w, h):
    s.sendall(struct.pack(">BBHHHH", 3, 0, 0, 0, w, h))
    px = bytearray(w * h * 4)
    while True:
        t = recvn(s, 1)[0]
        if t == 0:
            recvn(s, 1)
            n = struct.unpack(">H", recvn(s, 2))[0]
            for _ in range(n):
                x, y, rw, rh, enc = struct.unpack(">HHHHi", recvn(s, 12))
                if enc == -223:  # DesktopSize
                    w, h = rw, rh
                    px = bytearray(w * h * 4)
                    s.sendall(struct.pack(">BBHHHH", 3, 0, 0, 0, w, h))
                    continue
                data = recvn(s, rw * rh * 4)
                for row in range(rh):
                    o = ((y + row) * w + x) * 4
                    px[o:o + rw * 4] = data[row * rw * 4:(row + 1) * rw * 4]
            return w, h, px
        elif t == 1:
            recvn(s, 3)
            _, n = struct.unpack(">HH", recvn(s, 4))
            recvn(s, n * 6)
        elif t == 2:
            pass
        elif t == 3:
            recvn(s, 3)
            recvn(s, struct.unpack(">I", recvn(s, 4))[0])


def png(path, w, h, px):
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        row = px[y * w * 4:(y + 1) * w * 4]
        for x in range(w):
            b, g, r = row[x * 4], row[x * 4 + 1], row[x * 4 + 2]
            raw += bytes((r, g, b))
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
        f.write(chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)))
        f.write(chunk(b"IDAT", zlib.compress(bytes(raw), 6)))
        f.write(chunk(b"IEND", b""))


def main():
    a = sys.argv[1:]
    keys = None
    if "--keys" in a:
        i = a.index("--keys")
        keys = a[i + 1].encode().decode("unicode_escape")
        del a[i:i + 2]
    click = None
    if "--click" in a:
        i = a.index("--click")
        click = tuple(int(v) for v in a[i + 1].split(","))
        del a[i:i + 2]
    host, port, out = a[0], int(a[1]), a[2]
    s, w, h = connect(host, port)
    if click:
        x, y = click
        # PointerEvent: move, press, release the left button.
        for mask in (0, 1, 0):
            s.sendall(struct.pack(">BBHH", 5, mask, x, y))
            time.sleep(0.1)
        time.sleep(1)
    if keys:
        type_text(s, keys)
        time.sleep(1)
    w, h, px = frame(s, w, h)
    png(out, w, h, px)
    print(f"{out}: {w}x{h}")


if __name__ == "__main__":
    main()
