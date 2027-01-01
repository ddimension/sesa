#!/usr/bin/env python3
"""Derives the macOS menu bar template images from tray.png (standard library only).

A template image is black; the alpha channel is the shape. The shape is the white key of
tray.png, cropped to a square; the pending variant adds a dot in the upper right corner.
Run from any directory: python3 crates/sesa-gui/icons/make-template.py
"""

import pathlib
import struct
import zlib

HERE = pathlib.Path(__file__).resolve().parent


def read_rgba(path):
    data = path.read_bytes()
    pos, idat, size = 8, b"", None
    while pos < len(data):
        length, kind = struct.unpack(">I4s", data[pos : pos + 8])
        body = data[pos + 8 : pos + 8 + length]
        if kind == b"IHDR":
            width, height, depth, colour, _, _, interlace = struct.unpack(">IIBBBBB", body)
            assert (depth, colour, interlace) == (8, 6, 0), "8-bit RGBA expected"
            size = width, height
        elif kind == b"IDAT":
            idat += body
        pos += 12 + length
    width, height = size
    raw, stride, rows = zlib.decompress(idat), width * 4, []
    prev = bytearray(stride)
    for y in range(height):
        start = y * (stride + 1)
        method, row = raw[start], bytearray(raw[start + 1 : start + 1 + stride])
        for i in range(stride):
            a = row[i - 4] if i >= 4 else 0
            b, c = prev[i], prev[i - 4] if i >= 4 else 0
            if method == 1:
                row[i] = (row[i] + a) & 255
            elif method == 2:
                row[i] = (row[i] + b) & 255
            elif method == 3:
                row[i] = (row[i] + (a + b) // 2) & 255
            elif method == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pred = a if pa <= pb and pa <= pc else b if pb <= pc else c
                row[i] = (row[i] + pred) & 255
        rows.append(row)
        prev = row
    return width, height, rows


def write_template(path, alpha):
    side = len(alpha)

    def chunk(kind, body):
        crc = zlib.crc32(kind + body)
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", crc)

    raw = b"".join(b"\0" + b"".join(bytes((0, 0, 0, a)) for a in row) for row in alpha)
    path.write_bytes(
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", side, side, 8, 6, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def main():
    width, height, rows = read_rgba(HERE / "tray.png")
    # The key is white on a blue square: the red channel tells them apart, also at the edges.
    blue = rows[height // 2][4 * 2]
    key = {
        (x, y): round(max(0, rows[y][x * 4] - blue) * 255 / (255 - blue) * rows[y][x * 4 + 3] / 255)
        for y in range(height)
        for x in range(width)
    }
    xs = [x for (x, _), a in key.items() if a > 16]
    ys = [y for (_, y), a in key.items() if a > 16]
    side = max(max(xs) - min(xs), max(ys) - min(ys)) + 5
    left = (min(xs) + max(xs) - side + 1) // 2
    top = (min(ys) + max(ys) - side + 1) // 2
    idle = [[key.get((left + x, top + y), 0) for x in range(side)] for y in range(side)]
    write_template(HERE / "tray-template.png", idle)

    radius = side * 0.17
    cx, cy = side - radius - 0.5, radius + 0.5
    pending = [row[:] for row in idle]
    for y in range(side):
        for x in range(side):
            distance = ((x - cx) ** 2 + (y - cy) ** 2) ** 0.5
            if distance <= radius + 3:  # a clear ring around the dot
                pending[y][x] = round(255 * min(1, max(0, radius + 0.5 - distance)))
    write_template(HERE / "tray-pending-template.png", pending)


if __name__ == "__main__":
    main()
