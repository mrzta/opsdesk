#!/usr/bin/env python3
"""Draws the app's icon and the four next to the clock, without an image library: the website's shield
with a keyhole. Every size is drawn on its own. Run it again after changing something here."""

import struct
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
TRAY = HERE.parent / "internal" / "ui" / "icons"
BLUE, GREY = (91, 141, 239), (138, 148, 163)
TOP, BOTTOM = (118, 163, 247), (63, 111, 214)  # the tile, from top to bottom
AMBER, RED, WHITE = (240, 178, 50), (229, 72, 77), (255, 255, 255)

# Everything is drawn on a field of 64 by 64.


def half(y: float) -> float:
    """Half the shield's width at height y; the curve goes from (24, 31) down to the point (0, 60.5)."""
    if not 4 <= y <= 60.5:
        return -1
    if y <= 31:
        return min(24.0, (y - 4) * 24 / 9)
    low, high = 0.0, 1.0
    for _ in range(20):
        t = (low + high) / 2
        u = 1 - t
        at = 31 * u**3 + 3 * 46.5 * u * u * t + 3 * 55.5 * u * t * t + 60.5 * t**3
        low, high = (t, high) if at < y else (low, t)
    u = 1 - low
    return 24 * u**3 + 3 * 24 * u * u * low + 3 * 14 * u * low * low


def shield(x, y, scale):
    y = 32 + (y - 32) / scale
    return abs(x - 32) / scale <= half(y)


def keyhole(x, y, scale):
    x, y = (x - 32) / scale, (y - 31) / scale
    return x * x + (y + 3.5) ** 2 <= 6.5**2 or 0 <= y <= 13 and abs(x) <= 3.3 + y * 2.4 / 13


def app(x, y):
    dx, dy = max(abs(x - 32) - 17, 0), max(abs(y - 32) - 17, 0)
    if dx * dx + dy * dy > 14 * 14:
        return None
    if shield(x, y, 0.7) and not keyhole(x, y, 0.95):
        return WHITE
    return tuple(a + (b - a) * y / 64 for a, b in zip(TOP, BOTTOM, strict=True))


def tray(colour, badge=None):
    def at(x, y):
        dx, dy = x - 47, y - 47
        if badge and dx * dx + dy * dy <= 19 * 19:  # the badge with a clear edge around it
            if badge == "warning":
                return AMBER if 32 <= y <= 60 and abs(dx) <= (y - 32) * 15 / 28 else None
            if dx * dx + dy * dy > 15 * 15:
                return None
            return WHITE if abs(abs(dx) - abs(dy)) <= 3.5 and abs(dx) <= 7.5 else RED
        return colour if shield(x, y, 1.04) and not keyhole(x, y, 1.25) else None

    return at


def png(size, at):
    fine = 4 if size > 64 else 8
    step = 64 / size / fine
    rows = bytearray()
    for py in range(size):
        rows.append(0)
        for px in range(size):
            seen = [
                c
                for sy in range(fine)
                for sx in range(fine)
                if (c := at((px * fine + sx + 0.5) * step, (py * fine + sy + 0.5) * step))
            ]
            if seen:
                rows += bytes(round(sum(c[i] for c in seen) / len(seen)) for i in range(3))
                rows.append(round(255 * len(seen) / fine**2))
            else:
                rows += bytes(4)
    head = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + b"".join(
        struct.pack(">I", len(d)) + k + d + struct.pack(">I", zlib.crc32(k + d))
        for k, d in ((b"IHDR", head), (b"IDAT", zlib.compress(bytes(rows), 9)), (b"IEND", b""))
    )


def write(path, at, sizes):
    images = [png(size, at) for size in sizes]
    table, offset = struct.pack("<HHH", 0, 1, len(sizes)), 6 + 16 * len(sizes)
    for size, data in zip(sizes, images, strict=True):
        table += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    path.write_bytes(table + b"".join(images))


write(HERE / "app.ico", app, (16, 20, 24, 32, 40, 48, 64, 256))
for name, look in (
    ("healthy", tray(BLUE)),
    ("warning", tray(BLUE, "warning")),
    ("critical", tray(BLUE, "critical")),
    ("not-connected", tray(GREY)),
):
    write(TRAY / (name + ".ico"), look, (16, 20, 24, 32, 40, 48))
