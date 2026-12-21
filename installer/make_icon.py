"""Generuje installer/straznik.ico i ikonę zasobnika."""

import struct
import zlib
from pathlib import Path

FILL, MARK = (16, 185, 129), (3, 20, 13)


def inside_shield(u, v):
    if not 0.08 <= v <= 0.94:
        return False
    half = 0.38 if v < 0.52 else 0.38 * max(0.0, 1 - ((v - 0.52) / 0.42) ** 1.6)
    top = 0.08 + 0.05 * (abs(u - 0.5) / 0.38) ** 2
    return v >= top and abs(u - 0.5) <= half


def on_check(u, v, w=0.075):
    pts = [(0.31, 0.50), (0.45, 0.64), (0.70, 0.36)]
    for (x1, y1), (x2, y2) in zip(pts, pts[1:]):
        dx, dy = x2 - x1, y2 - y1
        t = max(0, min(1, ((u - x1) * dx + (v - y1) * dy) / (dx * dx + dy * dy)))
        if ((u - x1 - t * dx) ** 2 + (v - y1 - t * dy) ** 2) ** 0.5 <= w / 2:
            return True
    return False


def png(n, ss=4):
    rows = []
    for y in range(n):
        row = bytearray([0])
        for x in range(n):
            acc = [0, 0, 0, 0]
            for sy in range(ss):
                for sx in range(ss):
                    u, v = (x + (sx + .5) / ss) / n, (y + (sy + .5) / ss) / n
                    if inside_shield(u, v):
                        c = MARK if on_check(u, v) else FILL
                        acc[0] += c[0]; acc[1] += c[1]; acc[2] += c[2]; acc[3] += 255
            k = ss * ss
            a = acc[3] // k
            row += bytes([acc[0] // max(1, acc[3] // 255), acc[1] // max(1, acc[3] // 255),
                          acc[2] // max(1, acc[3] // 255), a] if a else [0, 0, 0, 0])
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def main():
    sizes = [16, 24, 32, 48, 64, 128, 256]
    images = [png(s) for s in sizes]
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries, data = b"", b""
    for s, img in zip(sizes, images):
        entries += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(img), offset + len(data))
        data += img
    out = Path(__file__).resolve().parent / "straznik.ico"
    out.write_bytes(header + entries + data)
    print(f"Zapisano {out} ({out.stat().st_size} B)")
    tray = Path(__file__).resolve().parent.parent / "desktop" / "static" / "icon.png"
    tray.write_bytes(png(64))
    print(f"Zapisano {tray}")


if __name__ == "__main__":
    main()
