"""Grafiki kreatora instalacji: panel boczny i mała tarcza, w kilku rozmiarach DPI."""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

OUT = Path(__file__).resolve().parent / "wizard"
BG_TOP, BG_BOTTOM = (16, 26, 46), (10, 16, 28)
ACCENT, ACCENT2 = (16, 185, 129), (45, 212, 191)
INK = (3, 20, 13)
SIDE_SIZES = [(202, 386), (240, 459), (300, 574), (404, 772)]
SMALL_SIZES = [58, 72, 87, 116]


def shield_points(cx, cy, s):
    """Obrys tarczy jak w aplikacji."""
    def bez(p0, p1, p2, p3, n=24):
        return [tuple((1 - t) ** 3 * a + 3 * (1 - t) ** 2 * t * b + 3 * (1 - t) * t ** 2 * c + t ** 3 * d
                      for a, b, c, d in zip(p0, p1, p2, p3)) for t in (i / n for i in range(1, n + 1))]
    pts = [(60, 20), (92, 32), (92, 56)]
    pts += bez((92, 56), (92, 77), (78.5, 92), (60, 98))
    pts += bez((60, 98), (41.5, 92), (28, 77), (28, 56))
    pts += [(28, 32)]
    return [(cx + (x - 60) * s, cy + (y - 59) * s) for x, y in pts]


def draw_shield(img, cx, cy, s):
    """Tarcza z gradientem, rysowana w 4x dla gładkich krawędzi."""
    k = 4
    big = Image.new("RGBA", (img.width * k, img.height * k), (0, 0, 0, 0))
    mask = Image.new("L", big.size, 0)
    ImageDraw.Draw(mask).polygon(shield_points(cx * k, cy * k, s * k), fill=255)
    grad = Image.new("RGBA", big.size)
    gd = ImageDraw.Draw(grad)
    top, bottom = (cy - 40 * s) * k, (cy + 40 * s) * k
    for y in range(big.height):
        t = min(1, max(0, (y - top) / max(1, bottom - top)))
        gd.line([(0, y), (big.width, y)], fill=tuple(int(a + (b - a) * t) for a, b in zip(ACCENT2, ACCENT)) + (255,))
    big.paste(grad, (0, 0), mask)
    d = ImageDraw.Draw(big)
    w = max(2, int(7 * s * k))
    tick = [(cx + (x - 60) * s, cy + (y - 59) * s) for x, y in ((45, 60), (55, 70), (76, 48))]
    d.line([(x * k, y * k) for x, y in tick], fill=INK + (255,), width=w, joint="curve")
    for x, y in (tick[0], tick[-1]):
        d.ellipse([x * k - w / 2, y * k - w / 2, x * k + w / 2, y * k + w / 2], fill=INK + (255,))
    img.alpha_composite(big.resize(img.size, Image.LANCZOS))


def font(size, bold=False):
    for name in (["seguisb.ttf", "segoeuib.ttf"] if bold else ["segoeui.ttf"]) + ["arial.ttf"]:
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    return ImageFont.load_default()


def side(w, h):
    img = Image.new("RGBA", (w, h))
    d = ImageDraw.Draw(img)
    for y in range(h):
        t = y / (h - 1)
        d.line([(0, y), (w, y)], fill=tuple(int(a + (b - a) * t) for a, b in zip(BG_TOP, BG_BOTTOM)) + (255,))
    s = w / 202
    cx, cy = w / 2, h * 0.36
    glow = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    r = 78 * s
    ImageDraw.Draw(glow).ellipse([cx - r, cy - r, cx + r, cy + r], fill=ACCENT + (70,))
    img.alpha_composite(glow.filter(ImageFilter.GaussianBlur(34 * s)))
    ring = ImageDraw.Draw(img)
    rr = 62 * s
    ring.ellipse([cx - rr, cy - rr, cx + rr, cy + rr], outline=ACCENT + (90,), width=max(1, int(1.6 * s)))
    draw_shield(img, cx, cy, 1.05 * s)
    d = ImageDraw.Draw(img)
    f1, f2 = font(int(19 * s), bold=True), font(int(11.5 * s))
    for text, f, y, col in (("Strażnik Poczty", f1, h * 0.60, (227, 233, 243)),
                            ("ochrona przed phishingiem", f2, h * 0.60 + 27 * s, (138, 153, 179))):
        tw = d.textlength(text, font=f)
        d.text(((w - tw) / 2, y), text, font=f, fill=col)
    for i, line in enumerate(("• sprawdza nowe maile", "• phishing trafia do spamu", "• uczy się na Twoich oznaczeniach")):
        f3 = font(int(10.5 * s))
        tw = d.textlength(line, font=f3)
        d.text(((w - tw) / 2, h * 0.76 + i * 19 * s), line, font=f3, fill=(110, 200, 170))
    return img.convert("RGB")


def small(n):
    img = Image.new("RGBA", (n, n), (0, 0, 0, 0))
    draw_shield(img, n / 2, n / 2, n / 92)
    return img


def main():
    OUT.mkdir(exist_ok=True)
    for w, h in SIDE_SIZES:
        side(w, h).save(OUT / f"side_{w}x{h}.png", optimize=True)
    for n in SMALL_SIZES:
        small(n).save(OUT / f"small_{n}.png", optimize=True)
    print(f"Zapisano grafiki kreatora w {OUT}")


if __name__ == "__main__":
    main()
