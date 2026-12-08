#!/usr/bin/env python3
"""Generates the SVG diagrams used in docs/.

Run from anywhere:  python3 docs/images/generate_diagrams.py

All byte values shown in the diagrams are computed here by a tiny reference
AES implementation (checked against FIPS-197 at start-up), so the pictures
always agree with the text and with the C code. Only the Python standard
library is needed.

The style matches the animations in animations/: rounded byte tiles, one
pastel colour per state column, Inter for labels and JetBrains Mono for
bytes. GitHub shows SVGs as images, which cannot load web fonts, so every SVG
embeds small subsets of the fonts it uses (see fonts/subset_fonts.py).
"""

import base64
import os
import struct
import zlib
from itertools import pairwise

OUT_DIR = os.path.dirname(os.path.abspath(__file__))
FONT_DIR = os.path.join(OUT_DIR, "fonts")

# ---------------------------------------------------------------------------
# A minimal AES used only to compute the numbers shown in the diagrams.
# ---------------------------------------------------------------------------


def xtime(a):
    a <<= 1
    return (a ^ 0x11B) if a & 0x100 else a


def gmul(a, b):
    p = 0
    while b:
        if b & 1:
            p ^= a
        a = xtime(a)
        b >>= 1
    return p


def ginv(a):
    return next((b for b in range(256) if gmul(a, b) == 1), 0)


def _sbox_entry(x):
    b = ginv(x)
    r = b
    for s in range(1, 5):
        r ^= ((b << s) | (b >> (8 - s))) & 0xFF
    return r ^ 0x63


SBOX = [_sbox_entry(x) for x in range(256)]
MIX = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]


def state_from(b):
    return [[b[r + 4 * c] for c in range(4)] for r in range(4)]


def state_bytes(s):
    return [s[r][c] for c in range(4) for r in range(4)]


def sub_bytes(s):
    return [[SBOX[v] for v in row] for row in s]


def shift_rows(s):
    return [[s[r][(c + r) % 4] for c in range(4)] for r in range(4)]


def mix_column(col):
    return [
        gmul(MIX[r][0], col[0]) ^ gmul(MIX[r][1], col[1]) ^ gmul(MIX[r][2], col[2]) ^ gmul(MIX[r][3], col[3])
        for r in range(4)
    ]


def mix_columns(s):
    cols = [mix_column([s[r][c] for r in range(4)]) for c in range(4)]
    return [[cols[c][r] for c in range(4)] for r in range(4)]


def add_round_key(s, k):
    return [[s[r][c] ^ k[r][c] for c in range(4)] for r in range(4)]


def expand_key(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i : 4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [SBOX[v] for v in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = xtime(rcon)
        elif nk > 6 and i % nk == 4:
            t = [SBOX[v] for v in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t, strict=True)])
    return w, nr


def round_key(w, i):
    return state_from(sum(w[4 * i : 4 * i + 4], []))


def encrypt_trace(key, pt):
    """Returns the states after the initial AddRoundKey, after round 1, ..., after round Nr."""
    w, nr = expand_key(key)
    s = add_round_key(state_from(pt), round_key(w, 0))
    states = [s]
    for rnd in range(1, nr + 1):
        s = shift_rows(sub_bytes(s))
        if rnd != nr:
            s = mix_columns(s)
        s = add_round_key(s, round_key(w, rnd))
        states.append(s)
    return states


def encrypt_block(key, block):
    return bytes(state_bytes(encrypt_trace(key, block)[-1]))


def ecb_encrypt(key, data):
    cache = {}  # ECB maps equal blocks to equal blocks, so each distinct block is encrypted once
    out = b""
    for i in range(0, len(data), 16):
        block = data[i : i + 16]
        if block not in cache:
            cache[block] = encrypt_block(key, block)
        out += cache[block]
    return out


def cbc_encrypt(key, iv, data):
    out, prev = b"", iv
    for i in range(0, len(data), 16):
        prev = encrypt_block(key, bytes(a ^ b for a, b in zip(data[i : i + 16], prev, strict=True)))
        out += prev
    return out


def h(b):
    return bytes.fromhex(b)


FIPS_KEY = h("2b7e151628aed2a6abf7158809cf4f3c")
FIPS_PT = h("3243f6a8885a308d313198a2e0370734")
TEXT_KEY = b"Thats my Kung Fu"
TEXT_PT = b"Two One Nine Two"
TEXT_PT2 = b"Two One Nine Twn"

assert bytes(state_bytes(encrypt_trace(FIPS_KEY, FIPS_PT)[-1])).hex() == "3925841d02dc09fbdc118597196a0b32"
assert bytes(state_bytes(encrypt_trace(TEXT_KEY, TEXT_PT)[-1])).hex() == "29c3505f571420f6402299b31a02d73a"

# ---------------------------------------------------------------------------
# A tiny SVG builder with a shared visual style.
# ---------------------------------------------------------------------------

# Fallbacks only matter for tools that ignore the embedded fonts.
FONT = "Inter, 'Segoe UI', Helvetica, Arial, sans-serif"
MONO = "'JetBrains Mono', Consolas, Menlo, 'DejaVu Sans Mono', monospace"
# (family, weight) -> subset file; "normal" and "bold" text map to these weights.
FACES = {
    ("Inter", 400): "Inter-Regular.woff2",
    ("Inter", 600): "Inter-SemiBold.woff2",
    ("JetBrains Mono", 500): "JetBrainsMono-Medium.woff2",
    ("JetBrains Mono", 700): "JetBrainsMono-Bold.woff2",
}

# Palette shared with animations/aes_steps.py.
INK = "#1e293b"
MUTED = "#64748b"
FAINT = "#94a3b8"
LINE = FAINT  # connectors, arrows and XOR circles
SLOT_FILL = "#f8fafc"
SLOT_STROKE = "#cbd5e1"
NEUTRAL_FILL = "#f1f5f9"
DARK_FILL = "#e2e8f0"
STEP_FILL = "#e0f2fe"
STEP_STROKE = "#0284c7"
KEY_FILL = "#fee2e2"
KEY_STROKE = "#dc2626"
HI_FILL = "#fde68a"
HI_STROKE = "#d97706"
# One colour per state column: (fill, stroke)
COLS = [("#dbeafe", "#2563eb"), ("#ffedd5", "#ea580c"), ("#dcfce7", "#16a34a"), ("#f3e8ff", "#9333ea")]
SOFT_HI_FILL = "#fef3c7"
# The outline that goes with each fill.
STROKES = {
    SLOT_FILL: SLOT_STROKE,
    NEUTRAL_FILL: FAINT,
    DARK_FILL: MUTED,
    STEP_FILL: STEP_STROKE,
    KEY_FILL: KEY_STROKE,
    HI_FILL: HI_STROKE,
    SOFT_HI_FILL: "#fcd34d",
    **dict(COLS),
}


def _charset():
    with open(os.path.join(FONT_DIR, "charset.txt"), encoding="utf-8") as f:
        return set("".join(line.rstrip("\n") for line in f if not line.startswith("#")))


CHARSET = _charset() | set("⁰¹²³⁴⁵⁶⁷⁸⁹⁻")  # superscripts are drawn as small characters by rich()


SUPERSCRIPTS = str.maketrans("⁰¹²³⁴⁵⁶⁷⁸⁹⁻", "0123456789−")


def esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def rich(s, size=14, mono=False):
    """Escapes text and turns Unicode superscript digits into real superscripts.

    Fonts draw the Unicode superscript characters inconsistently (some fall back
    to other fonts), so they are rendered as raised, smaller ordinary digits.
    Inter's ⊕ is as large as a capital O, so in Inter text it is drawn with the
    smaller ⊕ of JetBrains Mono.
    """
    out, sup = [], ""
    for ch in str(s) + "\0":
        if ch in "⁰¹²³⁴⁵⁶⁷⁸⁹⁻":
            sup += ch
            continue
        if sup:
            rise = round(size * 0.4, 1)
            out.append(
                f'<tspan dy="-{rise}" font-size="{round(size * 0.7, 1)}">{sup.translate(SUPERSCRIPTS)}'
                f'</tspan><tspan dy="{rise}">\u200b</tspan>'
            )
            sup = ""
        if ch == "⊕" and not mono:
            out.append(f'<tspan font-family="{MONO}">⊕</tspan>')
        elif ch != "\0":
            out.append(esc(ch))
    return "".join(out)


class Svg:
    def __init__(self, width, height):
        self.w, self.h = width, height
        self.items = []
        self.markers = {}
        self.faces = set()

    def _marker(self, color):
        mid = "arrow-" + color.lstrip("#")
        self.markers[mid] = color
        return mid

    def rect(self, x, y, w, h, fill=SLOT_FILL, stroke=SLOT_STROKE, rx=6, sw=1.5, dash=None):
        extra = f' stroke-dasharray="{dash}"' if dash else ""
        self.items.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" '
            f'stroke="{stroke}" stroke-width="{sw}"{extra}/>'
        )

    def tile(self, x, y, w, h, fill=SLOT_FILL, stroke=SLOT_STROKE, gap=4, rx=5, sw=1.5, dash=None):
        """A rounded tile inside the w x h cell at (x, y), like the byte tiles in the animations."""
        self.rect(x + gap / 2, y + gap / 2, w - gap, h - gap, fill, stroke, rx=rx, sw=sw, dash=dash)

    def text(self, x, y, s, size=14, anchor="middle", weight="normal", fill=INK, mono=False):
        unsupported = set(str(s)) - CHARSET
        if unsupported:
            raise ValueError(f"{s!r}: add {''.join(sorted(unsupported))!r} to fonts/charset.txt")
        bold = weight == "bold"
        family = "JetBrains Mono" if mono else "Inter"
        numeric = (700 if bold else 500) if mono else (600 if bold else 400)
        self.faces.add((family, numeric))
        if "⊕" in str(s) and not mono:
            self.faces.add(("JetBrains Mono", 700 if bold else 500))
        self.items.append(
            f'<text x="{x}" y="{y}" font-family="{MONO if mono else FONT}" font-size="{size}" '
            f'text-anchor="{anchor}" dominant-baseline="central" font-weight="{numeric}" '
            f'fill="{fill}">{rich(s, size, mono)}</text>'
        )

    def line(self, x1, y1, x2, y2, color=LINE, sw=1.75, arrow=False, dash=None):
        extra = f' marker-end="url(#{self._marker(color)})"' if arrow else ""
        extra += f' stroke-dasharray="{dash}"' if dash else ""
        self.items.append(
            f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{sw}"{extra}/>'
        )

    def path(self, d, color=LINE, sw=1.75, arrow=False, dash=None, fill="none"):
        extra = f' marker-end="url(#{self._marker(color)})"' if arrow else ""
        extra += f' stroke-dasharray="{dash}"' if dash else ""
        self.items.append(f'<path d="{d}" fill="{fill}" stroke="{color}" stroke-width="{sw}"{extra}/>')

    def xor(self, x, y, r=11, color=LINE):
        self.items.append(f'<circle cx="{x}" cy="{y}" r="{r}" fill="white" stroke="{color}" stroke-width="1.75"/>')
        self.line(x - r, y, x + r, y, color)
        self.line(x, y - r, x, y + r, color)

    def step(self, x, y, w, h, label, fill=STEP_FILL, stroke=STEP_STROKE, size=14, weight="bold"):
        self.rect(x, y, w, h, fill, stroke, rx=10)
        self.text(x + w / 2, y + h / 2, label, size=size, weight=weight)

    def grid(self, x, y, values, cell=34, fills=None, strokes=None, size=14, title=None, fmt="{:02x}"):
        """Draws a grid of byte values (list of rows); returns (width, height)."""
        rows, cols = len(values), len(values[0])
        if title:
            self.text(x + cols * cell / 2, y - 16, title, size=13, fill=MUTED)
        for r in range(rows):
            for c in range(cols):
                f = fills[r][c] if fills else SLOT_FILL
                st = strokes[r][c] if strokes else STROKES[f]
                self.tile(x + c * cell, y + r * cell, cell, cell, f, st)
                v = values[r][c]
                self.text(
                    x + c * cell + cell / 2,
                    y + r * cell + cell / 2,
                    fmt.format(v) if isinstance(v, int) else v,
                    size=size,
                    mono=True,
                )
        return cols * cell, rows * cell

    def png(self, x, y, w, h, data):
        """Embeds a PNG image, drawn with sharp (not blurred) pixels."""
        uri = "data:image/png;base64," + base64.b64encode(data).decode("ascii")
        self.items.append(
            f'<image x="{x}" y="{y}" width="{w}" height="{h}" href="{uri}" style="image-rendering:pixelated"/>'
        )

    def save(self, name):
        defs = "".join(
            f'<marker id="{mid}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="10" markerHeight="10" '
            f'markerUnits="userSpaceOnUse" orient="auto-start-reverse">'
            f'<path d="M0,0 L10,5 L0,10 z" fill="{color}"/></marker>'
            for mid, color in self.markers.items()
        )
        fonts = "".join(
            f'@font-face{{font-family:"{family}";font-weight:{weight};'
            f'src:url(data:font/woff2;base64,{_font_data(FACES[family, weight])}) format("woff2")}}'
            for family, weight in sorted(self.faces)
        )
        svg = (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{self.h}" '
            f'viewBox="0 0 {self.w} {self.h}">\n<defs>{defs}<style>{fonts}</style></defs>\n'
            f'<rect x="0.5" y="0.5" width="{self.w - 1}" height="{self.h - 1}" rx="10" fill="white" '
            f'stroke="{DARK_FILL}"/>\n' + "\n".join(self.items) + "\n</svg>\n"
        )
        with open(os.path.join(OUT_DIR, name), "w", encoding="utf-8") as f:
            f.write(svg)
        print("wrote", name)


def png_bytes(width, height, pixels, palette):
    """Encodes a palette PNG (one byte per pixel) with the standard library only."""

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    header = struct.pack(">IIBBBBB", width, height, 8, 3, 0, 0, 0)
    rows = b"".join(b"\0" + bytes(pixels[y * width : (y + 1) * width]) for y in range(height))
    plte = b"".join(bytes.fromhex(c.lstrip("#")) for c in palette)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"PLTE", plte)
        + chunk(b"IDAT", zlib.compress(rows, 9))
        + chunk(b"IEND", b"")
    )


def _font_data(name):
    with open(os.path.join(FONT_DIR, name), "rb") as f:
        return base64.b64encode(f.read()).decode("ascii")


def col_fills(origin=None):
    """Fill and stroke colours for a 4x4 grid; origin[r][c] is the colour index of each cell."""
    origin = origin or [[c for c in range(4)] for _ in range(4)]
    return (
        [[COLS[origin[r][c]][0] for c in range(4)] for r in range(4)],
        [[COLS[origin[r][c]][1] for c in range(4)] for r in range(4)],
    )


# ---------------------------------------------------------------------------
# Diagrams
# ---------------------------------------------------------------------------

DIAGRAMS = []


def diagram(fn):
    DIAGRAMS.append(fn)
    return fn


@diagram
def toy_block_cipher():
    """Chapter 1: a block cipher is a key-selected shuffle of all possible blocks."""
    keys = {"Key A": ["10", "00", "11", "01"], "Key B": ["01", "11", "00", "10"]}
    blocks = ["00", "01", "10", "11"]
    svg = Svg(640, 290)
    for p, (name, mapping) in enumerate(keys.items()):
        px = 20 + p * 310
        svg.text(px + 140, 28, name, size=16, weight="bold", fill=KEY_STROKE)
        svg.text(px + 55, 58, "plaintext", size=12, fill=MUTED)
        svg.text(px + 235, 58, "ciphertext", size=12, fill=MUTED)
        for i, b in enumerate(blocks):
            y = 76 + i * 48
            svg.rect(px + 25, y, 60, 34, COLS[i][0], COLS[i][1], rx=6)
            svg.text(px + 55, y + 17, b, size=16, mono=True)
            svg.rect(px + 205, y, 60, 34)
            svg.text(px + 235, y + 17, b, size=16, mono=True)
        for i, out in enumerate(mapping):
            j = blocks.index(out)
            svg.line(px + 87, 93 + i * 48, px + 201, 93 + j * 48, COLS[i][1], sw=2, arrow=True)
    svg.text(
        320,
        272,
        "Same 4 blocks, different key = different shuffle. Every block is used exactly once.",
        size=13,
        fill=MUTED,
    )
    svg.save("toy-block-cipher.svg")


@diagram
def avalanche():
    """Chapter 1: one changed plaintext bit flips about half of the ciphertext bits."""
    c1 = state_bytes(encrypt_trace(TEXT_KEY, TEXT_PT)[-1])
    c2 = state_bytes(encrypt_trace(TEXT_KEY, TEXT_PT2)[-1])
    diff = sum(bin(a ^ b).count("1") for a, b in zip(c1, c2, strict=True))
    svg = Svg(780, 250)
    cell = 13
    panels = [
        ('Ciphertext of "Two One Nine Two"', c1, None),
        ('Ciphertext of "Two One Nine Twn"', c2, None),
        (f"Bits that differ: {diff} of 128", c1, c2),
    ]
    for p, (title, a, b) in enumerate(panels):
        x0 = 30 + p * 250
        svg.text(x0 + 104, 28, title, size=13, weight="bold")
        for byte in range(16):
            for bit in range(8):
                mask = 0x80 >> bit
                if b is None:
                    fill = "#475569" if a[byte] & mask else DARK_FILL
                else:
                    fill = KEY_STROKE if (a[byte] ^ b[byte]) & mask else DARK_FILL
                svg.tile(x0 + byte * cell, 50 + bit * cell, cell, cell, fill, "none", gap=2, rx=2, sw=0)
        if b is None:
            hx = bytes(a).hex()
            svg.text(x0 + 104, 176, hx[:16], size=12, mono=True, fill=MUTED)
            svg.text(x0 + 104, 194, hx[16:], size=12, mono=True, fill=MUTED)
    svg.text(
        390, 228, "Each column is one byte (16 bytes), each row one bit. Dark = 1, light = 0.", size=12, fill=MUTED
    )
    svg.save("avalanche.svg")


@diagram
def aes_structure():
    """Chapter 2: the overall structure of the cipher."""
    svg = Svg(660, 758)
    x, w, cx = 150, 220, 260
    pitch = 62  # 36-pixel steps with gaps long enough to show each arrow
    # Frame labels are left-aligned and end before the central arrow at x = cx.
    label_x = 140

    def pill(y, label):
        svg.rect(x, y, w, 36, NEUTRAL_FILL, FAINT, rx=18)
        svg.text(cx, y + 18, label, size=14, weight="bold")

    pill(20, "Plaintext (16 bytes)")
    svg.step(x, 86, w, 36, "AddRoundKey", KEY_FILL, KEY_STROKE)
    svg.line(cx, 56, cx, 84, arrow=True)

    ys = [180 + i * pitch for i in range(4)]
    svg.rect(130, 150, 260, ys[3] + 52 - 150, "none", MUTED, rx=10, dash="6 4")
    svg.text(label_x, 166, "Rounds 1 … Nr − 1", size=12, anchor="start", fill=MUTED)
    for y, lab in zip(ys[:3], ["SubBytes", "ShiftRows", "MixColumns"], strict=True):
        svg.step(x, y, w, 36, lab)
    svg.step(x, ys[3], w, 36, "AddRoundKey", KEY_FILL, KEY_STROKE)
    svg.line(cx, 122, cx, ys[0] - 2, arrow=True)
    for a, b in pairwise(ys):
        svg.line(cx, a + 36, cx, b - 2, arrow=True)
    loop_y = ys[3] + 18
    svg.path(f"M 150 {loop_y} H 112 V {ys[0] + 18} H 146", arrow=True)
    mid = (ys[0] + loop_y) / 2
    svg.text(66, mid - 9, "repeat", size=12, fill=MUTED)
    svg.text(66, mid + 9, "Nr − 1 times", size=12, fill=MUTED)

    # The final round's label takes two lines, so its steps start lower.
    top = ys[3] + 82
    fy = [top + 46 + i * pitch for i in range(3)]
    svg.rect(130, top, 260, fy[2] + 52 - top, "none", MUTED, rx=10, dash="6 4")
    svg.text(label_x, top + 16, "Final round Nr", size=12, anchor="start", fill=MUTED)
    svg.text(label_x, top + 31, "(no MixColumns)", size=12, anchor="start", fill=MUTED)
    svg.step(x, fy[0], w, 36, "SubBytes")
    svg.step(x, fy[1], w, 36, "ShiftRows")
    svg.step(x, fy[2], w, 36, "AddRoundKey", KEY_FILL, KEY_STROKE)
    svg.line(cx, ys[3] + 36, cx, fy[0] - 2, arrow=True)
    for a, b in pairwise(fy):
        svg.line(cx, a + 36, cx, b - 2, arrow=True)
    end_y = fy[2] + 84
    pill(end_y, "Ciphertext (16 bytes)")
    svg.line(cx, fy[2] + 36, cx, end_y - 2, arrow=True)

    svg.rect(470, 20, 170, 36, KEY_FILL, KEY_STROKE, rx=18)
    svg.text(555, 38, "Cipher key", size=14, weight="bold")
    svg.line(555, 56, 555, 84, KEY_STROKE, arrow=True)
    svg.rect(480, 86, 150, fy[2] + 36 - 86, STEP_FILL, STEP_STROKE, rx=10)
    svg.text(555, 112, "KeyExpansion", size=14, weight="bold")
    svg.text(555, 132, "(chapter 9)", size=12, fill=MUTED)
    svg.text(555, 160, "Nr + 1", size=13, fill=MUTED)
    svg.text(555, 178, "round keys", size=13, fill=MUTED)
    for y, lab in [(104, "round key 0"), (loop_y, "round key i"), (fy[2] + 18, "round key Nr")]:
        svg.line(480, y, 374, y, KEY_STROKE, arrow=True, dash="5 3")
        svg.text(435, y - 11, lab, size=11, fill=KEY_STROKE)
    svg.save("aes-structure.svg")


@diagram
def round_example():
    """Chapters 2 and 10: one full round on real data (FIPS-197 Appendix B, round 1)."""
    w, _ = expand_key(FIPS_KEY)
    start = add_round_key(state_from(FIPS_PT), round_key(w, 0))
    after_sub = sub_bytes(start)
    after_shift = shift_rows(after_sub)
    after_mix = mix_columns(after_shift)
    rk = round_key(w, 1)
    result = add_round_key(after_mix, rk)

    by_col = col_fills()
    shifted = col_fills([[(c + r) % 4 for c in range(4)] for r in range(4)])
    key_f = ([[KEY_FILL] * 4 for _ in range(4)], [[KEY_STROKE] * 4 for _ in range(4)])

    svg = Svg(640, 450)
    cell = 30
    xs = [40, 250, 460]
    y1, y2 = 60, 270
    svg.grid(xs[0], y1, start, cell, *by_col, title="Start of round 1")
    svg.grid(xs[1], y1, after_sub, cell, *by_col, title="After SubBytes")
    svg.grid(xs[2], y1, after_shift, cell, *shifted, title="After ShiftRows")
    svg.grid(xs[0], y2, after_mix, cell, *by_col, title="After MixColumns")
    svg.grid(xs[1], y2, rk, cell, *key_f, title="Round key 1")
    svg.grid(xs[2], y2, result, cell, title="Start of round 2")

    def arrow(xa, xb, y, label):
        svg.line(xa, y, xb, y, arrow=True)
        svg.text((xa + xb) / 2, y - 14, label, size=12, weight="bold", fill=STEP_STROKE)

    arrow(xs[0] + 124, xs[1] - 6, y1 + 60, "SubBytes")
    arrow(xs[1] + 124, xs[2] - 6, y1 + 60, "ShiftRows")
    svg.path(f"M {xs[2] + 60} {y1 + 124} V 205 H {xs[0] + 60} V {y2 - 34}", arrow=True)
    svg.text(330, 193, "MixColumns", size=12, weight="bold", fill=STEP_STROKE)
    svg.xor(xs[0] + 165, y2 + 60, color=KEY_STROKE)
    svg.text(xs[1] + 165, y2 + 60, "=", size=24, weight="bold")
    svg.text(
        320,
        420,
        "Colours show which column each byte came from: ShiftRows moves bytes between columns,",
        size=12,
        fill=MUTED,
    )
    svg.text(320, 437, "MixColumns blends the bytes of each column, AddRoundKey mixes in the key.", size=12, fill=MUTED)
    svg.save("round-example.svg")


@diagram
def state_mapping():
    """Chapter 3: 16 bytes fill the 4x4 state column by column."""
    svg = Svg(720, 540)
    cell = 40
    x0 = 40
    text = TEXT_PT.decode()
    for i, ch in enumerate(text):
        c = i // 4
        x = x0 + i * cell
        svg.tile(x, 50, cell, 48, *COLS[c])
        svg.text(x + cell / 2, 64, "␣" if ch == " " else ch, size=15, weight="bold")
        svg.text(x + cell / 2, 86, f"{TEXT_PT[i]:02x}", size=12, mono=True, fill=MUTED)
        svg.text(x + cell / 2, 112, f"in[{i}]", size=10, fill=MUTED)
    svg.text(x0, 28, 'Input: "Two One Nine Two" as 16 bytes', size=13, anchor="start", weight="bold")

    gx, gy, gc = 220, 290, 56
    for r in range(4):
        svg.text(gx - 30, gy + r * gc + gc / 2, f"row {r}", size=12, fill=MUTED)
        for c in range(4):
            i = r + 4 * c
            ch = text[i]
            svg.tile(gx + c * gc, gy + r * gc, gc, gc, *COLS[c], gap=6, rx=8)
            svg.text(gx + c * gc + gc / 2, gy + r * gc + 20, "␣" if ch == " " else ch, size=16, weight="bold")
            svg.text(gx + c * gc + gc / 2, gy + r * gc + 40, f"{TEXT_PT[i]:02x}", size=12, mono=True, fill=MUTED)

    by = 124  # bracket under each group of four input bytes
    for c in range(4):
        color = COLS[c][1]
        left, right = x0 + c * 4 * cell + 6, x0 + (c + 1) * 4 * cell - 6
        mid = (left + right) / 2
        svg.path(f"M {left} {by} V {by + 8} H {right} V {by}", color, sw=2)
        svg.text(mid, by + 24, f"bytes {4 * c}-{4 * c + 3}", size=11, fill=color, weight="bold")
        end_x, end_y = gx + c * gc + gc / 2, gy - 30
        svg.path(
            f"M {mid} {by + 36} C {mid} {by + 100}, {end_x} {end_y - 70}, {end_x} {end_y}", color, sw=2, arrow=True
        )
        svg.text(end_x, gy - 14, f"col {c}", size=12, fill=color, weight="bold")
    svg.text(570, gy + 60, "s[r][c] = in[r + 4c]", size=15, mono=True, weight="bold")
    svg.text(570, gy + 90, "Fill top to bottom,", size=13, fill=MUTED)
    svg.text(570, gy + 108, "then left to right,", size=13, fill=MUTED)
    svg.text(570, gy + 126, "like newspaper columns.", size=13, fill=MUTED)
    svg.save("state-mapping.svg")


def bit_row(svg, x, y, value, cell=34, fills=None, label=None, label_color=INK):
    """Draws the 8 bits of a byte, most significant first; optional label on the right."""
    for i in range(8):
        bit = (value >> (7 - i)) & 1
        f = fills[i] if fills else (COLS[0][0] if bit else SLOT_FILL)
        svg.tile(x + i * cell, y, cell, cell, f, STROKES[f])
        svg.text(x + i * cell + cell / 2, y + cell / 2, str(bit), size=16, mono=True)
    if label:
        svg.text(
            x + 8 * cell + 14, y + cell / 2, label, size=15, anchor="start", mono=True, weight="bold", fill=label_color
        )


@diagram
def byte_polynomial():
    """Chapter 4: the bits of a byte are the coefficients of a polynomial."""
    svg = Svg(560, 220)
    x0, cell = 56, 56
    powers = ["x⁷", "x⁶", "x⁵", "x⁴", "x³", "x²", "x", "1"]
    value = 0x57
    svg.text(280, 26, "{57} = 0101 0111 as a polynomial", size=15, weight="bold")
    for i in range(8):
        bit = (value >> (7 - i)) & 1
        x = x0 + i * cell
        svg.text(x + cell / 2, 58, powers[i], size=15, fill=MUTED)
        f = HI_FILL if bit else SLOT_FILL
        svg.tile(x, 74, cell, 44, f, STROKES[f], gap=6, rx=7)
        svg.text(x + cell / 2, 96, str(bit), size=18, mono=True, weight="bold" if bit else "normal")
    set_bits = [i for i in range(8) if (value >> (7 - i)) & 1]
    for n, i in enumerate(set_bits):
        x = x0 + i * cell + cell / 2
        svg.line(x, 120, x, 140, HI_STROKE, arrow=True)
        svg.text(x, 158, powers[i], size=17, weight="bold")
        if n + 1 < len(set_bits):
            svg.text((x + x0 + set_bits[n + 1] * cell + cell / 2) / 2, 158, "+", size=17)
    svg.text(280, 196, "Each 1-bit contributes one term; 0-bits contribute nothing.", size=13, fill=MUTED)
    svg.save("byte-polynomial.svg")


@diagram
def xtime_diagram():
    """Chapter 4: multiplying by {02} = shift left, and XOR 0x1b if a bit falls off."""
    svg = Svg(840, 400)
    cell = 30
    y_in, y_out = 56, 136

    def shift(x, value_in, value_out, label_in, label_out, overflow_color):
        bit_row(svg, x, y_in, value_in, cell, label=label_in)
        for i in range(1, 8):
            svg.line(
                x + i * cell + cell / 2,
                y_in + cell + 3,
                x + (i - 1) * cell + cell / 2 + 4,
                y_out - 3,
                MUTED,
                sw=1.2,
                arrow=True,
            )
        # The top bit has nowhere to go: it drops into an "overflow" cell left of the byte.
        ox = x - cell - 14
        top = value_in >> 7
        svg.tile(ox, y_out, cell, cell, KEY_FILL if top else SLOT_FILL, overflow_color, dash="4 3")
        svg.text(ox + cell / 2, y_out + cell / 2, str(top), size=16, mono=True, weight="bold", fill=overflow_color)
        svg.text(ox + cell / 2, y_out + cell + 13, "falls off", size=10, fill=overflow_color)
        svg.line(x + cell / 2, y_in + cell + 3, ox + cell / 2 + 2, y_out - 3, overflow_color, sw=1.8, arrow=True)
        bit_row(svg, x, y_out, value_out, cell, label=label_out)
        svg.text(x + 7 * cell + cell / 2, y_out + cell + 13, "new 0", size=10, fill=MUTED)

    xa = 90
    svg.text(xa + 110, 26, "{57} • {02}: top bit is 0", size=15, weight="bold")
    shift(xa, 0x57, 0xAE, "57", "ae", MUTED)
    svg.text(xa + 120, 222, "Nothing fell off: the result is ae.", size=13, fill=MUTED)

    xb = 520
    svg.text(xb + 110, 26, "{ae} • {02}: top bit is 1", size=15, weight="bold")
    shift(xb, 0xAE, 0x5C, "ae", "5c", KEY_STROKE)
    y_k, y_r = 222, 280
    bit_row(svg, xb, y_k, 0x1B, cell, fills=[KEY_FILL] * 8, label="1b", label_color=KEY_STROKE)
    ox = xb - cell - 14
    svg.line(
        ox + cell / 2, y_out + cell + 22, ox + cell / 2, y_k + cell / 2 - 12, KEY_STROKE, sw=1.5, dash="5 3", arrow=True
    )
    svg.xor(ox + cell / 2, y_k + cell / 2, r=10, color=KEY_STROKE)
    svg.line(xb, y_r - 7, xb + 8 * cell, y_r - 7, MUTED, sw=1.5)
    bit_row(svg, xb, y_r, 0x47, cell, fills=[HI_FILL] * 8, label="47")
    svg.text(xb + 120, 332, "The x⁸ that fell off comes back as", size=13, fill=MUTED)
    svg.text(xb + 120, 350, "x⁴ + x³ + x + 1 = 0x1b", size=13, fill=MUTED)
    svg.text(
        420,
        382,
        "xtime(a): shift every bit one place left; if a 1 fell off the top, XOR with 0x1b.",
        size=13,
        weight="bold",
    )
    svg.save("xtime.svg")


@diagram
def sbox_table():
    """Chapter 5: the S-box as a 16 x 16 table, with the lookup of {53} highlighted."""
    cw, ch = 32, 24
    x0, y0 = 70, 84
    svg = Svg(620, 520)
    svg.text(310, 22, "The AES S-box: S(53) = ed", size=16, weight="bold")
    svg.text(x0 + 8 * cw, 50, "second hex digit →", size=12, fill=MUTED)
    svg.text(x0 - 32, y0 - 30, "first", size=11, fill=MUTED)
    svg.text(x0 - 32, y0 - 17, "digit ↓", size=11, fill=MUTED)
    row_hi, col_hi = 5, 3
    for c in range(16):
        svg.text(
            x0 + c * cw + cw / 2,
            y0 - 12,
            f"{c:x}",
            size=13,
            mono=True,
            weight="bold",
            fill=HI_STROKE if c == col_hi else INK,
        )
    for r in range(16):
        svg.text(
            x0 - 16,
            y0 + r * ch + ch / 2,
            f"{r:x}",
            size=13,
            mono=True,
            weight="bold",
            fill=HI_STROKE if r == row_hi else INK,
        )
        for c in range(16):
            fill = SOFT_HI_FILL if (r == row_hi or c == col_hi) else SLOT_FILL
            svg.tile(x0 + c * cw, y0 + r * ch, cw, ch, fill, STROKES[fill], gap=2, rx=3, sw=1)
            svg.text(x0 + c * cw + cw / 2, y0 + r * ch + ch / 2, f"{SBOX[16 * r + c]:02x}", size=12, mono=True)
    svg.tile(x0 + col_hi * cw, y0 + row_hi * ch, cw, ch, HI_FILL, HI_STROKE, gap=2, rx=3, sw=2)
    svg.text(
        x0 + col_hi * cw + cw / 2, y0 + row_hi * ch + ch / 2, f"{SBOX[0x53]:02x}", size=12, mono=True, weight="bold"
    )
    svg.text(
        310,
        y0 + 16 * ch + 22,
        "Input 53: row 5, column 3. Every value 00 … ff appears exactly once.",
        size=12,
        fill=MUTED,
    )
    svg.save("sbox-table.svg")


@diagram
def subbytes_diagram():
    """Chapter 5: SubBytes looks up every byte of the state in the S-box."""
    w, _ = expand_key(FIPS_KEY)
    start = add_round_key(state_from(FIPS_PT), round_key(w, 0))
    out = sub_bytes(start)
    hi = [[HI_FILL if (r, c) == (0, 0) else SLOT_FILL for c in range(4)] for r in range(4)]
    svg = Svg(600, 250)
    svg.grid(40, 60, start, 34, hi, title="State")
    svg.grid(424, 60, out, 34, hi, title="After SubBytes")
    svg.step(232, 108, 136, 40, "S-box")
    svg.line(178, 128, 228, 128, arrow=True)
    svg.line(368, 128, 420, 128, arrow=True)
    svg.text(300, 88, f"e.g. S({start[0][0]:02x}) = {out[0][0]:02x}", size=13, mono=True, weight="bold", fill=HI_STROKE)
    svg.text(300, 222, "Each of the 16 bytes is replaced on its own, using the same table.", size=13, fill=MUTED)
    svg.save("subbytes.svg")


@diagram
def shiftrows_diagram():
    """Chapter 6: row r rotates r places to the left."""
    labels = [[f"s{r}{c}" for c in range(4)] for r in range(4)]
    after = [[labels[r][(c + r) % 4] for c in range(4)] for r in range(4)]
    before_f = col_fills()
    after_f = col_fills([[(c + r) % 4 for c in range(4)] for r in range(4)])
    svg = Svg(660, 290)
    cell = 46
    svg.grid(140, 50, labels, cell, *before_f, size=14, title="Before", fmt="{}")
    svg.grid(470, 50, after, cell, *after_f, size=14, title="After ShiftRows", fmt="{}")
    for r, lab in enumerate(["no shift", "← 1", "← 2", "← 3"]):
        svg.text(80, 50 + r * cell + cell / 2, lab, size=13, weight="bold", fill=MUTED)
    svg.line(338, 142, 462, 142, arrow=True, sw=2.5)
    svg.text(400, 124, "ShiftRows", size=14, weight="bold", fill=STEP_STROKE)
    svg.text(
        330,
        260,
        "Colours = original column. Afterwards every column holds one byte from each column.",
        size=13,
        fill=MUTED,
    )
    svg.save("shiftrows.svg")


@diagram
def mixcolumns_diagram():
    """Chapter 7: one column times the MixColumns matrix, and the all-to-all dependency."""
    col = [0xD4, 0xBF, 0x5D, 0x30]
    out = mix_column(col)
    svg = Svg(800, 330)
    cell = 40
    mx, my = 40, 60
    hi_row = [[HI_FILL if r == 0 else SLOT_FILL for _ in range(4)] for r in range(4)]
    svg.grid(mx, my, MIX, cell, hi_row, title="MixColumns matrix")
    svg.text(mx + 4 * cell + 22, my + 2 * cell, "•", size=26, weight="bold")
    cf = [[COLS[0][0]] for _ in range(4)]
    svg.grid(mx + 4 * cell + 44, my, [[v] for v in col], cell, cf, title="column")
    svg.text(mx + 5 * cell + 66, my + 2 * cell, "=", size=24, weight="bold")
    of = [[HI_FILL if r == 0 else COLS[0][0]] for r in range(4)]
    svg.grid(mx + 5 * cell + 88, my, [[v] for v in out], cell, of, title="result")
    svg.text(
        205,
        258,
        f"{out[0]:02x} = 02•{col[0]:02x} ⊕ 03•{col[1]:02x} ⊕ 01•{col[2]:02x} ⊕ 01•{col[3]:02x}",
        size=14,
        mono=True,
        weight="bold",
    )
    svg.text(
        205,
        282,
        f"   = {gmul(2, col[0]):02x} ⊕ {gmul(3, col[1]):02x} ⊕ {col[2]:02x} ⊕ {col[3]:02x}",
        size=14,
        mono=True,
    )
    svg.text(205, 308, "(• is GF(2⁸) multiplication, ⊕ is XOR)", size=12, fill=MUTED)

    bx_in, bx_out = 500, 700
    svg.text(600, 34, "Every output depends on every input", size=13, weight="bold")
    svg.text(bx_in + 20, 62, "in", size=12, fill=MUTED)
    svg.text(bx_out + 20, 62, "out", size=12, fill=MUTED)
    for i in range(4):
        for j in range(4):
            svg.line(
                bx_in + 40,
                92 + i * 48,
                bx_out,
                92 + j * 48,
                HI_STROKE if j == 0 else SLOT_STROKE,
                sw=2 if j == 0 else 1.2,
            )
    for i in range(4):
        svg.rect(bx_in, 76 + i * 48, 40, 32, COLS[0][0], COLS[0][1], rx=6)
        svg.text(bx_in + 20, 92 + i * 48, f"{col[i]:02x}", size=13, mono=True)
        svg.rect(bx_out, 76 + i * 48, 40, 32, HI_FILL if i == 0 else COLS[0][0], COLS[0][1], rx=6)
        svg.text(bx_out + 20, 92 + i * 48, f"{out[i]:02x}", size=13, mono=True)
    svg.text(620, 292, "Change any 1 input byte →", size=12, fill=MUTED)
    svg.text(620, 308, "all 4 output bytes change.", size=12, fill=MUTED)
    svg.save("mixcolumns.svg")


@diagram
def addroundkey_diagram():
    """Chapter 8: XOR the state with the round key, byte by byte."""
    w, _ = expand_key(FIPS_KEY)
    s = mix_columns(shift_rows(sub_bytes(add_round_key(state_from(FIPS_PT), round_key(w, 0)))))
    rk = round_key(w, 1)
    res = add_round_key(s, rk)
    hi = [[HI_FILL if (r, c) == (0, 0) else SLOT_FILL for c in range(4)] for r in range(4)]
    kf = [[HI_FILL if (r, c) == (0, 0) else KEY_FILL for c in range(4)] for r in range(4)]
    svg = Svg(640, 340)
    svg.grid(40, 60, s, 34, hi, title="State")
    svg.xor(215, 128, r=13, color=KEY_STROKE)
    svg.grid(252, 60, rk, 34, kf, [[KEY_STROKE] * 4 for _ in range(4)], title="Round key")
    svg.text(427, 128, "=", size=26, weight="bold")
    svg.grid(464, 60, res, 34, hi, title="New state")
    a, k, r = s[0][0], rk[0][0], res[0][0]
    # Fixed x positions per column so the "=" signs line up in every renderer.
    x_op, x_hex, x_eq, x_bin = 268, 300, 328, 390
    for y, op_sym, value, color, weight in [
        (232, "", a, INK, "normal"),
        (256, "⊕", k, KEY_STROKE, "normal"),
        (288, "", r, INK, "bold"),
    ]:
        if op_sym:
            svg.text(x_op, y, op_sym, size=16, fill=color)
        svg.text(x_hex, y, f"{value:02x}", size=14, mono=True, fill=color, weight=weight)
        svg.text(x_eq, y, "=", size=14, mono=True, fill=color, weight=weight)
        svg.text(x_bin, y, f"{value:08b}", size=14, mono=True, fill=color, weight=weight)
    svg.line(255, 272, 440, 272, MUTED, sw=1.5)
    svg.text(320, 314, "Each bit of the key flips the matching bit of the state.", size=13, fill=MUTED)
    svg.save("addroundkey.svg")


def word_hex(wd):
    return "".join(f"{b:02x}" for b in wd)


@diagram
def key_expansion_grid():
    """Chapter 9: AES-128 key expansion as a grid of words (FIPS-197 Appendix A.1 key)."""
    w, _ = expand_key(FIPS_KEY)
    svg = Svg(1040, 420)
    xs = [170 + 200 * c for c in range(4)]
    ys = [60, 175, 290]
    bw, bh = 120, 50
    for r, y in enumerate(ys):
        svg.text(xs[3] + bw + 20, y + bh / 2, f"round key {r}", size=13, anchor="start", weight="bold", fill=MUTED)
        for c, x in enumerate(xs):
            i = 4 * r + c
            fill, stroke = (KEY_FILL, KEY_STROKE) if r == 0 else COLS[c]
            svg.rect(x, y, bw, bh, fill, stroke, rx=6)
            svg.text(x + bw / 2, y + 16, f"w{i}", size=14, weight="bold")
            svg.text(x + bw / 2, y + 35, word_hex(w[i]), size=13, mono=True)
            if r == 0:
                continue
            ox, oy = x - 40, y + bh / 2
            svg.xor(ox, oy)
            svg.line(ox + 11, oy, x - 2, oy, arrow=True)
            # the word directly above
            svg.path(f"M {x + 30} {ys[r - 1] + bh} V {y - 16} H {ox} V {oy - 13}", arrow=True)
            if c > 0:
                svg.line(xs[c - 1] + bw, oy, ox - 13, oy, arrow=True)
            else:
                svg.path(
                    f"M {xs[3] + 90} {ys[r - 1] + bh} V {y - 30} H 55 V {y + 7}", KEY_STROKE, arrow=True, dash="5 3"
                )
                svg.rect(20, y + 9, 70, 32, HI_FILL, HI_STROKE, rx=6)
                svg.text(55, y + 25, "g", size=16, weight="bold")
                svg.line(90, oy, ox - 13, oy, HI_STROKE, arrow=True)
    svg.text(520, 368, "… continues the same way up to w43 (round key 10)", size=13, fill=MUTED)
    svg.text(
        520,
        394,
        "Every word = (word directly above) ⊕ (word to its left).  First word of a row: "
        "the left neighbour is g(last word of the row above).",
        size=12,
        fill=MUTED,
    )
    svg.save("key-expansion.svg")


@diagram
def key_g_function():
    """Chapter 9: computing w4 from w3 and w0, step by step."""
    w, _ = expand_key(FIPS_KEY)
    w3 = w[3]
    rot = w3[1:] + w3[:1]
    sub = [SBOX[b] for b in rot]
    rc = [sub[0] ^ 1] + sub[1:]
    w4 = [a ^ b for a, b in zip(rc, w[0], strict=True)]
    assert w4 == w[4]
    svg = Svg(680, 500)
    cell, x0, rh = 44, 200, 36
    ax = x0 + 2 * cell  # x of the vertical step arrows

    def word(y, values, label, fills=None, bold=False, note=None):
        for i, v in enumerate(values):
            f = fills[i] if fills else SLOT_FILL
            svg.tile(x0 + i * cell, y, cell, rh, f, STROKES[f])
            svg.text(
                x0 + i * cell + cell / 2,
                y + rh / 2,
                f"{v:02x}",
                size=15,
                mono=True,
                weight="bold" if bold else "normal",
            )
        svg.text(x0 - 14, y + rh / 2, label, size=14, anchor="end", weight="bold")
        if note:
            svg.text(x0 + 4 * cell + 20, y + rh / 2, note, size=13, anchor="start", fill=MUTED)

    def step(y_from, y_to, text):
        svg.line(ax, y_from + 4, ax, y_to - 4, arrow=True)
        svg.text(ax + 14, (y_from + y_to) / 2, text, size=13, anchor="start")

    moved = HI_FILL
    rows = [40, 120, 200, 280]
    svg.rect(30, 88, 620, 242, "none", HI_STROKE, rx=10, dash="6 4")
    svg.text(52, 114, "g", size=22, weight="bold", fill=HI_STROKE)
    word(rows[0], w3, "w3", [moved, SLOT_FILL, SLOT_FILL, SLOT_FILL], note="last word of round key 0")
    step(rows[0] + rh, rows[1], "RotWord: rotate one byte to the left")
    word(rows[1], rot, "", [SLOT_FILL, SLOT_FILL, SLOT_FILL, moved])
    step(rows[1] + rh, rows[2], "SubWord: S-box on each byte")
    word(rows[2], sub, "")
    step(rows[2] + rh, rows[3], "XOR Rcon[1] = 01 00 00 00")
    word(rows[3], rc, "g(w3)", [HI_FILL, SLOT_FILL, SLOT_FILL, SLOT_FILL])

    # Column addition: g(w3) (last row above) XOR w0 = w4
    y_w0, y_w4 = 352, 412
    word(y_w0, w[0], "w0", [KEY_FILL] * 4, note="XOR the word 4 positions back")
    svg.xor(x0 - 62, y_w0 + rh / 2, r=10, color=KEY_STROKE)
    svg.line(x0, y_w4 - 10, x0 + 4 * cell, y_w4 - 10, MUTED, sw=1.5)
    word(y_w4, w4, "w4", [HI_FILL] * 4, bold=True, note="first word of round key 1")
    svg.text(
        340, 478, "The other words need only the XOR: w5 = w1 ⊕ w4, w6 = w2 ⊕ w5, w7 = w3 ⊕ w6.", size=13, fill=MUTED
    )
    svg.save("key-g-function.svg")


@diagram
def diffusion_heatmap():
    """Chapter 10: how a one-bit plaintext difference spreads, round by round."""
    a = encrypt_trace(TEXT_KEY, TEXT_PT)
    b = encrypt_trace(TEXT_KEY, TEXT_PT2)
    svg = Svg(860, 250)
    cell, step = 15, 76
    svg.text(
        430, 24, '"Two One Nine Two" vs "Two One Nine Twn": which bytes of the state differ?', size=14, weight="bold"
    )

    def shade(bits):
        if bits == 0:
            return DARK_FILL
        t = 0.25 + 0.75 * bits / 8
        r, g, bl = 239, 68, 68
        return f"#{int(255 - (255 - r) * t):02x}{int(255 - (255 - g) * t):02x}{int(255 - (255 - bl) * t):02x}"

    for n, (sa, sb) in enumerate(zip(a, b, strict=True)):
        x = 26 + n * step
        total = 0
        for r in range(4):
            for c in range(4):
                bits = bin(sa[r][c] ^ sb[r][c]).count("1")
                total += bits
                svg.tile(x + c * cell, 56 + r * cell, cell, cell, shade(bits), "none", gap=2, rx=2, sw=0)
        svg.text(x + 2 * cell, 136, "start" if n == 0 else f"round {n}", size=12, weight="bold")
        svg.text(x + 2 * cell, 154, f"{total} bit" + ("" if total == 1 else "s"), size=11, fill=MUTED)
    svg.text(26 + 2 * cell, 172, "(after key 0)", size=10, fill=MUTED)
    lx = 250
    svg.text(lx - 10, 212, "bits that differ in a byte:", size=12, anchor="end", fill=MUTED)
    for i, bits in enumerate([0, 1, 2, 4, 6, 8]):
        svg.rect(lx + i * 56, 202, 20, 20, shade(bits), "none", rx=3, sw=0)
        svg.text(lx + i * 56 + 26, 212, str(bits), size=12, anchor="start", fill=MUTED)
    svg.text(
        430, 238, "1 byte → 4 bytes (round 1) → all 16 bytes (round 2), then about 64 of 128 bits.", size=12, fill=MUTED
    )
    svg.save("diffusion.svg")


@diagram
def encrypt_decrypt_mirror():
    """Chapter 11: decryption undoes the steps of a round in reverse order."""
    svg = Svg(680, 370)
    lx, rx, bw, bh = 60, 420, 200, 40
    ys = [80, 150, 220, 290]
    enc = [
        ("SubBytes", STEP_FILL, STEP_STROKE),
        ("ShiftRows", STEP_FILL, STEP_STROKE),
        ("MixColumns", STEP_FILL, STEP_STROKE),
        ("AddRoundKey", KEY_FILL, KEY_STROKE),
    ]
    dec = [
        ("InvSubBytes", STEP_FILL, STEP_STROKE),
        ("InvShiftRows", STEP_FILL, STEP_STROKE),
        ("InvMixColumns", STEP_FILL, STEP_STROKE),
        ("AddRoundKey", KEY_FILL, KEY_STROKE),
    ]
    svg.text(lx + bw / 2, 30, "Encryption: top to bottom", size=14, weight="bold")
    svg.text(rx + bw / 2, 30, "Decryption: bottom to top", size=14, weight="bold")
    for i, y in enumerate(ys):
        svg.step(lx, y, bw, bh, enc[i][0], enc[i][1], enc[i][2])
        svg.step(rx, y, bw, bh, dec[i][0], dec[i][1], dec[i][2])
        svg.line(lx + bw + 6, y + bh / 2, rx - 6, y + bh / 2, MUTED, dash="5 4")
        svg.text((lx + bw + rx) / 2, y + bh / 2 - 10, "undoes", size=11, fill=MUTED)
        svg.text(lx - 22, y + bh / 2, str(i + 1), size=13, weight="bold", fill=STEP_STROKE)
        svg.text(rx + bw + 22, y + bh / 2, str(4 - i), size=13, weight="bold", fill=STEP_STROKE)
    for a, b in pairwise(ys):
        svg.line(lx + bw / 2, a + bh, lx + bw / 2, b - 2, arrow=True)
        svg.line(rx + bw / 2, b, rx + bw / 2, a + bh + 2, arrow=True)
    svg.line(lx + bw / 2, 52, lx + bw / 2, ys[0] - 2, arrow=True)
    svg.line(rx + bw / 2, ys[0], rx + bw / 2, 52, arrow=True)
    svg.text(340, 352, "Like socks and shoes: the step done last is undone first.", size=13, fill=MUTED)
    svg.save("encrypt-decrypt-mirror.svg")


def aes_box(svg, cx, y, label="AES"):
    svg.rect(cx - 50, y, 100, 40, STEP_FILL, STEP_STROKE, rx=8)
    svg.text(cx, y + 20, label, size=14, weight="bold")
    svg.line(cx - 72, y + 20, cx - 52, y + 20, KEY_STROKE, arrow=True)
    svg.text(cx - 82, y + 20, "K", size=14, weight="bold", fill=KEY_STROKE)


@diagram
def mode_ecb():
    """Chapter 12: ECB encrypts every block independently."""
    blocks = [b"YELLOW SUBMARINE", b"YELLOW SUBMARINE", b"Not the same msg"]
    fills = [HI_FILL, HI_FILL, COLS[2][0]]
    svg = Svg(760, 270)
    svg.text(380, 22, "ECB: every block encrypted on its own (don't use it)", size=15, weight="bold")
    for i, (blk, f) in enumerate(zip(blocks, fills, strict=True)):
        cx = 140 + i * 240
        ct = bytes(state_bytes(encrypt_trace(TEXT_KEY, blk)[-1])).hex()
        svg.rect(cx - 95, 44, 190, 40, f, STROKES[f])
        svg.text(cx, 64, f'"{blk.decode()}"', size=13, mono=True)
        svg.line(cx, 84, cx, 108, arrow=True)
        aes_box(svg, cx, 110)
        svg.line(cx, 150, cx, 174, arrow=True)
        svg.rect(cx - 95, 176, 190, 40, f, STROKES[f])
        svg.text(cx, 196, ct[:16] + "…", size=13, mono=True)
        svg.text(cx, 230, f"C{i + 1}", size=12, fill=MUTED)
    svg.text(380, 252, "Equal plaintext blocks give equal ciphertext blocks: patterns leak.", size=13, fill=KEY_STROKE)
    svg.save("mode-ecb.svg")


@diagram
def mode_cbc():
    """Chapter 13: CBC chains every block to the previous ciphertext."""
    svg = Svg(760, 290)
    svg.text(380, 22, "CBC: each block is XORed with the previous ciphertext first", size=15, weight="bold")
    svg.rect(30, 110, 70, 36, NEUTRAL_FILL, FAINT)
    svg.text(65, 128, "IV", size=14, weight="bold")
    prev_x, prev_y = 100, 128
    for i in range(3):
        cx = 220 + i * 220
        svg.rect(cx - 50, 44, 100, 36, COLS[i][0], COLS[i][1], rx=6)
        svg.text(cx, 62, f"P{i + 1}", size=14, weight="bold")
        svg.line(cx, 80, cx, 114, arrow=True)
        svg.xor(cx, 128)
        if i == 0:
            svg.line(prev_x, prev_y, cx - 13, 128, arrow=True)
        else:
            svg.path(f"M {prev_x} {prev_y} H {cx - 110} V 128 H {cx - 13}", arrow=True)
        svg.line(cx, 139, cx, 164, arrow=True)
        aes_box(svg, cx, 166)
        svg.line(cx, 206, cx, 226, arrow=True)
        svg.rect(cx - 50, 228, 100, 36, DARK_FILL, MUTED)
        svg.text(cx, 246, f"C{i + 1}", size=14, weight="bold")
        prev_x, prev_y = cx + 50, 246
    svg.text(700, 128, "…", size=20)
    svg.save("mode-cbc.svg")


@diagram
def mode_ctr():
    """Chapter 14: CTR encrypts a counter to make a keystream, then XORs it with the data."""
    svg = Svg(760, 310)
    svg.text(380, 22, "CTR: encrypt a counter, XOR the result (keystream) with the data", size=15, weight="bold")
    for i in range(3):
        cx = 150 + i * 240
        svg.rect(cx - 70, 44, 140, 36, NEUTRAL_FILL, FAINT)
        svg.text(cx, 62, f"nonce ‖ {i}", size=14, mono=True)
        svg.line(cx, 80, cx, 104, arrow=True)
        aes_box(svg, cx, 106)
        svg.line(cx, 146, cx, 192, arrow=True)
        svg.text(cx + 8, 168, "keystream", size=11, anchor="start", fill=MUTED)
        svg.xor(cx, 206)
        svg.rect(cx - 110, 188, 50, 36, COLS[i][0], COLS[i][1], rx=6)
        svg.text(cx - 85, 206, f"P{i + 1}", size=14, weight="bold")
        svg.line(cx - 60, 206, cx - 13, 206, arrow=True)
        svg.line(cx, 217, cx, 240, arrow=True)
        svg.rect(cx - 50, 242, 100, 36, DARK_FILL, MUTED)
        svg.text(cx, 260, f"C{i + 1}", size=14, weight="bold")
    svg.text(380, 296, "Never reuse a nonce with the same key: the keystream would repeat.", size=13, fill=KEY_STROKE)
    svg.save("mode-ctr.svg")


@diagram
def mode_cbc_decrypt():
    """Chapter 13: CBC decryption undoes AES, then the XOR with the previous ciphertext block."""
    svg = Svg(760, 290)
    svg.text(380, 22, "CBC decryption: decrypt each block, then XOR the previous ciphertext", size=15, weight="bold")
    svg.rect(30, 174, 70, 36, NEUTRAL_FILL, FAINT)
    svg.text(65, 192, "IV", size=14, weight="bold")
    for i in range(3):
        cx = 220 + i * 220
        svg.rect(cx - 50, 44, 100, 36, DARK_FILL, MUTED)
        svg.text(cx, 62, f"C{i + 1}", size=14, weight="bold")
        svg.line(cx, 80, cx, 104, arrow=True)
        aes_box(svg, cx, 106, "AES⁻¹")
        svg.line(cx, 146, cx, 178, arrow=True)
        svg.xor(cx, 192)
        if i == 0:
            svg.line(100, 192, cx - 13, 192, arrow=True)
        else:
            prev = cx - 220
            svg.path(f"M {prev + 50} 62 H {cx - 110} V 192 H {cx - 13}", arrow=True)
        svg.line(cx, 203, cx, 226, arrow=True)
        svg.rect(cx - 50, 228, 100, 36, COLS[i][0], COLS[i][1], rx=6)
        svg.text(cx, 246, f"P{i + 1}", size=14, weight="bold")
    svg.text(700, 192, "…", size=20)
    svg.save("mode-cbc-decrypt.svg")


@diagram
def pkcs7_padding():
    """Chapter 13: PKCS#7 adds 1 to 16 bytes, each holding the number of bytes added."""
    messages = [b"HELLO", b"Two One Nine Two!", b"YELLOW SUBMARINE"]
    tile, block_gap, x0 = 24, 12, 190
    svg = Svg(x0 + 32 * tile + block_gap + 30, 290)
    svg.text(svg.w / 2, 24, "PKCS#7 padding: add n bytes, each with the value n", size=15, weight="bold")
    for b in range(2):
        svg.text(x0 + b * (16 * tile + block_gap) + 8 * tile, 56, f"block {b + 1}", size=12, fill=MUTED)
    for row, msg in enumerate(messages):
        n = 16 - len(msg) % 16
        padded = msg + bytes([n]) * n
        y = 72 + row * 66
        svg.text(20, y + tile / 2 - 2, f'"{msg.decode()}"', size=13, anchor="start", mono=True)
        svg.text(20, y + tile / 2 + 18, f"{len(msg)} bytes + {n} × {n:02x}", size=12, anchor="start", fill=MUTED)
        for i, byte in enumerate(padded):
            x = x0 + i * tile + (block_gap if i >= 16 else 0)
            if i < len(msg):
                svg.tile(x, y, tile, tile + 6, *COLS[0])
                svg.text(x + tile / 2, y + (tile + 6) / 2, "␣" if byte == 32 else chr(byte), size=13, mono=True)
            else:
                svg.tile(x, y, tile, tile + 6, HI_FILL, HI_STROKE)
                svg.text(x + tile / 2, y + (tile + 6) / 2, f"{byte:02x}", size=10, mono=True)
    svg.text(
        svg.w / 2,
        272,
        "Padding is always added, so a full block gets a whole extra block and the last byte always says "
        "what to remove.",
        size=12,
        fill=MUTED,
    )
    svg.save("pkcs7-padding.svg")


@diagram
def ctr_counter_block():
    """Chapter 14: a counter block is a nonce followed by a block counter."""
    nonce = bytes.fromhex("cafebabefacedbad")
    tile, x0 = 34, 150
    svg = Svg(x0 + 16 * tile + 40, 318)
    svg.text(svg.w / 2, 24, "Counter blocks: the nonce stays, the block counter goes up by one", size=15, weight="bold")
    svg.text(x0 + 4 * tile, 54, "nonce: new for every message", size=12, fill=COLS[0][1], weight="bold")
    svg.text(x0 + 12 * tile, 54, "block counter: 0, 1, 2, ...", size=12, fill=HI_STROKE, weight="bold")
    rows = [(0, "block 1"), (1, "block 2"), (2, "block 3"), (255, "block 256"), (256, "block 257")]
    for r, (count, label) in enumerate(rows):
        y = 70 + r * 40 + (18 if r >= 3 else 0)  # a gap where blocks 4 to 255 are left out
        svg.text(x0 - 16, y + 16, label, size=12, anchor="end", fill=MUTED)
        block = nonce + count.to_bytes(8, "big")
        previous = nonce + (count - 1).to_bytes(8, "big") if count else block
        for i, byte in enumerate(block):
            changed = i >= 8 and byte != previous[i]
            fill = COLS[0][0] if i < 8 else (HI_FILL if changed else SOFT_HI_FILL)
            svg.tile(i * tile + x0, y, tile, 32, fill, STROKES[fill])
            svg.text(i * tile + x0 + tile / 2, y + 16, f"{byte:02x}", size=13, mono=True)
        if r == 2:
            svg.text(x0 - 16, y + 46, "…", size=14, anchor="end", fill=MUTED)
    svg.text(
        svg.w / 2,
        302,
        "Each counter block is encrypted once to give 16 bytes of keystream; no two may ever repeat under one key.",
        size=12,
        fill=MUTED,
    )
    svg.save("ctr-counter-block.svg")


@diagram
def mode_gcm():
    """Chapter 15: GCM is CTR encryption plus GHASH, a chain of multiplications by H."""
    svg = Svg(950, 500)
    svg.text(475, 24, "GCM: CTR encryption (top) and the GHASH tag (bottom)", size=15, weight="bold")
    c0, c1, c2, cl, ct = 130, 360, 580, 770, 900
    gy, ty = 372, 430  # y of the GHASH chain and of the final XOR
    mx = 40  # from an XOR to the "• H" box after it, leaving room for the arrow

    def mul_h(x, y):
        svg.rect(x, y - 16, 48, 32, STEP_FILL, STEP_STROKE, rx=8)
        svg.text(x + 24, y, "• H", size=13, weight="bold")

    # Counter blocks and AES
    for cx, label in [(c0, "J0"), (c1, "J0 + 1"), (c2, "J0 + 2")]:
        svg.rect(cx - 50, 46, 100, 36, NEUTRAL_FILL, FAINT)
        svg.text(cx, 64, label, size=14, mono=True)
        svg.line(cx, 82, cx, 106, arrow=True)
        aes_box(svg, cx, 108)
    svg.text(c0 + 8, 170, "kept for the tag", size=11, anchor="start", fill=MUTED)

    # CTR encryption of two blocks
    for i, cx in enumerate([c1, c2]):
        svg.line(cx, 148, cx, 196, arrow=True)
        svg.xor(cx, 210)
        svg.rect(cx - 112, 192, 52, 36, COLS[i][0], COLS[i][1], rx=6)
        svg.text(cx - 86, 210, f"P{i + 1}", size=14, weight="bold")
        svg.line(cx - 60, 210, cx - 13, 210, arrow=True)
        svg.line(cx, 221, cx, 244, arrow=True)
        svg.rect(cx - 50, 246, 100, 36, DARK_FILL, MUTED)
        svg.text(cx, 264, f"C{i + 1}", size=14, weight="bold")
        svg.line(cx, 282, cx, gy - 13, arrow=True)

    # GHASH: A, C1, C2 and the lengths, each XORed in and multiplied by H
    svg.rect(180, 318, 692, 84, "none", STEP_STROKE, rx=10, dash="6 4")
    svg.text(196, 334, "GHASH", size=12, anchor="start", weight="bold", fill=STEP_STROKE)
    svg.rect(192, gy - 18, 48, 36, COLS[3][0], COLS[3][1], rx=6)
    svg.text(216, gy, "A", size=14, weight="bold")
    mul_h(272, gy)
    svg.line(240, gy, 270, gy, arrow=True)
    svg.line(320, gy, c1 - 13, gy, arrow=True)
    for xc, after in [(c1, c2), (c2, cl)]:
        svg.xor(xc, gy)
        mul_h(xc + mx, gy)
        svg.line(xc + 11, gy, xc + mx - 2, gy, arrow=True)
        svg.line(xc + mx + 48, gy, after - 13, gy, arrow=True)
    svg.rect(cl - 75, 246, 150, 36, NEUTRAL_FILL, FAINT)
    svg.text(cl, 264, "len(A) ‖ len(C)", size=12, mono=True)
    svg.line(cl, 282, cl, gy - 13, arrow=True)
    svg.xor(cl, gy)
    mul_h(cl + mx, gy)
    svg.line(cl + 11, gy, cl + mx - 2, gy, arrow=True)

    # Tag = GHASH XOR AES(K, J0)
    svg.path(f"M {cl + mx + 48} {gy} H {ct} V {ty - 13}", arrow=True)
    svg.path(f"M {c0} 148 V {ty} H {ct - 13}", arrow=True)
    svg.xor(ct, ty)
    svg.line(ct, ty + 11, ct, ty + 30, arrow=True)
    svg.rect(ct - 40, ty + 32, 80, 32, HI_FILL, HI_STROKE)
    svg.text(ct, ty + 48, "tag", size=14, weight="bold")
    svg.text(
        420,
        ty + 48,
        "H = AES(K, 0): the hash key. • is multiplication in GF(2¹²⁸).",
        size=12,
        fill=MUTED,
    )
    svg.save("mode-gcm.svg")


@diagram
def cache_timing():
    """Chapter 16: the S-box spread over four cache lines; which line is loaded reveals part of the index."""
    cw, ch = 30, 22
    x0, y0 = 70, 70
    svg = Svg(900, 470)
    svg.text(450, 24, "Which cache line holds S(x)? Two bits of the secret index", size=15, weight="bold")
    svg.text(x0 + 8 * cw, 52, "the S-box: 256 bytes = 4 cache lines of 64 bytes", size=12, fill=MUTED)
    p, k = 0x78, 0x2B
    index = p ^ k
    for r in range(16):
        line = r // 4
        fill, stroke = COLS[line]
        for c in range(16):
            hit = 16 * r + c == index
            svg.tile(
                x0 + c * cw,
                y0 + r * ch,
                cw,
                ch,
                HI_FILL if hit else fill,
                HI_STROKE if hit else stroke,
                gap=2,
                rx=3,
                sw=1,
            )
            svg.text(x0 + c * cw + cw / 2, y0 + r * ch + ch / 2, f"{SBOX[16 * r + c]:02x}", size=10, mono=True)
        if r % 4 == 0:
            top, bottom = y0 + r * ch + 2, y0 + (r + 4) * ch - 2
            svg.path(f"M {x0 - 10} {top} H {x0 - 16} V {bottom} H {x0 - 10}", stroke, sw=2)
            svg.text(x0 - 22, (top + bottom) / 2, f"line {line}", size=11, anchor="end", fill=stroke, weight="bold")

    tx = x0 + 16 * cw + 40
    lines = [
        ("First round: index = plaintext byte ⊕ key byte", INK, "bold"),
        (f"{p:02x} ⊕ {k:02x} = {index:02x}", INK, "normal"),
        ("", INK, "normal"),
        (f"The lookup of S({index:02x}) loads cache line {index >> 6}.", INK, "normal"),
        ("Simplified: if that one line were visible,", MUTED, "normal"),
        ("it would show the top 2 bits of the index:", MUTED, "normal"),
        (f"index = {index >> 6:02b}xx xxxx, so", MUTED, "normal"),
        ("key byte = index ⊕ plaintext byte", INK, "bold"),
        (f"= {index >> 6:02b}xx xxxx ⊕ {p >> 4:04b} {p & 15:04b}", INK, "bold"),
        (f"= {(p >> 6) ^ (index >> 6):02b}xx xxxx   (really {k:02x} = {k >> 4:04b} {k & 15:04b})", INK, "bold"),
        ("", INK, "normal"),
        ("Many messages and finer measurements", MUTED, "normal"),
        ("reveal the rest of every key byte.", MUTED, "normal"),
    ]
    for i, (text, fill, weight) in enumerate(lines):
        mono = text.startswith("= ") or text.startswith(f"{p:02x}")
        svg.text(tx, y0 + 20 + i * 24, text, size=13, anchor="start", fill=fill, weight=weight, mono=mono)
    svg.text(
        450,
        y0 + 16 * ch + 32,
        "A constant-time build aims to compute S(x) instead of looking it up. That is a goal, not a guarantee.",
        size=12,
        fill=MUTED,
    )
    svg.save("cache-timing.svg")


def padlock_image(width=96, height=64):
    """A simple padlock: one byte per pixel, 0xe0 for the background and 0x30 for the lock."""
    bg, ink = 0xE0, 0x30
    pixels = []
    for y in range(height):
        for x in range(width):
            dx, dy = x - 47.5, y - 27.5
            ring = 9 <= (dx * dx + dy * dy) ** 0.5 <= 14 and y <= 28
            legs = (33.5 <= x <= 38.5 or 56.5 <= x <= 61.5) and 27 <= y <= 30
            body = 30 <= x <= 65 and 30 <= y <= 57
            keyhole = ((x - 47.5) ** 2 + (y - 40.5) ** 2 <= 9) or (46.5 <= x <= 48.5 and 40 <= y <= 50)
            pixels.append(ink if (ring or legs or body) and not keyhole else bg)
    return width, height, bytes(pixels)


@diagram
def ecb_image():
    """Chapter 12: an image encrypted with ECB still shows its outline; with CBC it does not."""
    width, height, image = padlock_image()
    # One palette for all three pictures: byte 0 is dark ink, byte 255 a light blue.
    dark, light = (0x1E, 0x29, 0x3B), (0xE0, 0xF2, 0xFE)
    palette = [
        "#" + "".join(f"{round(lo + (hi - lo) * i / 255):02x}" for lo, hi in zip(dark, light, strict=True))
        for i in range(256)
    ]
    pictures = [
        ("Original image", image),
        ("Encrypted with ECB", ecb_encrypt(TEXT_KEY, image)),
        ("Encrypted with CBC", cbc_encrypt(TEXT_KEY, bytes(range(16)), image)),
    ]
    scale, gap = 2, 36
    svg = Svg(3 * width * scale + 4 * gap, height * scale + 104)
    for i, (title, data) in enumerate(pictures):
        x = gap + i * (width * scale + gap)
        svg.text(x + width * scale / 2, 28, title, size=14, weight="bold")
        svg.rect(x - 3, 47, width * scale + 6, height * scale + 6, "white", SLOT_STROKE, rx=6, sw=1.5)
        svg.png(x, 50, width * scale, height * scale, png_bytes(width, height, data, palette))
    svg.text(
        svg.w / 2,
        height * scale + 76,
        "Each pixel is one byte and every row of 96 pixels holds 6 AES blocks.",
        size=13,
        fill=MUTED,
    )
    svg.text(
        svg.w / 2,
        height * scale + 94,
        "ECB turns equal blocks into equal blocks, so the padlock is still visible.",
        size=13,
        fill=MUTED,
    )
    svg.save("ecb-image.svg")


# DIAGRAMS-BELOW


if __name__ == "__main__":
    for make in DIAGRAMS:
        make()
