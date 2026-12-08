# /// script
# requires-python = ">=3.11"
# dependencies = ["fonttools[woff]==4.69.1"]
# ///
"""Creates the small font subsets that generate_diagrams.py embeds in every SVG.

GitHub shows SVGs as images, which cannot load web fonts, and most readers do
not have Inter or JetBrains Mono installed. So each SVG embeds the fonts it
uses. To keep the SVGs small, the embedded fonts only contain the characters
listed in charset.txt.

It also writes the code font of the course website (site/assets/fonts/).
Google Fonts serves JetBrains Mono without the box-drawing characters, arrows
and math symbols that the course's code blocks use, so the browser would draw
those with another font of a different width and the columns would not line up.

The subsets are committed, so generating the diagrams needs only Python. Run
this script only after adding new characters to charset.txt:

    uv run docs/images/fonts/subset_fonts.py      (or: mise run docs:fonts)

It reads the fonts installed by the Debian/Ubuntu packages fonts-inter (4.1)
and fonts-jetbrains-mono (2.304). Both are licensed under the SIL Open Font
License 1.1 (see LICENSE-*.txt), which allows these modified copies.
"""

import os
import shutil

from fontTools import subset

HERE = os.path.dirname(os.path.abspath(__file__))
SITE_FONTS = os.path.join(HERE, "..", "..", "..", "site", "assets", "fonts")
JETBRAINS = "/usr/share/fonts/truetype/jetbrains-mono"

SOURCES = {
    "Inter-Regular.woff2": "/usr/share/fonts/opentype/inter/Inter-Regular.otf",
    "Inter-SemiBold.woff2": "/usr/share/fonts/opentype/inter/Inter-SemiBold.otf",
    "JetBrainsMono-Medium.woff2": "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Medium.ttf",
    "JetBrainsMono-Bold.woff2": "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Bold.ttf",
}


# The website's code font: Latin, punctuation, super- and subscripts, arrows,
# math operators, control pictures (␣) and box drawing, for every code block.
SITE_SOURCES = {
    "JetBrainsMono-Regular.woff2": f"{JETBRAINS}/JetBrainsMono-Regular.ttf",
    "JetBrainsMono-Italic.woff2": f"{JETBRAINS}/JetBrainsMono-Italic.ttf",
    "JetBrainsMono-Bold.woff2": f"{JETBRAINS}/JetBrainsMono-Bold.ttf",
}
SITE_RANGES = [
    (0x0020, 0x017F),
    (0x2000, 0x209F),
    (0x2190, 0x22FF),
    (0x2400, 0x243F),
    (0x2500, 0x25FF),
]


def charset():
    with open(os.path.join(HERE, "charset.txt"), encoding="utf-8") as f:
        return "".join(line.rstrip("\n") for line in f if not line.startswith("#"))


def options_for_woff2():
    options = subset.Options()
    options.flavor = "woff2"
    options.layout_features = ["kern"]
    options.hinting = False
    options.desubroutinize = True
    options.name_IDs = [1, 2]  # family and style names only
    options.notdef_outline = True
    return options


def write_site_fonts():
    """Writes the website's code font; no ligatures, so -> and != read as typed."""
    options = options_for_woff2()
    unicodes = [u for first, last in SITE_RANGES for u in range(first, last + 1)]
    os.makedirs(SITE_FONTS, exist_ok=True)
    for name, source in SITE_SOURCES.items():
        font = subset.load_font(source, options)
        subsetter = subset.Subsetter(options)
        subsetter.populate(unicodes=unicodes)
        subsetter.subset(font)
        out = os.path.join(SITE_FONTS, name)
        subset.save_font(font, out, options)
        print(f"wrote site/assets/fonts/{name} ({os.path.getsize(out)} bytes)")
    shutil.copy(os.path.join(HERE, "LICENSE-JetBrainsMono.txt"), SITE_FONTS)


def main():
    options = options_for_woff2()
    text = charset()
    for name, source in SOURCES.items():
        font = subset.load_font(source, options)
        subsetter = subset.Subsetter(options)
        subsetter.populate(text=text)
        subsetter.subset(font)
        missing = sorted({ch for ch in text if ord(ch) not in font.getBestCmap() and ch not in "\u200b"})
        if missing:
            raise SystemExit(f"{os.path.basename(source)} has no glyph for: {' '.join(missing)}")
        out = os.path.join(HERE, name)
        subset.save_font(font, out, options)
        print(f"wrote {name} ({os.path.getsize(out)} bytes)")
    write_site_fonts()


if __name__ == "__main__":
    main()
