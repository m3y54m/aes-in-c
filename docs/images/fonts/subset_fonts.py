# /// script
# requires-python = ">=3.11"
# dependencies = ["fonttools[woff]==4.69.1"]
# ///
"""Creates the small font subsets that generate_diagrams.py embeds in every SVG.

GitHub shows SVGs as images, which cannot load web fonts, and most readers do
not have Inter or JetBrains Mono installed. So each SVG embeds the fonts it
uses. To keep the SVGs small, the embedded fonts only contain the characters
listed in charset.txt.

The subsets are committed, so generating the diagrams needs only Python. Run
this script only after adding new characters to charset.txt:

    uv run docs/images/fonts/subset_fonts.py      (or: mise run docs:fonts)

It reads the fonts installed by the Debian/Ubuntu packages fonts-inter (4.1)
and fonts-jetbrains-mono (2.304). Both are licensed under the SIL Open Font
License 1.1 (see LICENSE-*.txt), which allows these modified copies.
"""

import os

from fontTools import subset

HERE = os.path.dirname(os.path.abspath(__file__))

SOURCES = {
    "Inter-Regular.woff2": "/usr/share/fonts/opentype/inter/Inter-Regular.otf",
    "Inter-SemiBold.woff2": "/usr/share/fonts/opentype/inter/Inter-SemiBold.otf",
    "JetBrainsMono-Medium.woff2": "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Medium.ttf",
    "JetBrainsMono-Bold.woff2": "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Bold.ttf",
}


def charset():
    with open(os.path.join(HERE, "charset.txt"), encoding="utf-8") as f:
        return "".join(line.rstrip("\n") for line in f if not line.startswith("#"))


def main():
    options = subset.Options()
    options.flavor = "woff2"
    options.layout_features = ["kern"]
    options.hinting = False
    options.desubroutinize = True
    options.name_IDs = [1, 2]  # family and style names only
    options.notdef_outline = True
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


if __name__ == "__main__":
    main()
