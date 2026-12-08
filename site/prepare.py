#!/usr/bin/env python3
"""Prepares the course in docs/ for the website.

The Markdown files in docs/ are written to be read on GitHub, and stay the
only source of the course. This script copies them into site/content/, which
Zensical turns into the website, and adapts what only makes sense on GitHub:

  - docs/README.md becomes the home page (index.md), with the banner animation;
  - links to anything that is not a page or a picture of the course (the C
    sources, the tests, the main README, the diagram generator) point to the
    repository on GitHub instead;
  - the "previous | next" line at the end of every chapter is removed, because
    the website shows its own navigation there.

Run from anywhere:  python3 site/prepare.py
"""

import os
import re
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(ROOT, "docs")
CONTENT = os.path.join(ROOT, "site", "content")
ASSETS = os.path.join(ROOT, "site", "assets")
REPOSITORY = "https://github.com/m3y54m/aes-in-c"
PUBLISHED = (".md", ".svg", ".gif")
BRANCH = "main"

# Markdown links and images: [text](target) or ![alt](target), without nested brackets.
LINK = re.compile(r"(!?\[[^\]]*\])\(([^)\s]+)\)")
FENCE = re.compile(r"^(```|~~~)")
# The navigation line at the end of a chapter: a rule, then "[⬅ ...](...) | ..." or "Next: ...".
FOOTER = re.compile(r"\n---\n\n(?:\[⬅[^\n]*|Next: [^\n]*)\n*\Z")
BANNER = (
    '\n[![Animation: the text "Two One Nine Two" is loaded into the AES state, goes through ten rounds '
    "of SubBytes, ShiftRows, MixColumns and AddRoundKey, and comes out as ciphertext]"
    "(images/aes-hero.gif)](01-cryptography-basics.md)\n"
)


def rewrite_target(target, page):
    """Returns the link target to use on the website."""
    if re.match(r"^[a-z]+:", target) or target.startswith("#"):
        return target  # an external link or an anchor on the same page
    path, hash_sign, anchor = target.partition("#")
    resolved = os.path.normpath(os.path.join(os.path.dirname(page), path))
    relative_to_docs = os.path.relpath(resolved, DOCS)
    if relative_to_docs.startswith("..") or not path.endswith(PUBLISHED):
        # Not part of the website: link to the file (or directory) in the repository.
        in_repo = os.path.relpath(resolved, ROOT).replace(os.sep, "/")
        kind = "tree" if os.path.isdir(resolved) else "blob"
        return f"{REPOSITORY}/{kind}/{BRANCH}/{in_repo}{hash_sign}{anchor}"
    if os.path.basename(path) == "README.md":
        path = path[: -len("README.md")] + "index.md"
    return f"{path}{hash_sign}{anchor}"


def convert(text, page):
    """Rewrites the links of one page, leaving code blocks untouched."""
    lines, in_code = [], False
    for line in text.split("\n"):
        if FENCE.match(line.lstrip()):
            in_code = not in_code
        if not in_code:
            line = LINK.sub(lambda m: f"{m.group(1)}({rewrite_target(m.group(2), page)})", line)
        lines.append(line)
    return FOOTER.sub("\n", "\n".join(lines))


def main():
    if os.path.isdir(CONTENT):
        shutil.rmtree(CONTENT)
    os.makedirs(os.path.join(CONTENT, "images"))

    for name in sorted(os.listdir(DOCS)):
        source = os.path.join(DOCS, name)
        if not name.endswith(".md"):
            continue
        with open(source, encoding="utf-8") as f:
            text = convert(f.read(), source)
        if name == "README.md":
            name = "index.md"
            text = re.sub(r"^(# [^\n]*\n)", lambda m: m.group(1) + BANNER, text, count=1)
        with open(os.path.join(CONTENT, name), "w", encoding="utf-8") as f:
            f.write(text)

    for name in sorted(os.listdir(os.path.join(DOCS, "images"))):
        if name.endswith(PUBLISHED):
            shutil.copy2(os.path.join(DOCS, "images", name), os.path.join(CONTENT, "images", name))

    shutil.copytree(ASSETS, CONTENT, dirs_exist_ok=True)
    print(f"Prepared {len(os.listdir(CONTENT))} entries in {os.path.relpath(CONTENT, ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
