#!/usr/bin/env python3
"""Checks the Markdown documentation for broken local links.

For README.md, animations/README.md and every docs/*.md file this verifies that:
  - each relative link or image points to a file that exists,
  - each #anchor points to a heading that exists in the target file,
  - every ``` code fence is closed.

External (http/https) links are not checked, so the result never depends
on the network. Run it from the repository root:

    python3 .github/scripts/check_docs.py
"""

import glob
import os
import re
import sys

LINK = re.compile(r"\]\(([^)\s]+)\)")


def heading_anchors(path):
    """Returns the GitHub-style anchors of all headings in a Markdown file."""
    anchors = set()
    in_code = False
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.startswith("```"):
                in_code = not in_code
            if in_code or not line.startswith("#"):
                continue
            title = line.lstrip("#").strip().lower()
            anchors.add(re.sub(r"[^\w\- ]", "", title).replace(" ", "-"))
    return anchors


def main():
    files = ["README.md", "animations/README.md"] + sorted(glob.glob("docs/*.md"))
    errors = []
    for md in files:
        text = open(md, encoding="utf-8").read()
        if text.count("```") % 2:
            errors.append(f"{md}: unclosed ``` code fence")
        for match in LINK.finditer(text):
            target = match.group(1)
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            path, _, anchor = target.partition("#")
            resolved = os.path.normpath(os.path.join(os.path.dirname(md), path)) if path else md
            if not os.path.exists(resolved):
                errors.append(f"{md}: broken link '{target}' (no such file: {resolved})")
            elif anchor and anchor not in heading_anchors(resolved):
                errors.append(f"{md}: broken anchor '{target}' (no such heading in {resolved})")

    for error in errors:
        print(f"::error::{error}")
    print(f"Checked {len(files)} Markdown files: {len(errors)} problem(s) found.")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
