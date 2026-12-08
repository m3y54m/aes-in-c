# AES motion graphics

These short, looping GIFs illustrate individual steps of AES-128 alongside the
course's static diagrams. They share the diagrams' visual style (white card,
slate text, one pastel colour per state column) and use Inter for labels and
JetBrains Mono for bytes, so they read well in both GitHub's light and dark
themes. They use the course example plaintext `Two One Nine Two` and key
`Thats my Kung Fu`. The animations read their state and round-key values from
the C `aes_trace` program, which checks the final result against
`aes_encrypt()` and `aes_decrypt()`.

| Animation | Course section |
|-----------|----------------|
| [The whole cipher (README banner)](../docs/images/aes-hero.gif) | [Main README](../README.md) and [Encryption](../docs/10-encryption.md) |
| [State mapping](../docs/images/animated-state-mapping.gif) | [Bytes and the state](../docs/03-bytes-and-the-state.md#the-state-16-bytes-as-a-44-grid) |
| [SubBytes](../docs/images/animated-subbytes.gif) | [SubBytes](../docs/05-subbytes.md#how-replace-every-byte-using-a-table) |
| [ShiftRows](../docs/images/animated-shiftrows.gif) | [ShiftRows](../docs/06-shiftrows.md#how-rotate-each-row) |
| [MixColumns](../docs/images/animated-mixcolumns.gif) | [MixColumns](../docs/07-mixcolumns.md#how-a-matrix-times-each-column) |
| [AddRoundKey](../docs/images/animated-addroundkey.gif) | [AddRoundKey](../docs/08-addroundkey.md#how-xor-with-the-round-key) |
| [Key expansion](../docs/images/animated-key-expansion.gif) | [Key expansion](../docs/09-key-expansion.md#picture-it-as-a-grid-aes-128) |

## Render them yourself

With [mise](../README.md#development-environment) set up (`mise bootstrap` installs
everything below on Debian and Ubuntu), from the repository root:

```sh
mise run test:animations   # check the animation data against the C trace program
mise run render            # render all seven GIFs into docs/images/
```

The Python environment is managed by [uv](https://docs.astral.sh/uv/): it lives in
`animations/.venv`, uses Python 3.14 (`animations/.python-version`) and the exact
package versions in `animations/uv.lock`, and is created automatically on first
use. To upgrade Manim, edit `animations/pyproject.toml` and run
`uv lock --project animations`.

Rendering also needs these system packages: Cairo and Pango development files,
`pkg-config`, a C compiler, FFmpeg and the [Inter](https://rsms.me/inter/) and
[JetBrains Mono](https://www.jetbrains.com/lp/mono/) fonts (on Ubuntu:
`libcairo2-dev libpango1.0-dev pkg-config build-essential ffmpeg fonts-inter
fonts-jetbrains-mono`). `gifsicle` is optional and makes the GIFs slightly
smaller. On other platforms, see the
[Manim installation guide](https://docs.manim.community/en/stable/installation.html).
These scenes do not require LaTeX.

The scenes live in [aes_steps.py](aes_steps.py) (one per course step) and
[hero.py](hero.py) (the README banner, which runs the whole cipher: round 1 step
by step, rounds 2 to 9 quickly, and the final round without MixColumns). Both
use the palette, fonts and tiles from [style.py](style.py).

[render.sh](render.sh) renders all scenes in parallel as lossless clips under
`build/manim/`, with one log file per scene, and uses FFmpeg to create
optimized GIFs. The step animations are 1920×960 at 25 frames per second: twice
the width of a documentation page, so they stay sharp on high-density screens.
The banner is 1680×700 at 20 frames per second, which keeps the longer GIF
small. Each animation ends on the same frame it starts with, so the loop is
seamless. They play automatically, without audio or playback controls. The
surrounding text and SVG diagrams explain the same concepts for readers who
prefer static content.

These are educational illustrations of a raw block, not a safe way to encrypt
a real message; see [chapter 12](../docs/12-using-aes-safely.md).
