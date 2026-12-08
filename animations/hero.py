"""The banner animation at the top of README.md.

It follows the course's example through the whole cipher: the text becomes
the 4 x 4 state, round 1 is played step by step, rounds 2 to 9 are run
quickly and the final round leaves out MixColumns. Every byte comes from the
C trace program, like in the step animations.
"""

from manim import (
    DOWN,
    LEFT,
    RIGHT,
    UP,
    FadeIn,
    FadeOut,
    LaggedStart,
    Line,
    Scene,
    Transform,
    VGroup,
    config,
)
from style import (
    COLS,
    FAINT,
    HI_STROKE,
    INK,
    KEY_FILL,
    KEY_STROKE,
    MUTED,
    STEP_FILL,
    STEP_STROKE,
    box,
    centred,
    chip,
    grid_points,
    highlight,
    mono,
    sans,
    slots,
)
from trace_data import KEY, PLAINTEXT, State, load_trace

# A wide banner (12:5). The pixel size comes from the command line (see render.sh).
config.frame_width = 16.0
config.frame_height = 16.0 * 5 / 12
config.frame_rate = 25
config.background_color = "#ffffff"

GRID = RIGHT * 2.0 + DOWN * 0.35
STEPS = ("SubBytes", "ShiftRows", "MixColumns", "AddRoundKey")
LEFT_X = -7.3


def text_line(label: str, value: str, colour: str, y: float):
    """A small grey label above a monospaced value, aligned to the left column."""
    head = sans(label, 17, MUTED).move_to(UP * y, aligned_edge=LEFT).set_x(LEFT_X, LEFT)
    body = mono(value, 26, colour).next_to(head, DOWN, aligned_edge=LEFT, buff=0.12)
    return head, body


class Hero(Scene):
    def construct(self):
        trace = load_trace()
        points = grid_points(GRID)

        # Left column: what this is, and the data going in and out.
        kicker = sans("AES-128 · IN C · STEP BY STEP", 16, STEP_STROKE, "SEMIBOLD")
        title = VGroup(sans("Learn how AES", 46, INK, "SEMIBOLD"), sans("encrypts, byte by byte", 46, INK, "SEMIBOLD"))
        title.arrange(DOWN, aligned_edge=LEFT, buff=0.14)
        header = VGroup(kicker, title).arrange(DOWN, aligned_edge=LEFT, buff=0.22)
        header.move_to(UP * 2.0, aligned_edge=LEFT).set_x(LEFT_X, LEFT)
        pt_head, pt_text = text_line("plaintext", PLAINTEXT.decode(), INK, 0.35)
        key_head, key_text = text_line("key", KEY.decode(), KEY_STROKE, -0.75)
        ct_head, _ = text_line("ciphertext", "", INK, -1.85)
        hex_words = " ".join(trace.ciphertext[i : i + 8] for i in range(0, 32, 8))
        ct_text = mono(hex_words, 24, INK).next_to(ct_head, DOWN, aligned_edge=LEFT, buff=0.12)
        ct_placeholder = mono("·" * 35, 24, FAINT).move_to(ct_text, aligned_edge=LEFT)

        # Right side: the state and the four steps of a round.
        badge_box = box(3.7, 0.52, STEP_FILL, STEP_STROKE, radius=0.26).move_to(GRID + UP * 2.05)
        badge = sans("plaintext → state", 19, STEP_STROKE, "SEMIBOLD").move_to(badge_box)
        opening_badge = badge.copy()
        pills = VGroup()
        for name in STEPS:
            fill, stroke = (KEY_FILL, KEY_STROKE) if name == "AddRoundKey" else (STEP_FILL, STEP_STROKE)
            shape = box(2.55, 0.6, fill, stroke, radius=0.14)
            pills.add(VGroup(shape, sans(name, 19, INK, "SEMIBOLD").move_to(shape)))
        pills.arrange(DOWN, buff=0.22).move_to(GRID + RIGHT * 3.75)
        pills.set_opacity(0.35)

        self.add(header, pt_head, pt_text, key_head, key_text, ct_head, ct_placeholder)
        self.add(slots(GRID), badge_box, badge, pills)
        self.wait(1.2)

        # The 16 characters drop into the state, column by column. Text() has no
        # glyphs for spaces, so a space starts halfway between its neighbours.
        sources, glyph = [], 0
        for ch in PLAINTEXT.decode():
            if ch == " ":
                sources.append((pt_text[glyph - 1].get_right() + pt_text[glyph].get_left()) / 2)
            else:
                sources.append(pt_text[glyph].get_center())
                glyph += 1
        cells = [[None] * 4 for _ in range(4)]
        arrivals = []
        for i in range(16):
            r, c = i % 4, i // 4
            cells[r][c] = chip(trace.initial[r][c], *COLS[c], points[r][c])
            arrivals.append(FadeIn(cells[r][c], target_position=sources[i], scale=0.6))
        self.play(LaggedStart(*arrivals, lag_ratio=0.12), run_time=2.2)
        self.wait(0.4)

        def set_badge(value: str, run_time=0.3):
            self.play(Transform(badge, sans(value, 19, STEP_STROKE, "SEMIBOLD").move_to(badge_box)), run_time=run_time)

        def focus(step: str | None):
            return [
                pill.animate.set_opacity(1 if name == step else 0.35) for name, pill in zip(STEPS, pills, strict=True)
            ]

        def new_values(state: State, run_time: float, extra=()):
            """Changes every byte in place, keeping each tile's colour.

            With run_time 0 the bytes switch at once and `extra` names the active
            step. In the fast rounds that reads as a quick tick and keeps the GIF
            small: a crossfade repaints every tile for many frames.
            """
            if run_time == 0:
                for name, pill in zip(STEPS, pills, strict=True):
                    pill.set_opacity(1 if name == extra else 0.35)
                for r in range(4):
                    for c in range(4):
                        shape, old = cells[r][c]
                        cells[r][c].remove(old)
                        cells[r][c].add(centred(mono(state[r][c], 22), shape.get_center(), 22))
                return
            fades, swaps = [], []
            for r in range(4):
                for c in range(4):
                    shape, old = cells[r][c]
                    new = centred(mono(state[r][c], 22), shape.get_center(), 22)
                    # Fading the old label's opacity (not FadeOut) keeps the tile in the scene:
                    # removing a submobject makes Manim split its parent group apart.
                    fades += [old.animate.shift(UP * 0.12).set_opacity(0), FadeIn(new, shift=UP * 0.12)]
                    swaps.append((cells[r][c], old, new))
            self.play(*fades, *extra, run_time=run_time)
            for tile, old, new in swaps:
                self.remove(new)
                tile.remove(old)
                tile.add(new)

        def shift_rows(run_time: float, extra=()):
            """Moves the tiles themselves: row r rotates r places to the left."""
            moves = []
            for r in range(1, 4):
                for c in range(4):
                    target = points[r][(c - r) % 4]
                    # Tiles that wrap around travel above or below the row instead of through it.
                    arc = 0 if c >= r else (-1.6 if r % 2 else 1.6)
                    moves.append(cells[r][c].animate(path_arc=arc).move_to(target))
            self.play(*moves, *extra, run_time=run_time)
            for r in range(1, 4):
                cells[r] = cells[r][r:] + cells[r][:r]

        def step(name: str, state: State, run_time: float, hold: float = 0.0):
            if name == "ShiftRows":
                shift_rows(max(run_time, 0.3), focus(name))
            elif run_time == 0:
                new_values(state, 0, name)
            else:
                new_values(state, run_time, focus(name))
            if hold:
                self.wait(hold)

        # Round 0: the key is mixed in before the first round.
        set_badge("round 0 · add the key")
        step("AddRoundKey", trace.after_initial, 0.7, hold=0.5)

        # Round 1, slowly, so each step can be seen.
        first = trace.rounds[0]
        set_badge("round 1 of 10")
        for name, state in zip(STEPS, (first.sub, first.shift, first.mix, first.output), strict=True):
            step(name, state, 0.75, hold=0.35)

        # Rounds 2 to 9, quickly.
        for number in range(2, 10):
            rnd = trace.rounds[number - 1]
            set_badge(f"round {number} of 10", run_time=0.15)
            for name, state in zip(STEPS, (rnd.sub, rnd.shift, rnd.mix, rnd.output), strict=True):
                step(name, state, 0, hold=0.0 if name == "ShiftRows" else 0.2)

        # Round 10 has no MixColumns.
        final = trace.rounds[-1]
        set_badge("round 10 · no MixColumns")
        mix_pill = pills[2]
        strike = Line(mix_pill.get_left() + RIGHT * 0.25, mix_pill.get_right() + LEFT * 0.25, color=HI_STROKE)
        strike.set_stroke(width=4)
        self.play(FadeIn(strike), run_time=0.3)
        for name, state in (("SubBytes", final.sub), ("ShiftRows", final.shift), ("AddRoundKey", final.output)):
            step(name, state, 0.6, hold=0.25)

        # Read the state out, column by column, as the ciphertext.
        set_badge("state → ciphertext")
        ring = highlight(VGroup(*(cell for row in cells for cell in row)), buff=0.12)
        self.play(FadeIn(ring), *focus(None), FadeOut(ct_placeholder), run_time=0.4)
        self.play(LaggedStart(*(FadeIn(ch, shift=RIGHT * 0.15) for ch in ct_text), lag_ratio=0.04), run_time=1.4)
        self.wait(3.0)

        # Return to the first frame so the GIF loops without a jump.
        tiles = VGroup(*(cell for row in cells for cell in row))
        self.play(FadeOut(tiles), FadeOut(ring), FadeOut(strike), FadeOut(ct_text), FadeOut(badge), run_time=0.6)
        self.play(FadeIn(ct_placeholder), FadeIn(opening_badge), run_time=0.5)
        self.wait(0.4)
