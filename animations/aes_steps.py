"""Short looping animations of the course's AES-128 example.

The visual style matches the SVG diagrams in docs/images: a white card, slate
text, and one pastel colour per state column. Every byte shown comes from the
C trace program (see trace_data.py).
"""

from manim import (
    DOWN,
    LEFT,
    RIGHT,
    UP,
    AnimationGroup,
    Arrow,
    FadeIn,
    FadeOut,
    Indicate,
    LaggedStart,
    Line,
    RoundedRectangle,
    Scene,
    SurroundingRectangle,
    Text,
    VGroup,
    config,
)
from trace_data import PLAINTEXT, State, load_trace

# A 2:1 canvas suits the width of a documentation page.
config.pixel_width = 960
config.pixel_height = 480
config.frame_height = 8.0
config.frame_width = 16.0
config.frame_rate = 25
config.background_color = "#ffffff"

# Palette shared with docs/images/generate_diagrams.py.
INK = "#1e293b"
MUTED = "#64748b"
FAINT = "#94a3b8"
SLOT_FILL = "#f8fafc"
SLOT_STROKE = "#cbd5e1"
STEP_FILL = "#e0f2fe"
STEP_STROKE = "#0284c7"
KEY_FILL = "#fee2e2"
KEY_STROKE = "#dc2626"
HI_FILL = "#fde68a"
HI_STROKE = "#d97706"
COLS = (("#dbeafe", "#2563eb"), ("#ffedd5", "#ea580c"), ("#dcfce7", "#16a34a"), ("#f3e8ff", "#9333ea"))

SANS = "Inter"
MONO = "JetBrains Mono"
CELL = 0.72
GAP = 0.09
STEP = CELL + GAP


def sans(value: str, size: float = 22, color: str = INK, weight: str = "NORMAL") -> Text:
    return Text(value, font=SANS, font_size=size, color=color, weight=weight)


def mono(value: str, size: float = 22, color: str = INK, weight: str = "MEDIUM") -> Text:
    return Text(value, font=MONO, font_size=size, color=color, weight=weight)


def centred(label: Text, point, size: float) -> Text:
    """Centre `label` on `point` using the digit height, so hex values share one baseline."""
    reference = mono("0", size).height
    label.move_to(point)
    return label.shift(UP * ((point[1] - reference / 2) - label.get_bottom()[1]))


def box(width: float, height: float, fill: str, stroke: str, radius: float = 0.1) -> RoundedRectangle:
    return RoundedRectangle(
        corner_radius=radius,
        width=width,
        height=height,
        fill_color=fill,
        fill_opacity=1,
        stroke_color=stroke,
        stroke_width=2,
    )


def chip(value: str, fill: str, stroke: str, point, width: float = CELL, size: float = 22) -> VGroup:
    shape = box(width, CELL, fill, stroke).move_to(point)
    return VGroup(shape, centred(mono(value, size), shape.get_center(), size))


def grid_points(center):
    return [[center + RIGHT * ((c - 1.5) * STEP) + DOWN * ((r - 1.5) * STEP) for c in range(4)] for r in range(4)]


def slots(center) -> VGroup:
    return VGroup(*(box(CELL, CELL, SLOT_FILL, SLOT_STROKE).move_to(p) for row in grid_points(center) for p in row))


def state_cells(state: State, center, colours=None):
    """Returns cells[row][col]; colour follows the column unless `colours` is given."""
    points = grid_points(center)
    cells = []
    for r in range(4):
        row = []
        for c in range(4):
            fill, stroke = colours if colours else COLS[c]
            row.append(chip(state[r][c], fill, stroke, points[r][c]))
        cells.append(row)
    return cells


def flat(cells) -> VGroup:
    return VGroup(*(cell for row in cells for cell in row))


def column(cells, c: int) -> VGroup:
    return VGroup(*(cells[r][c] for r in range(4)))


def word(state: State, c: int) -> str:
    return "".join(state[r][c] for r in range(4))


def flow(sources, target, via=None) -> AnimationGroup:
    """Copies of `sources` slide into `via` (or the target) and fade out while `target` fades in."""
    if not isinstance(sources, (list, tuple)):
        sources = [sources]
    end = via if via is not None else target
    leaving = [FadeOut(src.copy(), target_position=end, scale=0.85) for src in sources]
    if via is None:
        arriving = (
            FadeIn(target, target_position=sources[0], scale=0.85) if len(sources) == 1 else FadeIn(target, scale=0.85)
        )
    else:
        arriving = FadeIn(target, shift=RIGHT * 0.35)
    return LaggedStart(AnimationGroup(*leaving), arriving, lag_ratio=0.45 if via is not None else 0.2)


def highlight(mobject, buff: float = 0.07) -> SurroundingRectangle:
    return SurroundingRectangle(mobject, color=HI_STROKE, buff=buff, corner_radius=0.12, stroke_width=4)


class Card(Scene):
    """Common header, caption and seamless-loop helpers."""

    def header(self, title: str, subtitle: str):
        heading = sans(title, 30, weight="SEMIBOLD").to_corner(UP + LEFT, buff=0.45)
        detail = sans(subtitle, 19, MUTED).next_to(heading, DOWN, aligned_edge=LEFT, buff=0.16)
        self.add(heading, detail)

    def caption(self, value: str, y: float = -3.35, size: float = 21, font: str = SANS) -> Text:
        text = (mono(value, size) if font == MONO else sans(value, size)).move_to(UP * y)
        return text

    def swap_caption(self, old: Text | None, new: Text):
        if old is None:
            return [FadeIn(new, shift=UP * 0.1)]
        # Old and new captions move a full line apart so they never overlap mid-fade.
        return [FadeOut(old, shift=UP * 0.35), FadeIn(new, shift=UP * 0.35)]

    def loop_back(self, outgoing, incoming=(), hold: float = 2.2):
        """Hold the result, then fade back to the first frame so the GIF loops cleanly."""
        self.wait(hold)
        self.play(*(FadeOut(m) for m in outgoing), run_time=0.5)
        if incoming:
            self.play(*(FadeIn(m) for m in incoming), run_time=0.5)
        self.wait(0.5)


def grid_labels(center) -> VGroup:
    points = grid_points(center)
    labels = VGroup()
    for i in range(4):
        labels.add(sans(f"c{i}", 15, FAINT).next_to(points[0][i] + UP * CELL / 2, UP, buff=0.12))
        labels.add(sans(f"r{i}", 15, FAINT).next_to(points[i][0] + LEFT * CELL / 2, LEFT, buff=0.14))
    return labels


class StateMapping(Card):
    def construct(self):
        trace = load_trace()
        self.header("Loading the state", "The 16 input bytes fill the 4 × 4 state column by column")

        grid_center = LEFT * 3.0 + DOWN * 1.05
        points = grid_points(grid_center)
        self.add(slots(grid_center), grid_labels(grid_center))

        def strip():
            chips, letters = [], VGroup()
            for i in range(16):
                r, c = i % 4, i // 4
                x = (i - 7.5) * 0.86 + (c - 1.5) * 0.2
                chips.append(chip(trace.initial[r][c], *COLS[c], RIGHT * x + UP * 1.35))
                char = chr(PLAINTEXT[i])
                letters.add(mono("␣" if char == " " else char, 18, MUTED).next_to(chips[-1], UP, buff=0.14))
            return chips, letters

        chips, letters = strip()
        self.add(*chips, letters)

        notes = (
            VGroup(*(sans(f"bytes {4 * c}–{4 * c + 3}  →  column {c}", 20, INK) for c in range(4)))
            .arrange(DOWN, aligned_edge=LEFT, buff=0.26)
            .move_to(RIGHT * 3.3 + DOWN * 1.05)
        )
        formula = mono("s[r][c] = in[r + 4c]", 21, MUTED).next_to(notes, DOWN, aligned_edge=LEFT, buff=0.42)
        markers = VGroup(*(box(0.22, 0.22, *COLS[c], radius=0.05).next_to(notes[c], LEFT, buff=0.18) for c in range(4)))

        self.wait(1.0)
        for c in range(4):
            moving = [chips[4 * c + r] for r in range(4)]
            self.play(
                LaggedStart(*(m.animate.move_to(points[r][c]) for r, m in enumerate(moving)), lag_ratio=0.12),
                FadeIn(notes[c], shift=LEFT * 0.15),
                FadeIn(markers[c], shift=LEFT * 0.15),
                run_time=0.9,
            )
        self.play(FadeIn(formula, shift=UP * 0.1), run_time=0.5)

        fresh, _ = strip()
        self.loop_back([*chips, notes, markers, formula], fresh, hold=2.5)


class SubBytes(Card):
    def construct(self):
        first = load_trace().rounds[0]
        self.header("SubBytes", "Each byte is replaced by its entry in the S-box lookup table")

        left, right = LEFT * 4.6 + DOWN * 0.55, RIGHT * 4.6 + DOWN * 0.55
        inputs = state_cells(first.start, left)
        outputs = state_cells(first.sub, right)
        sbox = VGroup(box(2.0, 1.1, STEP_FILL, STEP_STROKE, radius=0.16), sans("S-box", 24, INK, "SEMIBOLD"))
        sbox.move_to(DOWN * 0.55)
        arrows = VGroup(
            Arrow(left + RIGHT * 1.75, sbox.get_left(), buff=0.12, color=FAINT, stroke_width=3),
            Arrow(sbox.get_right(), right + LEFT * 1.75, buff=0.12, color=FAINT, stroke_width=3),
        )
        titles = VGroup(
            sans("state", 18, MUTED).next_to(left + UP * 1.62, UP, buff=0.05),
            sans("after SubBytes", 18, MUTED).next_to(right + UP * 1.62, UP, buff=0.05),
        )
        self.add(slots(right), flat(inputs), sbox, arrows, titles)

        self.wait(0.8)
        ring = highlight(inputs[0][0])
        traveller = inputs[0][0][1].copy()
        self.play(FadeIn(ring), run_time=0.4)
        self.play(traveller.animate.move_to(sbox.get_center() + UP * 0.9).set_color(HI_STROKE), run_time=0.7)
        lookup = self.caption(f"S({first.start[0][0]}) = {first.sub[0][0]}", y=-2.55, size=24, font=MONO)
        self.play(
            FadeOut(traveller, target_position=sbox),
            Indicate(sbox, color=HI_STROKE, scale_factor=1.08),
            FadeIn(lookup),
            run_time=0.6,
        )
        self.play(FadeIn(outputs[0][0], shift=RIGHT * 0.35), run_time=0.6)
        self.wait(0.6)

        rest = [(r, c) for c in range(4) for r in range(4) if (r, c) != (0, 0)]
        note = self.caption("The byte positions do not change: only the values do.")
        self.play(
            FadeOut(ring),
            LaggedStart(*(flow(inputs[r][c], outputs[r][c], via=sbox) for r, c in rest), lag_ratio=0.1),
            *self.swap_caption(None, note),
            run_time=2.6,
        )
        self.loop_back([flat(outputs), lookup, note], hold=2.5)


class ShiftRows(Card):
    def construct(self):
        first = load_trace().rounds[0]
        self.header("ShiftRows", "Row r rotates r positions to the left; colours show each byte's original column")

        center = LEFT * 1.1 + DOWN * 0.55
        points = grid_points(center)
        self.add(slots(center), grid_labels(center))

        def fresh():
            return state_cells(first.sub, center)

        cells = fresh()
        self.add(flat(cells))

        labels = VGroup(
            *(
                sans("no shift" if r == 0 else f"← {r}", 20, MUTED).next_to(
                    points[r][3] + RIGHT * (STEP + CELL / 2), RIGHT, buff=0.3
                )
                for r in range(4)
            )
        )
        self.add(labels)
        self.wait(0.8)

        for r in range(1, 4):
            self.play(labels[r].animate.set_color(HI_STROKE), run_time=0.25)
            for _ in range(r):
                leaving, staying = cells[r][0], cells[r][1:]
                entering = leaving.copy().move_to(points[r][3] + RIGHT * STEP).set_opacity(0)
                self.play(
                    leaving.animate.shift(LEFT * STEP).set_opacity(0),
                    *(cell.animate.shift(LEFT * STEP) for cell in staying),
                    entering.animate.move_to(points[r][3]).set_opacity(1),
                    run_time=0.5,
                )
                self.remove(leaving)
                cells[r] = staying + [entering]
            self.play(labels[r].animate.set_color(MUTED), run_time=0.25)

        note = self.caption("Every column now holds one byte from each of the four original columns.")
        self.play(FadeIn(note, shift=UP * 0.1), run_time=0.5)
        self.loop_back([flat(cells), note], flat(fresh()), hold=2.8)


class MixColumns(Card):
    def construct(self):
        first = load_trace().rounds[0]
        if first.mix is None:
            raise ValueError("Round 1 must include MixColumns")
        self.header("MixColumns", "Each column is multiplied by a fixed matrix in GF(2⁸)")

        left, right = LEFT * 4.6 + DOWN * 0.55, RIGHT * 4.6 + DOWN * 0.55
        inputs = state_cells(first.shift, left)
        outputs = state_cells(first.mix, right)
        rows = ("02 03 01 01", "01 02 03 01", "01 01 02 03", "03 01 01 02")
        matrix = VGroup(*(mono(row, 20, MUTED) for row in rows)).arrange(DOWN, buff=0.2)
        bracket = VGroup(
            Line(UP, DOWN, color=FAINT, stroke_width=3).stretch_to_fit_height(matrix.height + 0.25),
            Line(UP, DOWN, color=FAINT, stroke_width=3).stretch_to_fit_height(matrix.height + 0.25),
        )
        bracket[0].next_to(matrix, LEFT, buff=0.18)
        bracket[1].next_to(matrix, RIGHT, buff=0.18)
        matrix_group = VGroup(matrix, bracket).move_to(DOWN * 0.55)
        titles = VGroup(
            sans("after ShiftRows", 18, MUTED).next_to(left + UP * 1.62, UP, buff=0.05),
            sans("after MixColumns", 18, MUTED).next_to(right + UP * 1.62, UP, buff=0.05),
        )
        self.add(slots(right), flat(inputs), matrix_group, titles)

        arrows = VGroup(
            Arrow(left + RIGHT * 1.75, matrix_group.get_left(), buff=0.25, color=FAINT, stroke_width=3),
            Arrow(matrix_group.get_right(), right + LEFT * 1.75, buff=0.25, color=FAINT, stroke_width=3),
        )
        self.add(arrows)
        self.wait(0.8)

        def focus(c: int):
            """Dims every input column except column c."""
            return [
                cells.animate.set_opacity(1 if i == c else 0.3)
                for i, cells in enumerate(column(inputs, i) for i in range(4))
            ]

        source = " ".join(first.shift[r][0] for r in range(4))
        result = " ".join(first.mix[r][0] for r in range(4))
        note = self.caption(f"[{source}]  →  [{result}]", size=22, font=MONO)
        ring = highlight(column(inputs, 0))
        self.play(FadeIn(ring), *focus(0), FadeIn(note, shift=UP * 0.1), run_time=0.6)
        self.play(flow(column(inputs, 0), column(outputs, 0), via=matrix_group), run_time=1.3)
        self.wait(0.9)

        explain = self.caption("Every output byte depends on all four bytes of its input column.")
        for c in range(1, 4):
            extra = self.swap_caption(note, explain) if c == 1 else []
            self.play(ring.animate.move_to(column(inputs, c)), *focus(c), *extra, run_time=0.45)
            self.play(flow(column(inputs, c), column(outputs, c), via=matrix_group), run_time=0.85)
        self.play(FadeOut(ring), *(column(inputs, i).animate.set_opacity(1) for i in range(4)), run_time=0.5)
        self.loop_back([flat(outputs), explain], hold=2.4)


class AddRoundKey(Card):
    def construct(self):
        trace = load_trace()
        self.header("AddRoundKey", "The state is XORed with the round key, byte by byte")

        centers = (LEFT * 5.1 + DOWN * 0.45, DOWN * 0.45, RIGHT * 5.1 + DOWN * 0.45)
        state = state_cells(trace.initial, centers[0])
        key = state_cells(trace.initial_key, centers[1], colours=(KEY_FILL, KEY_STROKE))
        result = state_cells(trace.after_initial, centers[2])
        titles = VGroup(
            *(
                sans(name, 18, MUTED).next_to(center + UP * 1.62, UP, buff=0.05)
                for name, center in zip(("state", "round key 0", "result"), centers, strict=True)
            )
        )
        symbols = VGroup(
            mono("⊕", 34, MUTED).move_to((centers[0] + centers[1]) / 2),
            mono("=", 34, MUTED).move_to((centers[1] + centers[2]) / 2),
        )
        self.add(flat(state), flat(key), slots(centers[2]), titles, symbols)
        self.wait(0.8)

        a, b, out = trace.initial[0][0], trace.initial_key[0][0], trace.after_initial[0][0]

        def bits(value: str) -> str:
            return f"{int(value, 16):08b}"

        maths = self.caption(f"{a} ⊕ {b} = {out}     {bits(a)} ⊕ {bits(b)} = {bits(out)}", size=21, font=MONO)
        rings = VGroup(highlight(state[0][0]), highlight(key[0][0]))
        self.play(FadeIn(rings), FadeIn(maths, shift=UP * 0.1), run_time=0.6)
        self.play(flow([state[0][0], key[0][0]], result[0][0]), run_time=0.9)
        self.wait(1.0)

        note = self.caption("XOR is its own inverse: applying the same key again restores the state.")
        for c in range(4):
            new_rings = VGroup(highlight(column(state, c)), highlight(column(key, c)))
            remaining = [result[r][c] for r in range(4) if (r, c) != (0, 0)]
            extra = self.swap_caption(maths, note) if c == 0 else []
            self.play(FadeOut(rings), FadeIn(new_rings), *extra, run_time=0.4)
            self.play(LaggedStart(*(FadeIn(m, scale=0.85) for m in remaining), lag_ratio=0.2), run_time=0.6)
            rings = new_rings
        self.play(FadeOut(rings), run_time=0.3)
        self.loop_back([flat(result), note], hold=2.5)


class KeyExpansion(Card):
    def construct(self):
        trace = load_trace()
        key0 = [word(trace.initial_key, c) for c in range(4)]
        key1 = [word(trace.rounds[0].key, c) for c in range(4)]
        rot = key0[3][2:] + key0[3][:2]
        g = f"{int(key0[0], 16) ^ int(key1[0], 16):08x}"
        sub = f"{int(g, 16) ^ 0x01000000:08x}"
        self.header("Key expansion", "Round key 1 is built from round key 0, one 4-byte word at a time")

        width = 2.25
        xs = [-3.05 + i * (width + 0.3) for i in range(4)]
        y0, y1 = 1.05, -0.05
        top = [chip(key0[i], STEP_FILL, STEP_STROKE, RIGHT * xs[i] + UP * y0, width, 22) for i in range(4)]
        bottom = [chip(key1[i], COLS[2][0], COLS[2][1], RIGHT * xs[i] + UP * y1, width, 22) for i in range(4)]
        empty = VGroup(*(box(width, CELL, SLOT_FILL, SLOT_STROKE).move_to(b) for b in bottom))
        names = VGroup(
            *(sans(f"w{i}", 16, FAINT).next_to(top[i], UP, buff=0.2) for i in range(4)),
            *(sans(f"w{i + 4}", 16, FAINT).next_to(empty[i], DOWN, buff=0.2) for i in range(4)),
        )
        rows = VGroup(
            sans("round key 0", 19, MUTED).move_to(RIGHT * (xs[0] - 2.35) + UP * y0),
            sans("round key 1", 19, MUTED).move_to(RIGHT * (xs[0] - 2.35) + UP * y1),
        )
        self.add(*top, empty, names, rows)

        # The g function: RotWord, SubWord and the round constant, laid out as a pipeline.
        gy = -1.75
        gx = [-5.7, -1.9, 1.9, 5.7]
        stages = [
            chip(key0[3], STEP_FILL, STEP_STROKE, RIGHT * gx[0] + UP * gy, 2.0, 21),
            chip(rot, SLOT_FILL, SLOT_STROKE, RIGHT * gx[1] + UP * gy, 2.0, 21),
            chip(sub, SLOT_FILL, SLOT_STROKE, RIGHT * gx[2] + UP * gy, 2.0, 21),
            chip(g, HI_FILL, HI_STROKE, RIGHT * gx[3] + UP * gy, 2.0, 21),
        ]
        steps = ("RotWord", "SubWord", "⊕ Rcon")
        pipes = VGroup(
            *(
                Arrow(stages[i].get_right(), stages[i + 1].get_left(), buff=0.1, color=FAINT, stroke_width=3)
                for i in range(3)
            )
        )
        pipe_labels = VGroup(
            *(sans(steps[i], 16, MUTED).next_to(pipes[i], UP, buff=0.08) for i in range(3)),
            mono("01000000", 15, FAINT).next_to(pipes[2], DOWN, buff=0.08),
        )
        g_title = sans("g(w3)", 17, HI_STROKE, "SEMIBOLD").next_to(stages[3], DOWN, buff=0.12)

        self.wait(0.8)
        ring = highlight(top[3])
        self.play(FadeIn(ring), flow(top[3], stages[0]), run_time=0.8)
        for i in range(3):
            self.play(
                FadeIn(pipes[i]),
                FadeIn(pipe_labels[i]),
                *([FadeIn(pipe_labels[3])] if i == 2 else []),
                flow(stages[i], stages[i + 1]),
                *([FadeIn(g_title)] if i == 2 else []),
                run_time=0.75,
            )
        self.wait(0.3)

        def equation(text: str) -> Text:
            return self.caption(text, size=22, font=MONO)

        line = equation(f"w4 = w0 ⊕ g(w3) = {key0[0]} ⊕ {g} = {key1[0]}")
        new_ring = VGroup(highlight(top[0]), highlight(stages[3]))
        self.play(FadeOut(ring), FadeIn(new_ring), FadeIn(line, shift=UP * 0.1), run_time=0.5)
        ring = new_ring
        self.play(flow([top[0], stages[3]], bottom[0]), run_time=0.9)
        self.wait(0.9)

        for i in range(1, 4):
            new_line = equation(f"w{i + 4} = w{i} ⊕ w{i + 3} = {key0[i]} ⊕ {key1[i - 1]} = {key1[i]}")
            new_ring = VGroup(highlight(top[i]), highlight(bottom[i - 1]))
            self.play(FadeOut(ring), FadeIn(new_ring), *self.swap_caption(line, new_line), run_time=0.45)
            ring = new_ring
            self.play(flow([top[i], bottom[i - 1]], bottom[i]), run_time=0.8)
            self.wait(0.7)
            line = new_line

        self.play(FadeOut(ring), run_time=0.3)
        self.loop_back([*bottom, *stages, pipes, pipe_labels, g_title, line], hold=2.2)
