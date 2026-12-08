"""Palette, fonts and building blocks shared by every animation.

The palette matches docs/images/generate_diagrams.py, so the animations and
the SVG diagrams look like one family.
"""

from manim import (
    DOWN,
    RIGHT,
    UP,
    AnimationGroup,
    FadeIn,
    FadeOut,
    LaggedStart,
    RoundedRectangle,
    SurroundingRectangle,
    Text,
    VGroup,
)
from trace_data import State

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
