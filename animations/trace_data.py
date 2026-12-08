"""Read the course example directly from the C tracing program."""

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KEY = b"Thats my Kung Fu"
PLAINTEXT = b"Two One Nine Two"

State = tuple[tuple[str, ...], ...]


@dataclass(frozen=True)
class Round:
    start: State
    sub: State
    shift: State
    mix: State | None
    key: State
    output: State


@dataclass(frozen=True)
class Trace:
    initial: State
    initial_key: State
    after_initial: State
    rounds: tuple[Round, ...]
    ciphertext: str


def _read_grid(lines: list[str], start: int, columns: int) -> tuple[State, ...]:
    rows = [line.split() for line in lines[start : start + 4]]
    if len(rows) != 4 or any(
        len(row) != 4 * columns or any(re.fullmatch(r"[0-9a-f]{2}", value) is None for value in row) for row in rows
    ):
        raise ValueError("Malformed state grid in aes_trace output")
    return tuple(tuple(tuple(row[column * 4 : column * 4 + 4]) for row in rows) for column in range(columns))


def parse_trace(text: str) -> Trace:
    """Parse the AES-128 trace, rejecting missing or unexpected sections."""
    lines = text.splitlines()

    def find(label: str) -> int:
        try:
            return lines.index(label)
        except ValueError as exc:
            raise ValueError(f"Missing trace section: {label}") from exc

    initial_header = find("Round 0 (initial AddRoundKey)")
    initial, initial_key, after_initial = _read_grid(lines, initial_header + 2, 3)
    intermediate = []
    for number in range(1, 11):
        label = "Round 10 (final round: no MixColumns)" if number == 10 else f"Round {number}"
        header = find(label)
        grids = _read_grid(lines, header + 2, 4 if number == 10 else 5)
        if number == 10:
            start, sub, shift, key = grids
            output_header = header + 7
            if lines[output_header].strip() != "Output":
                raise ValueError("Missing final output grid")
            output = _read_grid(lines, output_header + 1, 1)[0]
            intermediate.append((start, sub, shift, None, key, output))
        else:
            start, sub, shift, mix, key = grids
            intermediate.append((start, sub, shift, mix, key, None))

    rounds = tuple(
        Round(start, sub, shift, mix, key, output or intermediate[index + 1][0])
        for index, (start, sub, shift, mix, key, output) in enumerate(intermediate)
    )
    match = re.search(r"^Ciphertext: ([0-9a-f]{32})$", text, re.MULTILINE)
    if match is None:
        raise ValueError("Missing ciphertext in aes_trace output")
    ciphertext = match.group(1)
    output_bytes = "".join(rounds[-1].output[row][col] for col in range(4) for row in range(4))
    if output_bytes != ciphertext:
        raise ValueError("Ciphertext does not match the final state")
    return Trace(initial, initial_key, after_initial, rounds, ciphertext)


def load_trace() -> Trace:
    executable = ROOT / "build" / "aes_trace"
    result = subprocess.run(
        [str(executable), KEY.hex(), PLAINTEXT.hex()],
        check=True,
        capture_output=True,
        text=True,
    )
    return parse_trace(result.stdout)
