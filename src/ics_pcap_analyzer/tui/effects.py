"""The four procedural loading animations. Pure text in, text out (no widgets).

Each effect takes one picture from ``assets/loading/`` and returns the lines for a given tick.
The picture can be edited freely as long as it keeps the layout described in docs/tui_assets.md.
"""

from __future__ import annotations

import random
import re

from rich.cells import cell_len

ROBOT_SLOT = 7  # columns per robot
ROBOT_FACES = ("[o.o]", "[O_O]", "[^_^]", "[o_o]")
ROBOT_WAVE = (0, 0, 0, 0, 1, 2, 2, 1)  # crouch depth (rows) over time
BARCODE_CHARS = "\u2503\u2502\u2551 "  # heavy, light and double vertical bar, space
BARCODE_CHURN = 0.3  # share of bar columns replaced on every tick
LETTER_DRIFT = 2  # a barcode letter stays within this many columns of its home position
BALLOON_SLOT = 6  # columns per balloon
BALLOON_HOLD = 10  # ticks the complete picture is shown before the first balloon leaves
BALLOON_STAGGER = 2  # ticks between two departures
BALLOON_PAUSE = 5  # empty ticks before the next round
TRAIN_SPEED = 2  # columns per tick
SMOKE_ROWS = 3  # extra rows above the picture
SMOKE_PERIOD = 3  # ticks between two puffs
SMOKE_RISE = 3  # ticks a puff needs to climb one row
SMOKE_DRIFT = 0.5  # columns per tick the puff drifts to the right
SMOKE_CHARS = ("o", "o", "\u00b0", ".")  # young to old


class Effect:
    """Base class: ``frame(tick, width)`` returns exactly ``height`` lines."""

    def __init__(self, lines: tuple[str, ...], rng: random.Random | None = None) -> None:
        self.width = max((cell_len(x) for x in lines), default=0)
        self.art = [x.ljust(self.width) for x in lines]
        self.height = len(self.art)
        self.rng = rng or random.Random()

    def frame(self, tick: int, width: int) -> list[str]:  # pragma: no cover - overridden
        raise NotImplementedError


class RobotWave(Effect):
    """Rows: antenna, face, body, legs, feet. Crouching removes the legs, then also the antenna."""

    def frame(self, tick: int, width: int) -> list[str]:
        slots = (self.width + ROBOT_SLOT - 1) // ROBOT_SLOT
        columns = []
        for i in range(slots):
            part = [row[i * ROBOT_SLOT:(i + 1) * ROBOT_SLOT].ljust(ROBOT_SLOT) for row in self.art]
            if self.height >= 5:
                depth = ROBOT_WAVE[(tick - i) % len(ROBOT_WAVE)]
                face = ROBOT_FACES[(i + (tick + 2 * i) // 5) % len(ROBOT_FACES)]
                part[1] = re.sub(r"\[...\]", lambda _m: face, part[1], count=1)
                antenna, head, body, legs, feet = part[:5]
                blank = " " * ROBOT_SLOT
                upper = [[antenna, head, body, legs], [blank, antenna, head, body], [blank, blank, head, body]]
                part = [*upper[depth], feet, *part[5:]]
            columns.append(part)
        return ["".join(c[y] for c in columns) for y in range(self.height)]


class Barcode(Effect):
    """All rows but the last show the same flickering bars; the letters of the last row wander."""

    def __init__(self, lines: tuple[str, ...], rng: random.Random | None = None) -> None:
        super().__init__(lines, rng)
        self.bars = list(self.art[0]) if self.art else []
        last = self.art[-1] if self.art else ""
        self.letters = [(x, ch) for x, ch in enumerate(last) if ch != " " and ch not in BARCODE_CHARS]
        self.offsets = [0] * len(self.letters)
        self.tick_done = 0

    def advance(self) -> None:
        for x in range(len(self.bars)):
            if self.rng.random() < BARCODE_CHURN:
                self.bars[x] = self.rng.choice(BARCODE_CHARS)
        for i, (home, _ch) in enumerate(self.letters):
            offset = self.offsets[i] + self.rng.choice((-1, 0, 0, 1))
            offset = max(-LETTER_DRIFT, min(LETTER_DRIFT, offset))
            x = home + offset
            left = self.letters[i - 1][0] + self.offsets[i - 1] if i else -1
            right = self.letters[i + 1][0] + self.offsets[i + 1] if i + 1 < len(self.letters) else self.width
            if left < x < right:  # letters keep their order, so the word stays readable
                self.offsets[i] = offset

    def frame(self, tick: int, width: int) -> list[str]:
        while self.tick_done < tick:  # redrawing the same tick (resize) changes nothing
            self.advance()
            self.tick_done += 1
        if not self.art:
            return []
        text = list(self.art[-1])
        for x, _ch in self.letters:
            text[x] = " "
        for (home, ch), offset in zip(self.letters, self.offsets):
            text[home + offset] = ch
        for x, ch in enumerate(text):  # the bars at both ends of the caption flicker too
            if ch in BARCODE_CHARS and ch != " ":
                text[x] = self.bars[x] if self.bars[x] != " " else ch
        return ["".join(self.bars)] * (self.height - 1) + ["".join(text)]


class Balloons(Effect):
    """All balloons rise together, then leave upwards one by one starting at the right; repeat."""

    @property
    def count(self) -> int:
        return (self.width + BALLOON_SLOT - 1) // BALLOON_SLOT

    @property
    def period(self) -> int:
        return self.height + BALLOON_HOLD + (self.count - 1) * BALLOON_STAGGER + self.height + BALLOON_PAUSE

    def offset(self, balloon: int, t: int) -> int:
        """Rows the balloon is below (positive) or above (negative) its place at time ``t`` of a round."""
        if t < self.height:
            return self.height - 1 - t
        start = self.height + BALLOON_HOLD + (self.count - 1 - balloon) * BALLOON_STAGGER
        return -min(max(0, t - start), self.height)

    def frame(self, tick: int, width: int) -> list[str]:
        t = tick % self.period
        offsets = [self.offset(i, t) for i in range(self.count)]
        lines = []
        for y in range(self.height):
            row = ""
            for i, off in enumerate(offsets):
                source = y - off
                part = self.art[source][i * BALLOON_SLOT:(i + 1) * BALLOON_SLOT] if 0 <= source < self.height else ""
                row += part.ljust(BALLOON_SLOT)
            lines.append(row[:self.width])
        return lines


class SmokeTrain(Effect):
    """The train crosses from right to left. The first art row only marks the chimney (``o``);
    it is replaced by puffs that climb from there and drift away."""

    def __init__(self, lines: tuple[str, ...], rng: random.Random | None = None) -> None:
        super().__init__(lines, rng)
        marker = self.art[0] if self.art else ""
        self.chimney = max(marker.find("o"), 0)
        self.body = self.art[1:]
        self.height = SMOKE_ROWS + len(self.art)

    def position(self, tick: int, width: int) -> int:
        """Column of the train's left edge (``width`` = just outside the right edge)."""
        return width - (tick * TRAIN_SPEED) % (width + self.width)

    def frame(self, tick: int, width: int) -> list[str]:
        sky = SMOKE_ROWS + 1
        canvas = [[" "] * width for _ in range(sky)]
        life = sky * SMOKE_RISE
        newest = tick - tick % SMOKE_PERIOD
        for born in range(newest, max(-1, tick - life), -SMOKE_PERIOD):
            age = tick - born
            source = self.position(born, width) + self.chimney
            x = source + int(age * SMOKE_DRIFT)
            y = sky - 1 - age // SMOKE_RISE
            if 0 <= source < width and 0 <= x < width:
                canvas[y][x] = SMOKE_CHARS[age * len(SMOKE_CHARS) // life]
        left = self.position(tick, width)
        train = ["".join(row[i - left] if 0 <= i - left < len(row) else " " for i in range(width))
                 for row in self.body]
        return ["".join(row) for row in canvas] + train


EFFECTS: dict[str, type[Effect]] = {"robot": RobotWave, "barcode": Barcode, "balloon": Balloons,
                                    "train": SmokeTrain}
