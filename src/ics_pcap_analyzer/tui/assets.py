"""Load the replaceable ASCII art from ``assets/`` (format: docs/tui_assets.md).

Nothing about the art is hard-coded: files are read every time a screen is built.
Missing or broken files fall back to plain text instead of crashing.
"""

from __future__ import annotations

import random
import tomllib
from dataclasses import dataclass
from pathlib import Path

from rich.cells import cell_len
from rich.errors import StyleSyntaxError
from rich.style import Style

from .effects import EFFECTS

ASSETS_DIR = Path(__file__).parent / "assets"
APP_NAME = "Pkt-Alyzr"
COMPACT_TITLE = APP_NAME
DEFAULT_FPS = 6.0
MIN_FPS, MAX_FPS = 0.5, 30.0
DEFAULT_SPEED = 24.0  # columns per second
MIN_SPEED, MAX_SPEED = 1.0, 200.0
DEFAULT_SCROLL_FILE = "train.txt"
DEFAULT_EFFECT_FPS = {"robot": 6.0, "barcode": 10.0, "balloon": 8.0, "train": 12.0}
DEFAULT_EFFECT_FILES = {"robot": "robot.txt", "barcode": "barcode.txt", "balloon": "balloon.txt",
                        "train": "train_small.txt"}
TITLE_BODY = "#"  # the characters that form the letters of the title
DEFAULT_TITLE_COLORS = ("bold bright_cyan", "grey37")  # letters, everything else


@dataclass(frozen=True)
class Art:
    lines: tuple[str, ...]

    @property
    def width(self) -> int:
        return max((cell_len(x) for x in self.lines), default=0)

    @property
    def height(self) -> int:
        return len(self.lines)


@dataclass(frozen=True)
class Animation:
    """``mode`` "frames" plays ``frames``; "scroll" moves the single picture ``frames[0]``;
    an effect name ("robot", ...) animates ``frames[0]`` (see effects.py)."""

    frames: tuple[Art, ...]
    fps: float = DEFAULT_FPS
    loop: bool = True
    mode: str = "frames"
    direction: str = "left"
    speed: float = DEFAULT_SPEED  # scroll mode: columns per second

    @property
    def width(self) -> int:
        return max((f.width for f in self.frames), default=0)

    @property
    def height(self) -> int:
        return max((f.height for f in self.frames), default=0)


def _cells(line: str, width: int) -> list[str]:
    """One entry per terminal column (a wide character is followed by ""), padded to ``width``."""
    out: list[str] = []
    for ch in line:
        size = cell_len(ch)
        if size == 0 and out:
            out[-1] += ch
        else:
            out.append(ch)
            out.extend([""] * (size - 1))
    return out + [" "] * (width - len(out))


def scroll_window(art: Art, x: int, width: int) -> list[str]:
    """The ``width`` columns visible when the picture's left edge is at column ``x`` (may be negative).

    Every line is first padded to the picture's width, so lines of different length move together.
    """
    result = []
    for line in art.lines:
        cells = _cells(line, art.width)
        row = [cells[i - x] if 0 <= i - x < len(cells) else " " for i in range(width)]
        if row and row[0] == "":  # right half of a wide character cut at the left edge
            row[0] = " "
        if row and cell_len(row[-1]) == 2:  # left half cut at the right edge
            row[-1] = " "
        result.append("".join(row))
    return result


def read_art(path: Path) -> Art | None:
    """Read one art file: UTF-8 (BOM allowed), tabs expanded, control characters removed."""
    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None
    lines = ["".join(c for c in line.expandtabs(8) if c.isprintable()).rstrip() for line in text.splitlines()]
    while lines and not lines[-1]:
        lines.pop()
    return Art(tuple(lines)) if lines else None


def load_title(directory: Path = ASSETS_DIR) -> Art:
    return read_art(directory / "title.txt") or Art((COMPACT_TITLE,))


def load_title_colors(directory: Path = ASSETS_DIR) -> tuple[str, str]:
    """(letters, frame) styles from ``title.toml``; invalid entries keep the default."""
    try:
        cfg = tomllib.loads((directory / "title.toml").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        cfg = {}
    styles = []
    for key, default in zip(("text", "frame"), DEFAULT_TITLE_COLORS):
        value = cfg.get(key)
        try:
            Style.parse(value if isinstance(value, str) else default)
        except StyleSyntaxError:
            value = default
        styles.append(value if isinstance(value, str) else default)
    return styles[0], styles[1]


def _number(value, default: float, low: float, high: float) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float) or not value > 0:
        value = default
    return min(max(float(value), low), high)


def _load_effect(directory: Path, name: str, cfg: dict) -> Animation | None:
    section = cfg.get(name)
    section = section if isinstance(section, dict) else {}
    file = section.get("file", DEFAULT_EFFECT_FILES[name])
    picture = read_art(directory / "loading" / Path(file).name) if isinstance(file, str) and file else None
    if not picture:
        return None
    fps = _number(section.get("fps"), DEFAULT_EFFECT_FPS[name], MIN_FPS, MAX_FPS)
    return Animation((picture,), fps, mode=name)


def load_animation(directory: Path = ASSETS_DIR, rng: random.Random | None = None) -> Animation:
    try:
        cfg = tomllib.loads((directory / "loading.toml").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        cfg = {}
    loop = cfg.get("loop", True)
    loop = loop if isinstance(loop, bool) else True
    fps = _number(cfg.get("fps"), DEFAULT_FPS, MIN_FPS, MAX_FPS)
    mode = cfg.get("mode")
    if mode == "random":
        wanted = cfg.get("candidates", list(EFFECTS))
        wanted = wanted if isinstance(wanted, list) else list(EFFECTS)
        found = [a for n in wanted if isinstance(n, str) and n in EFFECTS
                 if (a := _load_effect(directory, n, cfg))]
        if found:
            return (rng or random).choice(found)
    elif isinstance(mode, str) and mode in EFFECTS:
        if effect := _load_effect(directory, mode, cfg):
            return effect
    if mode == "scroll":
        name = cfg.get("file", DEFAULT_SCROLL_FILE)
        picture = read_art(directory / "loading" / Path(name).name) if isinstance(name, str) and name else None
        if picture:  # otherwise fall back to the frame files
            direction = "right" if cfg.get("direction") == "right" else "left"
            speed = _number(cfg.get("speed"), DEFAULT_SPEED, MIN_SPEED, MAX_SPEED)
            return Animation((picture,), fps, loop, "scroll", direction, speed)
    frames = tuple(a for p in sorted((directory / "loading").glob("frame_*.txt")) if (a := read_art(p)))
    return Animation(frames or (Art(("Analysing ...",)),), fps, loop)
