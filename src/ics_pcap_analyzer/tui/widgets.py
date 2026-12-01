"""Small widgets: ASCII title and loading animation."""

from __future__ import annotations

from pathlib import Path

from rich.text import Text
from textual.widgets import Static

from .assets import (COMPACT_TITLE, MAX_FPS, TITLE_BODY, load_animation, load_title, load_title_colors,
                     scroll_window)
from .effects import EFFECTS

# rows the start screen needs below the title (pickers, input, footer)
ROWS_BELOW_TITLE = 16


def _block(lines) -> Text:
    return Text("\n".join(lines), no_wrap=True, overflow="crop")


def _title(lines, body: str, frame: str) -> Text:
    """Colour the art one character at a time: the letters (#) bright, everything else dark.

    The text is built with ``Text.append``, so ``{}`` or ``[]`` are never parsed as markup.
    """
    text = Text(no_wrap=True, overflow="crop")
    for y, line in enumerate(lines):
        if y:
            text.append("\n")
        for ch in line:
            text.append(ch, style=body if ch == TITLE_BODY else frame)
    return text


class TitleArt(Static):
    """Shows ``title.txt``; falls back to a one-line title if the art does not fit the terminal."""

    def __init__(self, assets_dir: Path, **kwargs) -> None:
        super().__init__(markup=False, **kwargs)  # art is literal text: {} : [] are not markup
        self.art = load_title(assets_dir)
        self.art_colors = load_title_colors(assets_dir)
        self.compact = False

    def on_mount(self) -> None:
        self.fit()

    def on_resize(self) -> None:
        self.fit()

    def fit(self) -> None:
        size = self.app.size
        self.compact = self.art.width > size.width - 2 or self.art.height > size.height - ROWS_BELOW_TITLE
        if self.compact:
            self.styles.width = "100%"
            self.styles.height = 1
            self.update(Text(COMPACT_TITLE, justify="center", style="bold", no_wrap=True, overflow="crop"))
        else:
            self.styles.width = self.art.width  # the block is centred, lines keep their alignment
            self.styles.height = self.art.height
            self.update(_title(self.art.lines, *self.art_colors))


class LoadingAnimation(Static):
    """Waiting animation, chosen by ``loading.toml``:

    * an effect (robot, barcode, balloon, train; possibly picked at random), see effects.py;
    * frames: plays ``loading/frame_*.txt``; art wider than the terminal is cropped on the right;
    * scroll: one picture crosses the whole widget; only the visible part is drawn.
    """

    def __init__(self, assets_dir: Path, **kwargs) -> None:
        super().__init__(markup=False, **kwargs)
        self.animation = load_animation(assets_dir)
        self.index = 0  # frames mode: current frame
        self.step = 0  # scroll mode and effects: ticks since the start
        self.scrolling = self.animation.mode == "scroll"
        effect = EFFECTS.get(self.animation.mode)
        self.effect = effect(self.animation.frames[0].lines) if effect else None
        self.rate = min(self.animation.speed, MAX_FPS) if self.scrolling else self.animation.fps

    @property
    def full_width(self) -> bool:
        """Pictures that travel across the screen use the whole row."""
        return self.scrolling or self.animation.mode == "train"

    def on_mount(self) -> None:
        self.styles.height = self.effect.height if self.effect else self.animation.height
        self.fit()
        self._show()
        if self.scrolling or self.effect or len(self.animation.frames) > 1:
            self.timer = self.set_interval(1 / self.rate, self.tick)

    def on_resize(self) -> None:
        self.fit()
        self._show()

    def fit(self) -> None:
        if self.full_width:
            self.styles.width = "100%"
        else:  # one common block width for all frames, so the picture does not jitter
            self.styles.width = max(1, min(self.animation.width, self.app.size.width - 2))

    @property
    def view_width(self) -> int:
        return self.size.width or self.app.size.width

    @property
    def position(self) -> int:
        """Scroll mode: column of the picture's left edge relative to the widget's left edge."""
        picture, width = self.animation.width, self.view_width
        travel = width + picture  # from just outside one edge to just outside the other
        moved = int(self.step * self.animation.speed / self.rate)
        moved = moved % travel if self.animation.loop else min(moved, travel)
        return width - moved if self.animation.direction == "left" else moved - picture

    def tick(self) -> None:
        if self.effect:
            self.step += 1
        elif self.scrolling:
            self.step += 1
            if not self.animation.loop and self.step * self.animation.speed / self.rate >= (
                    self.view_width + self.animation.width):
                self.timer.stop()
        elif self.index + 1 < len(self.animation.frames):
            self.index += 1
        elif self.animation.loop:
            self.index = 0
        else:
            self.timer.stop()
            return
        self._show()

    def _show(self) -> None:
        if self.effect:
            lines = self.effect.frame(self.step, self.view_width)
        elif self.scrolling:
            lines = scroll_window(self.animation.frames[0], self.position, self.view_width)
        else:
            lines = self.animation.frames[self.index].lines
        self.update(_block(lines))
