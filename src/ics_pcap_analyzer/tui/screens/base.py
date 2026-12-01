"""Common screen behaviour: warn when the terminal is too narrow."""

from __future__ import annotations

from rich.text import Text
from textual.screen import Screen
from textual.widgets import Static

from ..assets import APP_NAME

MIN_WIDTH = 100


class WidthWarning(Static):
    def on_mount(self) -> None:
        self.refresh_warning()

    def refresh_warning(self) -> None:
        width = self.app.size.width
        self.display = width < MIN_WIDTH
        if self.display:
            self.update(Text(f"⚠ Terminal is {width} columns wide; widen it to at least {MIN_WIDTH}.",
                             no_wrap=True, overflow="ellipsis"))


class AppHeader(Static):
    def __init__(self) -> None:
        super().__init__(Text(APP_NAME, style="bold"), id="app-header")


class BaseScreen(Screen):
    def on_resize(self) -> None:
        for w in self.query(WidthWarning):
            w.refresh_warning()
