"""Start screen: title art and three ways to choose a capture."""

from __future__ import annotations

import os
import shlex
from collections.abc import Iterable
from pathlib import Path

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import DirectoryTree, Footer, Input, Label, OptionList, Static
from textual.widgets.option_list import Option

from .. import recent
from ..data import clean
from ..widgets import TitleArt
from .base import AppHeader, BaseScreen, WidthWarning

CAPTURE_SUFFIXES = {".pcap", ".pcapng", ".cap"}


class CaptureTree(DirectoryTree):
    """Directories plus capture files only (hidden entries are left out)."""

    def filter_paths(self, paths: Iterable[Path]) -> Iterable[Path]:
        def wanted(p: Path) -> bool:
            if p.name.startswith("."):
                return False
            try:
                return p.is_dir() or p.suffix.lower() in CAPTURE_SUFFIXES
            except OSError:
                return False

        return [p for p in paths if wanted(p)]


def parse_path(typed: str) -> str:
    """Accept pasted / drag-and-dropped paths: quotes, backslash-escaped spaces and ``~``."""
    s = typed.strip()
    if not s:
        return ""
    if os.path.exists(os.path.expanduser(s)):
        return os.path.expanduser(s)
    try:
        parts = shlex.split(s)
    except ValueError:
        parts = []
    if len(parts) == 1:
        s = parts[0]
    return os.path.expanduser(s)


class StartScreen(BaseScreen):
    BINDINGS = [("escape", "focus_tree", "File tree")]

    def compose(self) -> ComposeResult:
        yield AppHeader()
        yield WidthWarning(id="width-warning")
        with Horizontal(id="title-row"):
            yield TitleArt(self.app.assets_dir, id="title")
        with Horizontal(id="pickers"):
            with Vertical(id="tree-box"):
                yield Label("Files (.pcap / .pcapng / .cap)")
                yield CaptureTree(self.app.browse_root, id="tree")
            with Vertical(id="recent-box"):
                yield Label("Recent files")
                yield OptionList(id="recent")
        yield Input(placeholder="Path to a capture file (or a directory to browse), then Enter", id="path")
        yield Static("", id="start-error")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one(CaptureTree).focus()

    def on_screen_resume(self) -> None:
        self.refresh_recent()
        self.on_resize()

    def refresh_recent(self) -> None:
        self.recent_files = recent.load(self.app.recent_path)
        options = self.query_one("#recent", OptionList)
        options.clear_options()
        for path in self.recent_files:
            label = Text(clean(os.path.basename(path)), no_wrap=True, overflow="ellipsis")
            label.append(f"  {clean(os.path.dirname(path))}", style="dim")
            options.add_option(Option(label))
        if not self.recent_files:
            options.add_option(Option(Text("(none yet)", style="dim"), disabled=True))

    def show_error(self, message: str) -> None:
        self.query_one("#start-error", Static).update(Text(clean(message), style="bold red"))

    def open_path(self, path: str) -> None:
        self.show_error("")
        self.app.analyze(path)

    def action_focus_tree(self) -> None:
        self.query_one(CaptureTree).focus()

    def action_focus_path(self) -> None:
        self.query_one("#path", Input).focus()

    def on_directory_tree_file_selected(self, event: DirectoryTree.FileSelected) -> None:
        self.open_path(str(event.path))

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_index < len(self.recent_files):
            self.open_path(self.recent_files[event.option_index])

    def on_input_submitted(self, event: Input.Submitted) -> None:
        path = parse_path(event.value)
        if not path:
            return
        if os.path.isdir(path):
            tree = self.query_one(CaptureTree)
            tree.path = Path(path)
            tree.focus()
            self.show_error("")
            return
        self.open_path(path)
