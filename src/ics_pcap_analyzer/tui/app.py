"""The Textual application: screen flow, global keys and export."""

from __future__ import annotations

from pathlib import Path

from textual.app import App
from textual.binding import Binding
from textual.screen import ModalScreen

from ..cli import _write
from ..reader import InputError, check_input
from ..render import render_json, render_markdown
from . import recent
from .assets import APP_NAME, ASSETS_DIR
from .data import Table, clean
from .screens.dialogs import ExportScreen, HelpScreen
from .screens.loading import LoadingScreen
from .screens.results import ResultScreen
from .screens.start import StartScreen


class IcsPcapApp(App[None]):
    TITLE = APP_NAME
    CSS_PATH = "app.tcss"
    ENABLE_COMMAND_PALETTE = False
    BINDINGS = [
        Binding("o", "open", "Open"),
        Binding("question_mark", "help", "Help", key_display="?"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(self, initial_file: str | None = None, *, recent_path: Path | None = None,
                 assets_dir: Path = ASSETS_DIR, browse_root: Path | None = None) -> None:
        super().__init__()
        self.initial_file = initial_file
        self.recent_path = recent_path or recent.default_path()
        self.assets_dir = assets_dir
        self.browse_root = browse_root or Path.cwd()

    def on_mount(self) -> None:
        self.start_screen = StartScreen()
        self.push_screen(self.start_screen)
        if self.initial_file:
            self.call_after_refresh(self.analyze, self.initial_file)

    # ------------------------------------------------------------ screen flow
    def analyze(self, path: str) -> None:
        try:
            check_input(path)
        except InputError as e:
            self.start_screen.show_error(str(e))
            return
        if self.screen is self.start_screen:  # ignore a second selection while one is starting
            self.push_screen(LoadingScreen(path))

    def _return_to(self, screen) -> None:
        while self.screen is not screen and len(self.screen_stack) > 1:
            self.pop_screen()

    def analysis_cancelled(self, loading: LoadingScreen) -> None:
        if loading in self.screen_stack:
            self._return_to(self.start_screen)
            self.notify("Analysis cancelled.", markup=False)

    def analysis_finished(self, loading: LoadingScreen, report: dict | None, tables: list[Table] | None,
                          error: str) -> None:
        if loading not in self.screen_stack or loading.cancel_flag.is_set():
            return
        if error:
            self._return_to(self.start_screen)
            self.start_screen.show_error(error)
            return
        recent.add(self.recent_path, loading.path)
        self._return_to(loading)  # close a help dialog that may be on top
        self.switch_screen(ResultScreen(report, tables, loading.path))

    # ------------------------------------------------------------ global keys
    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action == "open" and isinstance(self.screen, LoadingScreen | ModalScreen):
            return False
        if action == "help" and isinstance(self.screen, ModalScreen):
            return False
        return True

    def action_open(self) -> None:
        if self.screen is self.start_screen:
            self.start_screen.action_focus_path()
        else:  # back to the picker; the tree keeps the global keys (q, ?) usable
            self._return_to(self.start_screen)
            self.start_screen.action_focus_tree()

    def action_help(self) -> None:
        self.push_screen(HelpScreen())

    async def action_quit(self) -> None:
        for screen in self.screen_stack:
            if isinstance(screen, LoadingScreen):
                screen.cancel_flag.set()
        self.exit()

    # ------------------------------------------------------------ export
    def export_report(self, report: dict, capture_path: str) -> None:
        def save(paths: tuple[str, str] | None) -> None:
            if paths:
                self.run_worker(lambda: self._export(report, *paths), thread=True, group="export",
                                exit_on_error=False)

        self.push_screen(ExportScreen(capture_path), save)

    def _export(self, report: dict, json_path: str, md_path: str) -> None:
        """Runs in a worker thread."""
        for path, renderer, label in ((json_path, render_json, "JSON"), (md_path, render_markdown, "Markdown")):
            if not path:
                continue
            try:
                _write(path, renderer(report))
                message, severity = f"{label} report written to {path}", "information"
            except InputError as e:
                message, severity = str(e), "error"
            except Exception as e:  # never show a stack trace to the user
                message, severity = f"{label} export failed ({type(e).__name__}: {e})", "error"
            self.call_from_thread(self.notify, clean(message), severity=severity, markup=False, timeout=8)
