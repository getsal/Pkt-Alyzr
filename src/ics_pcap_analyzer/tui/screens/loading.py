"""Analysis in progress: runs in a worker thread, shows progress, Esc cancels."""

from __future__ import annotations

import os
import threading
import time

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Footer, ProgressBar, Static

from ...analyzer import analyze_file
from ...progress import AnalysisCancelled, Progress, check_cancel
from ...reader import InputError
from ...render import _fmt_bytes
from ...report import build_report
from ..data import build_tables, clean
from ..widgets import LoadingAnimation
from .base import AppHeader, BaseScreen, WidthWarning

STAGES = {
    "starting": "Opening capture",
    "reading": "Reading packets",
    "finalizing": "Resolving flows",
    "report": "Building report (roles, hints)",
    "tables": "Preparing tables",
}


YIELD_EVERY_S = 0.05
YIELD_FOR_S = 0.005


class CooperativeFlag(threading.Event):
    """Cancel flag that also keeps the interface responsive.

    The CPU-bound analysis thread polls ``is_set()`` constantly.  Without an explicit pause the UI
    thread is starved of the GIL (stalls of about 2 s were measured), so the worker sleeps briefly
    at regular intervals from inside that poll.
    """

    def __init__(self) -> None:
        super().__init__()
        self.worker_thread: int | None = None
        self._last_yield = 0.0

    def is_set(self) -> bool:
        if threading.get_ident() == self.worker_thread:
            now = time.monotonic()
            if now - self._last_yield >= YIELD_EVERY_S:
                time.sleep(YIELD_FOR_S)
                self._last_yield = time.monotonic()
        return super().is_set()


class LoadingScreen(BaseScreen):
    BINDINGS = [("escape", "cancel", "Cancel analysis")]

    def __init__(self, path: str) -> None:
        super().__init__()
        self.path = path
        self.cancel_flag = CooperativeFlag()
        self.progress: Progress | None = None  # written by the worker thread, read by the UI timer
        self.stage = "starting"
        self.started = time.monotonic()

    def compose(self) -> ComposeResult:
        yield AppHeader()
        yield WidthWarning(id="width-warning")
        with Vertical(id="loading-box"):
            name = clean(os.path.basename(self.path))
            yield Static(Text(f"Analysing {name}", style="bold", no_wrap=True, overflow="ellipsis"),
                         id="loading-file")
            yield Static("", id="loading-stage")
            yield ProgressBar(total=100, show_eta=False, id="loading-bar")
            yield Static("", id="loading-stats")
        with Horizontal(id="animation-row"):  # full width: scrolling art crosses the whole screen
            yield LoadingAnimation(self.app.assets_dir, id="animation")
        yield Footer()

    def on_mount(self) -> None:
        self.update_progress()
        self.set_interval(0.1, self.update_progress)
        self.run_worker(self.job, thread=True, exit_on_error=False)

    def on_unmount(self) -> None:
        self.cancel_flag.set()  # leaving this screen (or quitting) always stops the worker

    def update_progress(self) -> None:
        p = self.progress
        stage = p.stage if p and self.stage == "starting" else self.stage
        self.query_one("#loading-stage", Static).update(Text(STAGES[stage] + " ..."))
        elapsed = time.monotonic() - self.started
        stats = Text(f"Packets: {p.packets if p else 0:,}   Packet bytes: {_fmt_bytes(p.bytes if p else 0)}   "
                     f"Elapsed: {elapsed:.1f} s")
        if p and p.file_size:
            stats.append(f"\nFile read: {_fmt_bytes(p.file_pos)} of {_fmt_bytes(p.file_size)}")
            self.query_one(ProgressBar).update(progress=100 * p.file_pos / p.file_size)
        self.query_one("#loading-stats", Static).update(stats)

    def action_cancel(self) -> None:
        self.cancel_flag.set()
        self.app.analysis_cancelled(self)

    # ------------------------------------------------------------ worker thread
    def on_progress(self, progress: Progress) -> None:
        self.progress = progress
        if progress.stage != "reading":
            self.stage = progress.stage

    def job(self) -> None:
        report = tables = None
        error = ""
        self.cancel_flag.worker_thread = threading.get_ident()
        try:
            analysis = analyze_file(self.path, progress=self.on_progress, cancel=self.cancel_flag)
            self.stage = "report"
            report = build_report(analysis, cancel=self.cancel_flag)
            del analysis  # free the (possibly very large) aggregation here, not on the UI thread
            self.stage = "tables"
            tables = build_tables(report)
            check_cancel(self.cancel_flag)
        except AnalysisCancelled:
            return
        except InputError as e:
            error = str(e)
        except MemoryError:
            error = "Not enough memory to analyse this capture."
        except Exception as e:  # never show a stack trace to the user
            error = f"Unexpected failure while analysing the capture ({type(e).__name__}: {e})."
        self.cancel_flag.worker_thread = None
        if not self.cancel_flag.is_set():
            self.app.call_from_thread(self.app.analysis_finished, self, report, tables, error)
