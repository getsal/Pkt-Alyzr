"""Modal dialogs: help and export."""

from __future__ import annotations

import os
from pathlib import Path

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Static

HELP = """\
Pkt-Alyzr

Keys
  o            open another file (start screen: jump to the path box)
  e            export the report as JSON / Markdown (results)
  Tab / S-Tab  next / previous tab (results)
  1 - 6        Summary, Devices, Flows, Protocols, Matrix, Suspicious
  arrows       move in tables and trees
  /            filter the current table (Enter: back, Esc: clear)
  s            sort by the next column      r  reverse the sort
  click header sort by that column
  d            move focus between table and detail pane
  Esc          cancel a running analysis / close a dialog
  ?            this help                    q  quit

What the colours mean
  [O] observed   read directly from packets
  [D] derived    aggregated or looked up from observed values
  [I] ≈ inference  a rule-based guess; check its confidence and evidence

Short table headers and values
  L4 transport   Proto protocol   Pkts packets   Tx / Rx sent / received
  St  ok = payload-confirmed   port? = port only (unconfirmed)
      ? = unidentified         X? in a Proto list = X suspected from the port
  Sig = packets matching the payload signature   Conf = confidence
  Kind (summary)  O observed, D derived, I inference

Large captures: each table shows at most 500 rows of the current filter and
sort. Export writes the same report as 'pkt-alz analyze --json/--md'.
"""


class HelpScreen(ModalScreen[None]):
    BINDINGS = [("escape", "close", "Close"), ("question_mark", "close", "Close")]

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="dialog"):
            yield Static(Text(HELP))
            yield Label("Esc or ? to close")

    def action_close(self) -> None:
        self.dismiss(None)


class ExportScreen(ModalScreen[tuple[str, str] | None]):
    """Ask where to save. Returns (json_path, markdown_path); an empty string means 'skip'."""

    BINDINGS = [("escape", "close", "Cancel")]

    def __init__(self, capture_path: str) -> None:
        super().__init__()
        self.capture_path = capture_path
        self.confirmed: tuple[str, str] | None = None

    def compose(self) -> ComposeResult:
        stem = Path(self.capture_path).stem
        with Vertical(id="dialog"):
            yield Label("Export report (leave a box empty to skip that format)")
            yield Label("JSON file")
            yield Input(os.path.join(os.getcwd(), f"{stem}.json"), id="export-json")
            yield Label("Markdown file")
            yield Input(os.path.join(os.getcwd(), f"{stem}.md"), id="export-md")
            yield Static("", id="export-error")
            with Horizontal(id="buttons"):
                yield Button("Export", variant="primary", id="export-ok")
                yield Button("Cancel", id="export-cancel")

    def error(self, message: str) -> None:
        self.query_one("#export-error", Static).update(Text(message, style="bold red"))

    def submit(self) -> None:
        paths = []
        for box in ("#export-json", "#export-md"):
            value = self.query_one(box, Input).value.strip()
            paths.append(os.path.abspath(os.path.expanduser(value)) if value else "")
        wanted = [p for p in paths if p]
        if not wanted:
            return self.error("Enter at least one file name.")
        if len(wanted) == 2 and wanted[0] == wanted[1]:
            return self.error("JSON and Markdown need different file names.")
        for p in wanted:
            if os.path.isdir(p):
                return self.error(f"That is a directory: {p}")
            if os.path.exists(p) and os.path.exists(self.capture_path) and os.path.samefile(p, self.capture_path):
                return self.error("Refusing to overwrite the capture file.")
        existing = [os.path.basename(p) for p in wanted if os.path.exists(p)]
        if existing and self.confirmed != tuple(paths):
            self.confirmed = tuple(paths)
            return self.error(f"Already exists: {', '.join(existing)}. Press Export again to overwrite.")
        self.dismiss((paths[0], paths[1]))

    def on_input_submitted(self) -> None:
        self.submit()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "export-ok":
            self.submit()
        else:
            self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)
