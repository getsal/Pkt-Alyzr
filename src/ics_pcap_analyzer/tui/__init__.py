"""Pkt-Alyzr: the full-screen Textual interface."""

from __future__ import annotations


def run_tui(path: str | None = None) -> int:
    from .app import IcsPcapApp

    app = IcsPcapApp(initial_file=path)
    app.run()
    return app.return_code or 0
