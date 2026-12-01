"""Command line interface.

``pkt-alz analyze <file> [--json out.json] [--md out.md] [--top N]`` prints / writes a report;
``pkt-alz`` (no arguments) or ``pkt-alz tui [file]`` starts the Pkt-Alyzr full-screen interface.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .reader import InputError

PROG = "pkt-alz"


def _write(path: str, text: str) -> None:
    try:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text, encoding="utf-8")
    except OSError as e:
        raise InputError(f"Cannot write output file {path}: {e.strerror}", 6) from None


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=PROG, description="Packet capture analyzer with ICS/OT protocol awareness.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command")
    a = sub.add_parser("analyze", help="analyse a capture file and print a summary")
    a.add_argument("file", help="input .pcap / .pcapng file")
    a.add_argument("--json", metavar="OUT", help="write the full report as JSON")
    a.add_argument("--md", metavar="OUT", help="write the report as Markdown")
    a.add_argument("--top", type=int, default=10, metavar="N", help="rows per table in terminal output (default 10)")
    a.add_argument("--all-flows", action="store_true",
                   help="include every flow and flow group in JSON/Markdown (default: top 2000 flows / 5000 groups)")
    a.add_argument("--quiet", "-q", action="store_true", help="do not print the terminal summary")
    t = sub.add_parser("tui", help="start the Pkt-Alyzr full-screen interface (also the default without arguments)")
    t.add_argument("file", nargs="?", help="capture file to analyse immediately")
    return p


def _run_tui(path: str | None) -> int:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("error: the TUI needs an interactive terminal; use 'pkt-alz analyze <file>' instead",
              file=sys.stderr)
        return 2
    from .tui import run_tui

    return run_tui(path)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command is None:
        return _run_tui(None)
    if args.command == "tui":
        return _run_tui(args.file)
    if args.top < 1:
        print("error: --top must be >= 1", file=sys.stderr)
        return 2
    try:
        from .analyzer import analyze_file
        from .render import render_json, render_markdown, render_text
        from .report import build_report

        an = analyze_file(args.file)
        report = build_report(an, None, None) if args.all_flows else build_report(an)
        if not args.quiet:
            print(render_text(report, args.top))
        if args.json:
            _write(args.json, render_json(report))
            print(f"JSON report written to {args.json}", file=sys.stderr)
        if args.md:
            _write(args.md, render_markdown(report))
            print(f"Markdown report written to {args.md}", file=sys.stderr)
        return 0
    except InputError as e:
        print(f"error: {e}", file=sys.stderr)
        return e.exit_code
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except Exception as e:  # never show a stack trace to the user
        print(f"error: unexpected failure while analysing the capture ({type(e).__name__}: {e}). "
              "The file may be malformed.", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
