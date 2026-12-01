"""Pkt-Alyzr: packet capture analyzer with ICS/OT protocol awareness."""

__version__ = "0.1.0"


def main() -> None:
    import sys

    from .cli import main as _main

    sys.exit(_main())
