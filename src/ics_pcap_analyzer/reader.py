"""PCAP / PCAPNG reading with user-friendly input validation."""

from __future__ import annotations

import logging
import os
from collections.abc import Callable, Iterator
from pathlib import Path

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
logging.getLogger("scapy").setLevel(logging.ERROR)

from scapy.error import Scapy_Exception  # noqa: E402
from scapy.utils import PcapReader  # noqa: E402

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "pcap",
    b"\xa1\xb2\xc3\xd4": "pcap",
    b"\x4d\x3c\xb2\xa1": "pcap (ns)",
    b"\xa1\xb2\x3c\x4d": "pcap (ns)",
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


class InputError(Exception):
    """Problem with the input file. ``exit_code`` is returned by the CLI."""

    def __init__(self, message: str, exit_code: int = 2):
        super().__init__(message)
        self.exit_code = exit_code


def check_input(path: str | os.PathLike) -> str:
    """Validate that *path* is a readable pcap/pcapng file. Returns the format name."""
    p = Path(path)
    if not p.exists():
        raise InputError(f"File not found: {p}", 2)
    if p.is_dir():
        raise InputError(f"Path is a directory, not a capture file: {p}", 2)
    if not os.access(p, os.R_OK):
        raise InputError(f"Permission denied: cannot read {p}", 3)
    try:
        with p.open("rb") as fh:
            magic = fh.read(4)
    except OSError as e:
        raise InputError(f"Cannot open {p}: {e.strerror}", 3) from None
    if len(magic) < 4:
        raise InputError(f"File is empty or too short to be a capture: {p}", 4)
    if magic in PCAP_MAGICS:
        return PCAP_MAGICS[magic]
    if magic == PCAPNG_MAGIC:
        return "pcapng"
    raise InputError(
        f"Not a pcap/pcapng file (unrecognised magic bytes {magic.hex()}): {p}", 4
    )


def iter_packets(path: str | os.PathLike, warnings: list[str],
                 on_open: Callable[[Callable[[], int]], None] | None = None) -> Iterator:
    """Yield scapy packets. Stops (with a warning) on a corrupt/truncated record.

    ``on_open``, if given, receives a function returning the current read position in the file.
    """
    try:
        reader = PcapReader(str(path))
    except (Scapy_Exception, OSError, ValueError, EOFError) as e:
        raise InputError(f"Corrupted or unsupported capture file header: {e}", 5) from None
    if on_open is not None:
        on_open(lambda: _position(reader))
    count = 0
    try:
        with reader:
            while True:
                try:
                    pkt = next(reader)
                except StopIteration:
                    break
                except (Scapy_Exception, EOFError, ValueError, OSError) as e:
                    warnings.append(
                        f"Capture appears truncated or corrupted after {count} packets "
                        f"({type(e).__name__}: {e}); remaining data ignored."
                    )
                    break
                count += 1
                yield pkt
    except Exception as e:  # pragma: no cover - defensive: scapy internals
        if count == 0:
            raise InputError(f"Corrupted capture file: {type(e).__name__}: {e}", 5) from None
        warnings.append(f"Stopped reading after {count} packets: {type(e).__name__}: {e}")


def _position(reader) -> int:
    try:
        return int(reader.f.tell())
    except (AttributeError, OSError, ValueError):
        return 0
