"""Optional progress reporting and cancellation for long-running analysis."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


class CancelFlag(Protocol):
    """Anything with ``is_set()``, e.g. ``threading.Event``."""

    def is_set(self) -> bool: ...


class AnalysisCancelled(Exception):
    """Raised inside the analysis when the cancel flag has been set."""


@dataclass(frozen=True)
class Progress:
    packets: int
    bytes: int  # sum of packet wire lengths
    file_pos: int  # read position in the capture file
    file_size: int  # 0 if unknown
    stage: str = "reading"  # "reading" or "finalizing"


def check_cancel(cancel: CancelFlag | None) -> None:
    if cancel is not None and cancel.is_set():
        raise AnalysisCancelled()
