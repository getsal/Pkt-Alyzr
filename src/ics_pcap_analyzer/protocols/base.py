"""Common types for payload signature detection."""

from __future__ import annotations

from dataclasses import dataclass, field

# Flags attached to operations. Used by the suspicious-activity rules.
WRITE = "write"  # changes process values / configuration
CONTROL = "control"  # start/stop/restart/operate
PROGRAM = "program"  # program download/upload, firmware
RECON = "recon"  # device identification / enumeration
EXCEPTION = "exception"  # protocol-level error / exception response
TIME = "time"  # clock set
AUTH = "auth"  # password / security functions


@dataclass
class Detection:
    """Result of matching one transport payload against a protocol signature.

    ``direction`` is ``"request"``, ``"response"`` or ``None`` when the payload
    alone does not tell (resolved later from the TCP handshake).
    """

    protocol: str
    direction: str | None = None
    operations: list[str] = field(default_factory=list)
    flags: set[str] = field(default_factory=set)
    # Protocol specific observed fields (function codes, unit IDs, ...).
    fields: dict = field(default_factory=dict)
    # Identity strings found in the payload (vendor/product/order number).
    identity: dict = field(default_factory=dict)
    # Why the signature matched (human-readable, used as evidence).
    evidence: str = ""


def u16be(b: bytes, o: int) -> int:
    return (b[o] << 8) | b[o + 1]


def u16le(b: bytes, o: int) -> int:
    return b[o] | (b[o + 1] << 8)


def u32le(b: bytes, o: int) -> int:
    return int.from_bytes(b[o : o + 4], "little")


def printable(b: bytes) -> str:
    return b.decode("ascii", errors="replace").strip("\x00 ").strip()
