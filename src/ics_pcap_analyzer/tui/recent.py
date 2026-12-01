"""Recently analysed files, stored in ``~/.config/pkt-alz/recent.json``."""

from __future__ import annotations

import json
import os
from pathlib import Path

MAX_RECENT = 10


def default_path() -> Path:
    return Path.home() / ".config" / "pkt-alz" / "recent.json"


def _legacy(store: Path) -> Path:
    """Where earlier versions kept the list; read once so it is not lost."""
    legacy = default_path().parent.parent / "ics-pcap" / "recent.json"
    return legacy if store == default_path() and not store.exists() else store


def load(store: Path) -> list[str]:
    try:
        data = json.loads(_legacy(store).read_text(encoding="utf-8"))
        return [x for x in data["files"] if isinstance(x, str)][:MAX_RECENT]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def add(store: Path, file: str) -> None:
    """Put *file* first. Failing to save is not an error (the list is only a convenience)."""
    path = os.path.abspath(file)
    files = [path] + [x for x in load(store) if x != path]
    try:
        store.parent.mkdir(parents=True, exist_ok=True)
        tmp = store.with_suffix(".tmp")
        tmp.write_text(json.dumps({"files": files[:MAX_RECENT]}, indent=2), encoding="utf-8")
        tmp.replace(store)
    except (OSError, UnicodeError):
        pass
