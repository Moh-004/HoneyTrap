"""Thread-safe event logging.

Many connections are handled on different threads at once, so writes to the log
file go through a lock to stop lines from interleaving. Events are written as
JSON lines, which is exactly the format LogHound and NetWatch can read — so the
honeypot's output can be fed straight into those tools.
"""

from __future__ import annotations

import sys
import threading
from collections.abc import Callable

from honeytrap.model import Event


class EventLog:
    def __init__(self, path: str | None = None, echo: bool = True) -> None:
        self._lock = threading.Lock()
        self._path = path
        self._echo = echo
        self._fh = open(path, "a", encoding="utf-8") if path else None  # noqa: SIM115
        self._subscribers: list[Callable[[Event], None]] = []

    def subscribe(self, fn: Callable[[Event], None]) -> None:
        """Register a callback (used by tests to capture events in memory)."""
        self._subscribers.append(fn)

    def record(self, event: Event) -> None:
        line = event.to_json()
        with self._lock:
            if self._fh is not None:
                self._fh.write(line + "\n")
                self._fh.flush()
            if self._echo:
                print(line, file=sys.stderr)
            for fn in self._subscribers:
                fn(event)

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                self._fh.close()
                self._fh = None
