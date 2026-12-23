"""Format an analysis :class:`Summary`."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from honeytrap.analyze import Summary


def _when(ts: float | None) -> str:
    if ts is None:
        return "-"
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    except (ValueError, OSError, OverflowError):
        return str(ts)


def _rows(counter, n=10) -> list[str]:
    return [f"       {count:>4}  {value}" for value, count in counter.most_common(n)] or ["       (none)"]


def to_text(s: Summary) -> str:
    lines = [
        "=" * 60,
        "  HoneyTrap activity summary",
        "=" * 60,
        f"  {s.total_events} event(s)   {_when(s.first_seen)} -> {_when(s.last_seen)}",
        "  services: " + ", ".join(f"{k}={v}" for k, v in s.by_service.most_common()),
        "-" * 60,
        "  Top source IPs:",
        *_rows(s.top_sources),
        "  Most-tried usernames:",
        *_rows(s.top_usernames),
        "  Most-tried passwords:",
        *_rows(s.top_passwords),
        "  Most-requested paths:",
        *_rows(s.top_paths),
        "=" * 60,
    ]
    return "\n".join(lines)


def to_json(s: Summary) -> str:
    return json.dumps(
        {
            "total_events": s.total_events,
            "by_service": dict(s.by_service),
            "top_sources": dict(s.top_sources.most_common(20)),
            "top_usernames": dict(s.top_usernames.most_common(20)),
            "top_passwords": dict(s.top_passwords.most_common(20)),
            "top_paths": dict(s.top_paths.most_common(20)),
            "first_seen": s.first_seen,
            "last_seen": s.last_seen,
        },
        indent=2,
    )
