"""Summarise a honeypot log: who connected, what they tried."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field


@dataclass
class Summary:
    total_events: int = 0
    by_service: Counter = field(default_factory=Counter)
    top_sources: Counter = field(default_factory=Counter)
    top_usernames: Counter = field(default_factory=Counter)
    top_passwords: Counter = field(default_factory=Counter)
    top_paths: Counter = field(default_factory=Counter)
    first_seen: float | None = None
    last_seen: float | None = None


def analyze(lines: list[str]) -> Summary:
    s = Summary()
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(e, dict):
            continue

        s.total_events += 1
        s.by_service[e.get("service", "?")] += 1
        if e.get("src_ip"):
            s.top_sources[e["src_ip"]] += 1
        if e.get("username"):
            s.top_usernames[e["username"]] += 1
        if e.get("password"):
            s.top_passwords[e["password"]] += 1
        if e.get("path"):
            s.top_paths[e["path"]] += 1

        ts = e.get("timestamp")
        if isinstance(ts, (int, float)):
            s.first_seen = ts if s.first_seen is None else min(s.first_seen, ts)
            s.last_seen = ts if s.last_seen is None else max(s.last_seen, ts)

    return s
