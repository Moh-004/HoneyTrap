"""Shared data types."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Event:
    """One thing that happened on the honeypot."""

    service: str          # "tcp" or "http"
    src_ip: str
    src_port: int
    event_type: str       # "connect", "request", ...
    data: dict = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    def to_json(self) -> str:
        return json.dumps(
            {
                "timestamp": round(self.timestamp, 3),
                "service": self.service,
                "src_ip": self.src_ip,
                "src_port": self.src_port,
                "event_type": self.event_type,
                **self.data,
            }
        )
