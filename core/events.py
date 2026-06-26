"""Event and alert models shared across services, enrichment, and the UI.

Every interaction a fake service observes (a TCP connection, a login attempt, a
typed command, an HTTP request) is normalized into a single :class:`Event` shape.
Enrichment attaches geolocation; detectors emit :class:`Alert` objects. Both are
JSON-serializable so the logger, the SQLite store, and the WebSocket dashboard all
share one representation.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Optional

# Allowed values for Event.service and Event.event. Kept as plain strings (not
# enums) so they serialize directly to JSON and stay easy to assert in tests.
SERVICES = ("ssh", "http", "ftp")
EVENT_KINDS = ("connect", "login", "command", "request", "disconnect")


@dataclass
class Event:
    """A single observed interaction with a honeypot service.

    ``data`` holds service-specific fields, e.g. ``{"username", "password",
    "success"}`` for a login, ``{"command"}`` for a shell command, or
    ``{"method", "path", "user_agent"}`` for an HTTP request. ``geo`` is attached
    later by the enrichment stage.
    """

    service: str
    event: str
    src_ip: str
    src_port: int
    data: dict[str, Any] = field(default_factory=dict)
    geo: Optional[dict[str, Any]] = None
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts": self.ts,
            "service": self.service,
            "event": self.event,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "data": self.data,
            "geo": self.geo,
        }


@dataclass
class Alert:
    """A detector finding raised from a window of events."""

    kind: str
    src_ip: str
    detail: str
    count: int = 0
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts": self.ts,
            "kind": self.kind,
            "src_ip": self.src_ip,
            "detail": self.detail,
            "count": self.count,
        }
