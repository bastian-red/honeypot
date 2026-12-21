"""Heuristic alert detectors over the event stream.

Each detector keeps a sliding time window of recent activity per source IP and
fires an :class:`Alert` when a threshold is crossed. Detectors are intentionally
simple and explainable (this is a teaching honeypot, not a production IDS) and are
deduplicated so one sustained attack raises one alert per window, not one per
packet.
"""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Optional

from core.config import AlertConfig
from core.events import Alert, Event


class AlertEngine:
    def __init__(self, config: Optional[AlertConfig] = None) -> None:
        self.config = config or AlertConfig()
        # Per-IP deques of (ts, value) tuples, trimmed to the window on each push.
        self._logins: dict[str, deque] = defaultdict(deque)
        self._passwords: dict[str, deque] = defaultdict(deque)
        self._services: dict[str, deque] = defaultdict(deque)
        # Last time each (ip, kind) alert fired, to suppress duplicates per window.
        self._last_fired: dict[tuple[str, str], float] = {}

    def feed(self, event: Event) -> list[Alert]:
        """Update state from one event and return any alerts it triggers."""
        now = event.ts
        ip = event.src_ip
        alerts: list[Alert] = []

        self._track(self._services[ip], now, event.service)
        n_services = len({v for _, v in self._services[ip]})
        if n_services >= self.config.multi_service:
            a = self._maybe_fire(
                ip, "service_scan", now, f"{ip} probed {n_services} distinct services", n_services
            )
            if a:
                alerts.append(a)

        if event.event == "login":
            self._track(self._logins[ip], now, 1)
            n_logins = len(self._logins[ip])
            if n_logins >= self.config.brute_force_logins:
                a = self._maybe_fire(
                    ip,
                    "brute_force",
                    now,
                    f"{ip} made {n_logins} login attempts in {int(self.config.window_seconds)}s",
                    n_logins,
                )
                if a:
                    alerts.append(a)

            password = (event.data or {}).get("password")
            if password is not None:
                self._track(self._passwords[ip], now, password)
                n_pw = len({v for _, v in self._passwords[ip]})
                if n_pw >= self.config.spray_passwords:
                    a = self._maybe_fire(
                        ip, "password_spray", now, f"{ip} tried {n_pw} distinct passwords", n_pw
                    )
                    if a:
                        alerts.append(a)

        return alerts

    def _track(self, dq: deque, now: float, value) -> None:
        dq.append((now, value))
        cutoff = now - self.config.window_seconds
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    def _maybe_fire(
        self, ip: str, kind: str, now: float, detail: str, count: int
    ) -> Optional[Alert]:
        key = (ip, kind)
        last = self._last_fired.get(key, 0.0)
        if now - last < self.config.window_seconds:
            return None
        self._last_fired[key] = now
        return Alert(kind=kind, src_ip=ip, detail=detail, count=count, ts=now)
