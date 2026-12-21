#!/usr/bin/env python3
"""Honeypot orchestrator: wires the fake services to enrichment and persistence.

All services share one asyncio event loop and push :class:`Event` objects onto a
single queue. One consumer task drains it, enriches each event with geolocation
(off the event loop, in a thread executor), runs the alert detectors, persists to
JSONL + SQLite, and forwards everything to optional ``on_event`` / ``on_alert``
callbacks (used by the web dashboard to stream to the browser).

Run standalone:

    python honeypot.py --ssh 2222 --http 8080 --ftp 2121
"""

from __future__ import annotations

import argparse
import asyncio
import os
from typing import Callable, Optional

from core.config import HoneypotConfig
from core.events import Alert, Event
from core.logger import HoneypotStore
from enrich.alerts import AlertEngine
from enrich.geo import GeoResolver
from services.ftp import FTPService
from services.http import HTTPService
from services.ssh import SSHService


class Honeypot:
    def __init__(
        self,
        config: HoneypotConfig,
        on_event: Optional[Callable[[Event], None]] = None,
        on_alert: Optional[Callable[[Alert], None]] = None,
    ) -> None:
        self.config = config
        config.ensure_dirs()
        self.store = HoneypotStore(config.db_path, config.log_dir)
        self.geo = GeoResolver(
            config.geoip_db,
            config.geo_online,
            cache_path=os.path.join(config.data_dir, "geo_cache.json"),
        )
        self.alerts = AlertEngine(config.alerts)
        self.on_event = on_event
        self.on_alert = on_alert
        self.services: list = []
        self._queue: asyncio.Queue[Event] | None = None
        self._consumer: asyncio.Task | None = None

    # -- lifecycle --------------------------------------------------------------

    def _build_services(self) -> None:
        c = self.config
        self.services = []
        if c.ssh.enabled and c.ssh.port:
            self.services.append(
                SSHService(
                    c.ssh.host,
                    c.ssh.port,
                    self._emit,
                    host_key_path=c.host_key_path,
                    accept_logins=c.accept_logins,
                )
            )
        if c.http.enabled and c.http.port:
            self.services.append(HTTPService(c.http.host, c.http.port, self._emit))
        if c.ftp.enabled and c.ftp.port:
            self.services.append(FTPService(c.ftp.host, c.ftp.port, self._emit))

    def _emit(self, event: Event) -> None:
        if self._queue is not None:
            self._queue.put_nowait(event)

    async def start(self) -> None:
        self._queue = asyncio.Queue()
        self._build_services()
        for svc in self.services:
            await svc.start()
        self._consumer = asyncio.create_task(self._consume())

    async def _consume(self) -> None:
        loop = asyncio.get_running_loop()
        assert self._queue is not None
        while True:
            event = await self._queue.get()
            try:
                if event.src_ip:
                    event.geo = await loop.run_in_executor(None, self.geo.lookup, event.src_ip)
                self.store.record_event(event)
                if self.on_event:
                    self.on_event(event)
                for alert in self.alerts.feed(event):
                    self.store.record_alert(alert)
                    if self.on_alert:
                        self.on_alert(alert)
            except Exception:
                # A single bad event must never kill the consumer loop.
                pass
            finally:
                self._queue.task_done()

    async def stop(self) -> None:
        for svc in self.services:
            await svc.stop()
        if self._consumer is not None:
            self._consumer.cancel()
            try:
                await self._consumer
            except asyncio.CancelledError:
                pass
            self._consumer = None
        self.geo.close()
        self.store.close()

    def describe(self) -> list[str]:
        return [
            f"{svc.name.upper():4} listening on {svc.host}:{svc.bound_port}"
            for svc in self.services
        ]

    async def serve_forever(self) -> None:
        await self.start()
        for line in self.describe():
            print(line)
        print("Logging to", self.config.log_dir, "and", self.config.db_path)
        try:
            await asyncio.Event().wait()
        finally:
            await self.stop()


def build_config(args: argparse.Namespace) -> HoneypotConfig:
    config = HoneypotConfig()
    config.ssh.port = args.ssh
    config.http.port = args.http
    config.ftp.port = args.ftp
    config.ssh.host = config.http.host = config.ftp.host = args.host
    config.geo_online = not args.no_online
    if args.geoip_db:
        config.geoip_db = args.geoip_db
    return config


def add_run_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--host", default="0.0.0.0", help="bind address")
    parser.add_argument("--ssh", type=int, default=2222, help="SSH port (0 to disable)")
    parser.add_argument("--http", type=int, default=8080, help="HTTP port (0 to disable)")
    parser.add_argument("--ftp", type=int, default=2121, help="FTP port (0 to disable)")
    parser.add_argument("--geoip-db", default=None, help="path to a MaxMind GeoLite2-City .mmdb")
    parser.add_argument(
        "--no-online",
        action="store_true",
        help="disable the ip-api.com online geolocation fallback",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the honeypot services.")
    add_run_arguments(parser)
    args = parser.parse_args(argv)
    honeypot = Honeypot(build_config(args))
    try:
        asyncio.run(honeypot.serve_forever())
    except KeyboardInterrupt:
        print("\nShutting down.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
