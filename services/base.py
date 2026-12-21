"""Shared base for the asyncio fake services.

A service receives an ``emit`` callback at construction and an asyncio server it
manages. ``emit`` is a plain callable that takes a fully built :class:`Event`;
the honeypot wires it to push onto the central queue. Services never touch
persistence, geolocation, or the UI directly, which keeps each protocol handler
small and unit-testable in isolation.
"""

from __future__ import annotations

import socket
from collections.abc import Sequence
from typing import Any, Callable, Protocol

from core.events import Event


class _Listener(Protocol):
    """What a service needs from its listener: asyncio.Server, or asyncssh's
    SSHAcceptor, which wraps one and forwards ``sockets`` to it."""

    @property
    def sockets(self) -> Sequence[socket.socket]: ...

    def close(self) -> None: ...

    async def wait_closed(self) -> None: ...


EmitFn = Callable[[Event], None]


class BaseService:
    name = "base"

    def __init__(self, host: str, port: int, emit: EmitFn) -> None:
        self.host = host
        self.port = port
        self.emit = emit
        self._server: _Listener | None = None

    async def start(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    @property
    def bound_port(self) -> int:
        """Actual listening port (resolves ``port=0`` to the OS-chosen port)."""
        if self._server is None:
            return self.port
        return self._server.sockets[0].getsockname()[1]

    def emit_event(self, event_kind: str, peer: tuple[str, int], **data: Any) -> None:
        ip, port = (peer[0], peer[1]) if peer else ("0.0.0.0", 0)
        self.emit(Event(service=self.name, event=event_kind, src_ip=ip, src_port=port, data=data))
