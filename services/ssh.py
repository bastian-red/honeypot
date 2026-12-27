"""Medium-interaction SSH honeypot built on asyncssh.

The server advertises password authentication, records every username/password
pair, and (when ``accept_logins`` is set) lets the attacker into a fake shell that
logs each typed command via :mod:`services.fakeshell`. This is the closest thing
here to Cowrie: it captures credentials *and* post-login behaviour, which is where
the interesting threat intelligence lives.

A host key is generated once and persisted so the honeypot presents a stable
fingerprint across restarts.
"""

from __future__ import annotations

import os

import asyncssh

from core.events import Event
from services.base import BaseService
from services.fakeshell import ShellState, run_command

# Presented to clients in the SSH banner so the box looks like a stock Ubuntu host.
SERVER_VERSION = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4"


def load_or_create_host_key(path: str) -> asyncssh.SSHKey:
    """Load a persisted host key, generating and saving one on first run."""
    if os.path.exists(path):
        return asyncssh.read_private_key(path)
    key = asyncssh.generate_private_key("ssh-rsa")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(key.export_private_key())
    return key


class _HoneypotSSHServer(asyncssh.SSHServer):
    """One instance per connection; bridges asyncssh callbacks to events."""

    def __init__(self, service: "SSHService") -> None:
        self._service = service
        self._peer: tuple[str, int] | None = None

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self._peer = conn.get_extra_info("peername")
        self._service.emit_event("connect", self._peer)

    def connection_lost(self, exc: Exception | None) -> None:
        if self._peer is not None:
            self._service.emit_event("disconnect", self._peer)

    def begin_auth(self, username: str) -> bool:
        # Returning True means "authentication is required"; we then capture the
        # password in validate_password.
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        accepted = self._service.accept_logins
        self._service.emit_event(
            "login",
            self._peer or ("0.0.0.0", 0),
            username=username,
            password=password,
            success=accepted,
        )
        return accepted


class SSHService(BaseService):
    name = "ssh"

    def __init__(
        self, host: str, port: int, emit, host_key_path: str, accept_logins: bool = True
    ) -> None:
        super().__init__(host, port, emit)
        self.host_key_path = host_key_path
        self.accept_logins = accept_logins
        self._host_key = load_or_create_host_key(host_key_path)

    async def start(self) -> None:
        self._server = await asyncssh.create_server(
            lambda: _HoneypotSSHServer(self),
            self.host,
            self.port,
            server_host_keys=[self._host_key],
            server_version=SERVER_VERSION,
            process_factory=self._handle_session,
            encoding="utf-8",
            # asyncssh 2.25 limits guesses, sessions and waiting connections, and drops
            # SHA-1 host keys. A real server wants that; here each one loses an attacker.
            server_host_key_algs="*",
            max_startups=None,
            max_auth_tries=None,
            max_sessions=None,
        )

    async def _handle_session(self, process: asyncssh.SSHServerProcess) -> None:
        peer = process.get_extra_info("peername") or ("0.0.0.0", 0)
        username = process.get_extra_info("username") or "root"
        state = ShellState(username=username)

        # ``ssh host "cmd"`` arrives as a non-interactive exec request.
        if process.command:
            self._run_line(process, state, peer, process.command)
            process.exit(0)
            return

        process.stdout.write("Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0 x86_64)\r\n\r\n")
        process.stdout.write(state.prompt)
        try:
            async for line in process.stdin:
                line = line.rstrip("\r\n")
                intent = self._run_line(process, state, peer, line)
                if intent == "exit":
                    break
                process.stdout.write(state.prompt)
        except (asyncssh.BreakReceived, asyncssh.TerminalSizeChanged):
            pass
        except Exception:
            pass
        if not process.is_closing():
            process.exit(0)

    def _run_line(self, process, state: ShellState, peer, line: str) -> str:
        if not line.strip():
            return ""
        output, intent = run_command(line, state)
        self.emit(
            Event(
                service=self.name,
                event="command",
                src_ip=peer[0],
                src_port=peer[1],
                data={"command": line, "intent": intent, "username": state.username},
            )
        )
        if output:
            process.stdout.write(output)
        return intent
