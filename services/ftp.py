"""Low-interaction FTP honeypot (control channel only).

Implements just enough of the FTP control protocol to capture credentials: it
greets with a vsFTPd-like banner, prompts for a password after USER, records the
USER/PASS pair, and (by default) rejects the login with 530. No data channel is
opened, so no files are ever served or accepted; the goal is purely to log who is
trying which credentials.
"""

from __future__ import annotations

import asyncio

from services.base import BaseService

BANNER = "220 (vsFTPd 3.0.3)\r\n"


class FTPService(BaseService):
    name = "ftp"

    def __init__(self, host: str, port: int, emit,
                 accept_logins: bool = False) -> None:
        super().__init__(host, port, emit)
        # FTP defaults to rejecting (most honeypot value is in the attempt itself);
        # accept_logins can flip it to 230 to observe follow-up commands.
        self.accept_logins = accept_logins

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle, self.host, self.port)

    async def _handle(self, reader: asyncio.StreamReader,
                      writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        self.emit_event("connect", peer)
        username = ""
        try:
            writer.write(BANNER.encode("latin-1"))
            await writer.drain()
            while True:
                raw = await reader.readline()
                if not raw:
                    break
                line = raw.decode("latin-1").strip()
                if not line:
                    continue
                cmd, _, arg = line.partition(" ")
                cmd = cmd.upper()
                reply, username, done = self._dispatch(cmd, arg, peer, username)
                writer.write(reply.encode("latin-1"))
                await writer.drain()
                if done:
                    break
        except (ConnectionResetError, asyncio.IncompleteReadError):
            pass
        except Exception:
            pass
        finally:
            self.emit_event("disconnect", peer)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    def _dispatch(self, cmd: str, arg: str, peer, username: str):
        """Return ``(reply, username, should_close)``."""
        if cmd == "USER":
            return "331 Please specify the password.\r\n", arg, False
        if cmd == "PASS":
            accepted = self.accept_logins
            self.emit_event("login", peer, username=username, password=arg,
                            success=accepted)
            if accepted:
                return "230 Login successful.\r\n", username, False
            return "530 Login incorrect.\r\n", username, False
        if cmd == "SYST":
            return "215 UNIX Type: L8\r\n", username, False
        if cmd == "FEAT":
            return "211-Features:\r\n PASV\r\n211 End\r\n", username, False
        if cmd in ("QUIT", "BYE"):
            return "221 Goodbye.\r\n", username, True
        if cmd == "AUTH":
            return "530 Please login with USER and PASS.\r\n", username, False
        return "530 Please login with USER and PASS.\r\n", username, False
