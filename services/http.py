"""Low-interaction HTTP honeypot.

Serves a fake router/admin login page and records what attackers probe: the
method and path, User-Agent, HTTP Basic credentials, and any POSTed form login.
Common bot targets (``/.env``, ``/wp-login.php``, ``/phpmyadmin`` ...) are logged
with their path so scans are easy to spot. The server is a hand-rolled HTTP/1.1
responder over ``asyncio.start_server`` so it has no framework dependency and
fully controls the response banner.
"""

from __future__ import annotations

import asyncio
import base64
from urllib.parse import parse_qs, unquote

from services.base import BaseService

SERVER_BANNER = "Apache/2.4.41 (Ubuntu)"
MAX_REQUEST = 64 * 1024  # cap a single request so a client cannot exhaust memory

LOGIN_PAGE = (
    "<!doctype html><html><head><title>Admin Login</title></head>"
    "<body><h2>Router Administration</h2>"
    "<form method='POST' action='/login'>"
    "<input name='username' placeholder='Username'>"
    "<input name='password' type='password' placeholder='Password'>"
    "<button type='submit'>Login</button></form></body></html>"
)


class HTTPService(BaseService):
    name = "http"

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, self.host, self.port)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        try:
            request = await self._read_request(reader)
            if request is None:
                return
            method, path, headers, body = request
            self._log_request(peer, method, path, headers, body)
            status, page = self._route(method, path, peer, headers, body)
            self._write_response(writer, status, page)
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionResetError):
            pass
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _read_request(self, reader: asyncio.StreamReader):
        head = await reader.readuntil(b"\r\n\r\n")
        if len(head) > MAX_REQUEST:
            return None
        lines = head.decode("latin-1").split("\r\n")
        request_line = lines[0].split(" ")
        if len(request_line) < 2:
            return None
        method, path = request_line[0], request_line[1]
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        body = b""
        length = int(headers.get("content-length", "0") or "0")
        if 0 < length <= MAX_REQUEST:
            body = await reader.readexactly(length)
        return method, path, headers, body

    def _log_request(self, peer, method, path, headers, body) -> None:
        creds = self._basic_auth(headers.get("authorization"))
        self.emit_event(
            "request",
            peer,
            method=method,
            path=path,
            user_agent=headers.get("user-agent", ""),
            host=headers.get("host", ""),
            username=creds[0] if creds else None,
            password=creds[1] if creds else None,
        )

    def _route(self, method, path, peer, headers, body):
        if method == "POST" and path.rstrip("/") in ("/login", "/admin"):
            form = parse_qs(body.decode("latin-1"))
            username = (form.get("username") or form.get("user") or [""])[0]
            password = (form.get("password") or form.get("pass") or [""])[0]
            self.emit_event(
                "login",
                peer,
                method=method,
                path=path,
                username=unquote(username),
                password=unquote(password),
                success=False,
            )
            return "401 Unauthorized", LOGIN_PAGE
        if path.rstrip("/") in ("", "/admin", "/login"):
            return "200 OK", LOGIN_PAGE
        return "404 Not Found", "<html><body>404 Not Found</body></html>"

    @staticmethod
    def _basic_auth(header: str | None):
        if not header or not header.lower().startswith("basic "):
            return None
        try:
            raw = base64.b64decode(header.split(" ", 1)[1]).decode("latin-1")
            user, _, pw = raw.partition(":")
            return user, pw
        except Exception:
            return None

    @staticmethod
    def _write_response(writer: asyncio.StreamWriter, status: str, body: str) -> None:
        payload = body.encode("utf-8")
        head = (
            f"HTTP/1.1 {status}\r\n"
            f"Server: {SERVER_BANNER}\r\n"
            f"Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(payload)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("latin-1")
        writer.write(head + payload)
