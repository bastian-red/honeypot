import asyncio

from services.http import HTTPService


def _run(coro):
    return asyncio.run(coro)


async def _request(port, raw: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(raw)
    await writer.drain()
    data = await reader.read()
    writer.close()
    await writer.wait_closed()
    return data


async def _scenario():
    events = []
    svc = HTTPService("127.0.0.1", 0, events.append)
    await svc.start()
    port = svc.bound_port

    get_resp = await _request(
        port, b"GET /admin HTTP/1.1\r\nHost: t\r\nUser-Agent: nmap\r\n\r\n")

    body = b"username=admin&password=hunter2"
    post = (b"POST /login HTTP/1.1\r\nHost: t\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    post_resp = await _request(port, post)

    await svc.stop()
    return events, get_resp, post_resp


def test_http_captures_request_and_login():
    events, get_resp, post_resp = _run(_scenario())

    assert b"200 OK" in get_resp
    assert b"Server: Apache" in get_resp

    requests = [e for e in events if e.event == "request"]
    assert any(e.data["path"] == "/admin" and e.data["user_agent"] == "nmap"
               for e in requests)

    logins = [e for e in events if e.event == "login"]
    assert len(logins) == 1
    assert logins[0].data["username"] == "admin"
    assert logins[0].data["password"] == "hunter2"
    assert b"401 Unauthorized" in post_resp


def test_http_basic_auth_captured():
    async def scenario():
        events = []
        svc = HTTPService("127.0.0.1", 0, events.append)
        await svc.start()
        # base64("root:toor") = cm9vdDp0b29y
        await _request(svc.bound_port,
                       b"GET / HTTP/1.1\r\nHost: t\r\n"
                       b"Authorization: Basic cm9vdDp0b29y\r\n\r\n")
        await svc.stop()
        return events

    events = _run(scenario())
    req = next(e for e in events if e.event == "request")
    assert req.data["username"] == "root"
    assert req.data["password"] == "toor"
