import asyncio

from services.ftp import FTPService


async def _scenario(accept):
    events = []
    svc = FTPService("127.0.0.1", 0, events.append, accept_logins=accept)
    await svc.start()
    reader, writer = await asyncio.open_connection("127.0.0.1", svc.bound_port)

    banner = await reader.readline()

    writer.write(b"USER admin\r\n")
    await writer.drain()
    user_reply = await reader.readline()

    writer.write(b"PASS s3cret\r\n")
    await writer.drain()
    pass_reply = await reader.readline()

    writer.write(b"QUIT\r\n")
    await writer.drain()
    await reader.readline()

    writer.close()
    try:
        await writer.wait_closed()
    except Exception:
        pass
    await svc.stop()
    return events, banner, user_reply, pass_reply


def test_ftp_captures_credentials_and_rejects_by_default():
    events, banner, user_reply, pass_reply = asyncio.run(_scenario(accept=False))

    assert banner.startswith(b"220")
    assert b"vsFTPd" in banner
    assert user_reply.startswith(b"331")
    assert pass_reply.startswith(b"530")

    logins = [e for e in events if e.event == "login"]
    assert len(logins) == 1
    assert logins[0].data["username"] == "admin"
    assert logins[0].data["password"] == "s3cret"
    assert logins[0].data["success"] is False


def test_ftp_accept_mode_returns_230():
    events, _, _, pass_reply = asyncio.run(_scenario(accept=True))
    assert pass_reply.startswith(b"230")
    assert any(e.event == "login" and e.data["success"] for e in events)
