import asyncio

import asyncssh
import pytest

from services.ssh import SSHService


def _make_service(tmp_path, events, accept=True):
    return SSHService(
        "127.0.0.1", 0, events.append, host_key_path=str(tmp_path / "hostkey"), accept_logins=accept
    )


def test_ssh_captures_credentials_and_exec_command(tmp_path):
    async def scenario():
        events = []
        svc = _make_service(tmp_path, events, accept=True)
        await svc.start()
        async with asyncssh.connect(
            "127.0.0.1", svc.bound_port, username="root", password="toor", known_hosts=None
        ) as conn:
            result = await conn.run("whoami", check=False)
        await svc.stop()
        return events, result

    events, result = asyncio.run(scenario())

    logins = [e for e in events if e.event == "login"]
    assert logins[0].data == {"username": "root", "password": "toor", "success": True}
    commands = [e for e in events if e.event == "command"]
    assert any(e.data["command"] == "whoami" for e in commands)
    assert "root" in result.stdout


def test_ssh_persists_and_reuses_host_key(tmp_path):
    events = []
    svc1 = _make_service(tmp_path, events)
    fp1 = svc1._host_key.get_fingerprint()
    svc2 = _make_service(tmp_path, events)
    assert svc2._host_key.get_fingerprint() == fp1


def test_ssh_reject_mode_denies_auth(tmp_path):
    async def scenario():
        events = []
        svc = _make_service(tmp_path, events, accept=False)
        await svc.start()
        with pytest.raises(asyncssh.PermissionDenied):
            await asyncssh.connect(
                "127.0.0.1",
                svc.bound_port,
                username="root",
                password="toor",
                known_hosts=None,
                client_keys=None,
            )
        await svc.stop()
        return events

    events = asyncio.run(scenario())
    logins = [e for e in events if e.event == "login"]
    assert logins and logins[0].data["success"] is False


def test_ssh_interactive_shell_logs_commands(tmp_path):
    async def scenario():
        events = []
        svc = _make_service(tmp_path, events, accept=True)
        await svc.start()
        async with asyncssh.connect(
            "127.0.0.1", svc.bound_port, username="root", password="x", known_hosts=None
        ) as conn:
            proc = await conn.create_process()
            proc.stdin.write("uname -a\n")
            proc.stdin.write("exit\n")
            await proc.wait()
        await svc.stop()
        return events

    events = asyncio.run(scenario())
    commands = [e.data["command"] for e in events if e.event == "command"]
    assert "uname -a" in commands


def test_ssh_records_every_guess_of_a_long_brute_force(tmp_path):
    guesses = [f"guess-{n}" for n in range(20)]

    class Guesser(asyncssh.SSHClient):
        def __init__(self):
            self._left = iter(guesses)

        def password_auth_requested(self):
            return next(self._left, None)

    async def scenario():
        events = []
        svc = _make_service(tmp_path, events, accept=False)
        await svc.start()
        with pytest.raises(asyncssh.PermissionDenied):
            await asyncssh.connect(
                "127.0.0.1",
                svc.bound_port,
                username="root",
                known_hosts=None,
                client_keys=None,
                client_factory=Guesser,
            )
        await svc.stop()
        return events

    events = asyncio.run(scenario())
    assert [e.data["password"] for e in events if e.event == "login"] == guesses


def test_ssh_answers_many_attackers_that_have_not_logged_in(tmp_path):
    async def scenario():
        svc = _make_service(tmp_path, [])
        await svc.start()
        waiting = [await asyncio.open_connection("127.0.0.1", svc.bound_port) for _ in range(110)]
        banners = await asyncio.gather(*(reader.readline() for reader, _ in waiting))
        for _, writer in waiting:
            writer.close()
        await svc.stop()
        return banners

    assert all(banner.startswith(b"SSH-2.0-") for banner in asyncio.run(scenario()))


def test_ssh_lets_in_an_old_client_that_only_knows_sha1(tmp_path):
    async def scenario():
        svc = _make_service(tmp_path, [])
        await svc.start()
        async with asyncssh.connect(
            "127.0.0.1",
            svc.bound_port,
            username="root",
            password="toor",
            known_hosts=None,
            server_host_key_algs=["ssh-rsa"],
        ) as conn:
            result = await conn.run("whoami", check=False)
        await svc.stop()
        return result

    assert "root" in asyncio.run(scenario()).stdout
