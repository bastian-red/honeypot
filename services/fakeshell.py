"""A tiny, deterministic shell emulator for the SSH session.

This is pure logic: given a command line and a mutable session state, it returns
the text to send back to the attacker and a short intent label used for logging
(e.g. ``download`` for ``wget``/``curl``). It implements just enough of a Linux
box to keep an automated attacker engaged and to reveal what it tries to do, with
no real filesystem or process access behind it.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field

HOSTNAME = "srv01"

# A believable but fake /etc/passwd handed back when an attacker cats it.
FAKE_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
    "sshd:x:108:65534::/run/sshd:/usr/sbin/nologin\n"
    "mysql:x:111:114:MySQL Server:/nonexistent:/bin/false\n"
)

# Minimal fake top-level directory listing.
ROOT_LISTING = "bin  boot  dev  etc  home  lib  proc  root  run  sbin  tmp  usr  var"


@dataclass
class ShellState:
    username: str = "root"
    cwd: str = "/root"
    intents: list[str] = field(default_factory=list)

    @property
    def prompt(self) -> str:
        user = self.username
        path = "~" if self.cwd == f"/{user}" or self.cwd == "/root" else self.cwd
        suffix = "#" if user == "root" else "$"
        return f"{user}@{HOSTNAME}:{path}{suffix} "


def run_command(line: str, state: ShellState) -> tuple[str, str]:
    """Return ``(output, intent)`` for one command line.

    ``intent`` is one of: "", "exit", "download", "persist", "recon". Output has
    no trailing prompt; the caller appends the next prompt.
    """
    line = line.strip()
    if not line:
        return "", ""
    try:
        parts = shlex.split(line)
    except ValueError:
        parts = line.split()
    cmd = parts[0]
    args = parts[1:]

    if cmd in ("exit", "logout", "quit"):
        return "logout\n", "exit"

    if cmd == "echo":
        return " ".join(args) + "\n", ""

    if cmd == "whoami":
        return state.username + "\n", "recon"

    if cmd == "id":
        return (
            f"uid=0({state.username}) gid=0(root) groups=0(root)\n"
            if state.username == "root"
            else f"uid=1000({state.username}) gid=1000({state.username}) "
            f"groups=1000({state.username})\n"
        ), "recon"

    if cmd == "pwd":
        return state.cwd + "\n", ""

    if cmd == "hostname":
        return HOSTNAME + "\n", "recon"

    if cmd == "uname":
        if "-a" in args:
            return ("Linux srv01 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux\n"), "recon"
        return "Linux\n", "recon"

    if cmd == "ls":
        return ROOT_LISTING + "\n" if state.cwd == "/" else "\n", ""

    if cmd == "cd":
        state.cwd = args[0] if args else f"/{state.username}"
        return "", ""

    if cmd == "cat":
        if args and args[0] in ("/etc/passwd", "/etc/shadow"):
            return (
                FAKE_PASSWD if args[0] == "/etc/passwd" else "cat: /etc/shadow: Permission denied\n"
            ), "recon"
        target = args[0] if args else ""
        return f"cat: {target}: No such file or directory\n", ""

    if cmd in ("wget", "curl"):
        url = next((a for a in args if a.startswith("http")), "")
        return ("", "download") if not url else (f"--{url}-- connecting... saved.\n", "download")

    if cmd in ("ps", "top"):
        return (
            "  PID TTY          TIME CMD\n"
            "    1 ?        00:00:01 systemd\n"
            "  812 ?        00:00:00 sshd\n"
        ), "recon"

    if cmd in ("crontab", "systemctl", "service"):
        return "", "persist"

    if cmd in ("free", "df"):
        return (
            "              total        used        free\n"
            "Mem:        2048000      512000     1536000\n"
        ), "recon"

    return f"-bash: {cmd}: command not found\n", ""
