"""WSGI entry point for the container.

The local entry point runs Werkzeug's development server, which ``security.py``
only allows on loopback. A container has to listen on every interface of its own
network namespace, so it runs under gunicorn instead::

    gunicorn --worker-class gthread --workers 1 --threads 100 "ui.wsgi:create()"

One worker on purpose: the session state and the Socket.IO clients live in
this process, and a second worker would hold a different copy of both.
"""

from __future__ import annotations

from flask import Flask

from ui.app import _ensure_emitter, app, runner


def create() -> Flask:
    """Start the honeypot services, then hand gunicorn the dashboard."""
    runner.start()
    for line in runner.describe():
        print(line, flush=True)
    _ensure_emitter()
    return app
