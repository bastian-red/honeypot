"""The container entry point: gunicorn calls ``create()`` and serves what it returns."""

import ui.app as dashboard
from ui.wsgi import create


def test_create_starts_the_honeypot_before_serving(monkeypatch):
    started = []
    monkeypatch.setattr(dashboard.runner, "start", lambda: started.append(True))
    app = create()
    assert started == [True]
    assert dashboard._emitter_started
    assert app is dashboard.app
    assert app.test_client().get("/").status_code == 200
