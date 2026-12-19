#!/usr/bin/env python3
"""Flask + Socket.IO dashboard for the honeypot.

The honeypot itself is asyncio; the dashboard is Flask. We bridge them by running
the honeypot in a dedicated background thread with its own event loop and funneling
its ``on_event`` / ``on_alert`` callbacks into a thread-safe queue. A single
Socket.IO background task (the emitter loop) drains that queue and pushes events,
alerts, and periodic stats to the browser, mirroring the single-emitter pattern of
project004's packet analyzer so we never call ``emit`` from the asyncio thread.

Run:  python ui/app.py        then open http://127.0.0.1:5000
"""

from __future__ import annotations

import asyncio
import os
import queue
import sys
import threading

# Allow running this file directly: make the project root importable.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, jsonify, render_template, request
from flask_socketio import SocketIO

from core.config import HoneypotConfig
from honeypot import Honeypot
from ui.security import allowed_origins, resolve_secret_key, run_kwargs

app = Flask(__name__)
app.config["SECRET_KEY"] = resolve_secret_key()
socketio = SocketIO(app, async_mode="threading", cors_allowed_origins=allowed_origins())

# Thread-safe bridge from the asyncio honeypot thread to the Socket.IO emitter.
_bridge: "queue.Queue[tuple[str, dict]]" = queue.Queue(maxsize=10000)


class HoneypotRunner:
    """Owns the honeypot, its event loop, and the thread they run on."""

    def __init__(self, config: HoneypotConfig) -> None:
        self.config = config
        self.loop: asyncio.AbstractEventLoop | None = None
        self.thread: threading.Thread | None = None
        self.honeypot: Honeypot | None = None
        self._ready = threading.Event()

    @property
    def running(self) -> bool:
        return self.thread is not None and self.thread.is_alive()

    def start(self) -> None:
        if self.running:
            return
        self._ready.clear()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        self._ready.wait(timeout=10)

    def _run(self) -> None:
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        self.honeypot = Honeypot(
            self.config,
            on_event=lambda e: _sink("event", e.to_dict()),
            on_alert=lambda a: _sink("alert", a.to_dict()))
        self.loop.run_until_complete(self.honeypot.start())
        self._ready.set()
        self.loop.run_forever()

    def stop(self) -> None:
        if self.loop and self.honeypot and self.running:
            fut = asyncio.run_coroutine_threadsafe(
                self.honeypot.stop(), self.loop)
            try:
                fut.result(timeout=10)
            except Exception:
                pass
            self.loop.call_soon_threadsafe(self.loop.stop)
            if self.thread:
                self.thread.join(timeout=5)

    def describe(self) -> list[str]:
        return self.honeypot.describe() if self.honeypot else []


def _sink(kind: str, payload: dict) -> None:
    try:
        _bridge.put_nowait((kind, payload))
    except queue.Full:
        pass


runner = HoneypotRunner(HoneypotConfig())
_emitter_started = False
_emitter_lock = threading.Lock()


def _emitter_loop() -> None:
    """Single task: drain the bridge and push to clients; emit stats ~every 1s."""
    ticks = 0
    while True:
        socketio.sleep(0.25)
        drained = 0
        while drained < 500:
            try:
                kind, payload = _bridge.get_nowait()
            except queue.Empty:
                break
            socketio.emit(kind, payload)
            drained += 1
        ticks += 1
        if ticks % 4 == 0:  # ~1s
            socketio.emit("stats", _current_stats())


def _ensure_emitter() -> None:
    global _emitter_started
    with _emitter_lock:
        if not _emitter_started:
            socketio.start_background_task(_emitter_loop)
            _emitter_started = True


def _store():
    return runner.honeypot.store if runner.honeypot else None


def _current_stats() -> dict:
    store = _store()
    return store.stats() if store else {}


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/stats")
def api_stats():
    return jsonify(_current_stats())


@app.route("/api/events")
def api_events():
    store = _store()
    if store is None:
        return jsonify({"events": [], "alerts": []})
    limit = int(request.args.get("limit", 200))
    return jsonify({"events": store.recent_events(limit),
                    "alerts": store.recent_alerts(50)})


@app.route("/api/status")
def api_status():
    return jsonify({"running": runner.running, "services": runner.describe()})


@app.route("/honeypot/start", methods=["POST"])
def honeypot_start():
    runner.start()
    return jsonify({"ok": True, "running": runner.running,
                    "services": runner.describe()})


@app.route("/honeypot/stop", methods=["POST"])
def honeypot_stop():
    runner.stop()
    return jsonify({"ok": True, "running": runner.running})


@socketio.on("connect")
def on_connect():
    _ensure_emitter()
    store = _store()
    if store is not None:
        socketio.emit("snapshot", {
            "events": store.recent_events(200),
            "alerts": store.recent_alerts(50),
            "stats": store.stats(),
        })


if __name__ == "__main__":
    runner.start()
    for line in runner.describe():
        print(line)
    _ensure_emitter()
    print("Dashboard on http://127.0.0.1:5000")
    socketio.run(app, host="127.0.0.1", port=5000, debug=False,
                 **run_kwargs("127.0.0.1"))
