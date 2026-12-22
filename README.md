# Honeypot (SSH / HTTP / FTP)

[![CI](https://github.com/bastian-red/honeypot/actions/workflows/ci.yml/badge.svg)](https://github.com/bastian-red/honeypot/actions/workflows/ci.yml)

An educational, medium-interaction honeypot written in Python with `asyncio` and
[asyncssh](https://asyncssh.readthedocs.io/). It exposes fake SSH, HTTP, and FTP
services, records every connection, credential, command, and request into
structured logs, geolocates the attacker, raises alerts on brute-force and scan
behaviour, and streams everything to a live web dashboard.

> **Scope and ethics.** This project is for **educational and defensive** purposes
> only. Run it **only on machines, networks, or lab environments you own or are
> explicitly authorized to operate**. A honeypot deliberately invites traffic; you
> are responsible for complying with the laws and policies that apply to you.

## Features

- **Three fake services on one asyncio loop:**
  - **SSH** (medium interaction, via `asyncssh`): advertises password auth,
    captures every `username:password` pair, and drops the attacker into a fake
    shell that logs each typed command. Cowrie-style, but minimal and readable.
  - **HTTP**: serves a fake router/admin login page; captures method, path,
    User-Agent, HTTP Basic credentials, and POSTed form logins; flags common bot
    probes (`/.env`, `/wp-login.php`, `/phpmyadmin`, ...).
  - **FTP**: vsFTPd-like banner; captures `USER`/`PASS` credentials on the control
    channel (no data channel is ever opened).
- **Structured logging**: append-only JSONL audit log (one event per line) plus a
  queryable SQLite mirror that powers the dashboard.
- **Attacker geolocation** with a graceful fallback chain: offline MaxMind
  GeoLite2 -> online `ip-api.com` (cached) -> local private-range resolution ->
  `Unknown`. Never blocks a service and never crashes on a failed lookup.
- **Heuristic alerts**: sliding-window detectors for SSH/FTP brute force, password
  spraying, and multi-service scans from one source.
- **Live dashboard** (Flask + Socket.IO): KPI counters, a streaming event table,
  an origin map, an alerts feed, and top-N panels (IPs, usernames, passwords,
  commands, countries), all updating over WebSockets.
- **CLI** to run the honeypot and to inspect captured data (`stats`, `tail -f`).
- **Attack simulator** to populate a demo and smoke-test the whole pipeline.

## Dashboard

![Honeypot dashboard: KPI counters, attacker origin map, alerts feed, live event
table, and top-N panels](assets/dashboard.png)

The live console after running the attack simulator: per-service KPIs, an origin
map of source IPs, brute-force / spray / scan alerts, a color-coded event stream
(logins, commands, requests), and top observed IPs, usernames, passwords,
commands, and countries.

## Architecture

```text
project005/
|-- core/
|   |-- events.py    # Event + Alert dataclasses (one normalized shape)
|   |-- config.py    # HoneypotConfig: ports, geoip, alert thresholds
|   |-- logger.py    # JSONL writer + SQLite store and dashboard queries
|-- services/
|   |-- base.py      # BaseService: asyncio start/stop + emit helper
|   |-- ssh.py       # asyncssh medium-interaction server
|   |-- http.py      # hand-rolled HTTP/1.1 responder
|   |-- ftp.py       # FTP control-channel responder
|   |-- fakeshell.py # pure command emulator (ls, whoami, cat /etc/passwd, ...)
|-- enrich/
|   |-- geo.py       # GeoResolver with the fallback chain
|   |-- alerts.py    # sliding-window detectors
|-- ui/
|   |-- app.py       # Flask + Socket.IO dashboard; runs honeypot in a thread
|   |-- templates/ static/
|-- honeypot.py      # asyncio orchestrator + standalone entrypoint
|-- cli.py           # run / stats / tail
|-- samples/simulate_attacks.py
|-- tests/           # pytest suite (unprivileged, offline)
`-- requirements.txt
```

Data flow: each service runs on a shared asyncio loop and pushes a normalized
`Event` onto one queue. A single consumer enriches it with geolocation (off the
event loop, in a thread executor), runs the alert detectors, persists to JSONL +
SQLite, and forwards it to optional callbacks. The CLI uses no callbacks; the web
app wires them to a thread-safe queue that a single Socket.IO emitter loop drains
to the browser. Services never touch persistence, geo, or the UI directly, so each
protocol handler stays small and independently testable.

## Installation

Requires Python 3.11+.

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

## Usage

### Run the honeypot

```bash
python honeypot.py                                  # SSH 2222, HTTP 8080, FTP 2121
python honeypot.py --ssh 2222 --http 8080 --ftp 2121
python honeypot.py --http 8080 --ssh 0 --ftp 0      # 0 disables a service
python honeypot.py --no-online                       # disable ip-api.com fallback
```

Defaults bind to **unprivileged** ports so no root is needed. To capture real
internet scans on the standard ports, redirect them (Linux):

```bash
# iptables
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
sudo iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port 8080
sudo iptables -t nat -A PREROUTING -p tcp --dport 21 -j REDIRECT --to-port 2121
```

or run privileged with `--ssh 22 --http 80 --ftp 21` (binding low ports needs
`CAP_NET_BIND_SERVICE` or root). **Never** put a honeypot on a host you cannot
afford to have probed.

### Inspect captured data

```bash
python cli.py stats        # totals, per-service counts, top IPs/users/passwords/commands
python cli.py tail -n 20   # recent events from the JSONL log
python cli.py tail -f      # follow live
```

### Web dashboard

```bash
python ui/app.py           # starts the honeypot too, then open http://127.0.0.1:5000
```

The dashboard auto-starts the honeypot on the default ports and streams events,
alerts, and stats live. Use the Start/Stop buttons to control capture. Leaflet
(map tiles) and Socket.IO are loaded from public CDNs, so the browser needs
internet for those assets.

### Generate a demo

With the honeypot (or dashboard) running, in another terminal:

```bash
python samples/simulate_attacks.py
```

This runs an SSH credential brute force (with post-login recon commands once a
login is accepted), HTTP admin probes and a form login, and an FTP login sweep,
firing brute-force / spray / scan alerts. Try a manual login too:

```bash
ssh -p 2222 root@127.0.0.1     # any password is accepted; type commands, then exit
```

### Docker

```bash
docker compose up --build        # dashboard on http://127.0.0.1:5000
```

This starts the SSH, HTTP and FTP services and the dashboard in one unprivileged container
with every capability dropped. All ports are published on loopback only, so nothing is
exposed until you edit `compose.yaml`; expose the three service ports if you want real
traffic, never 5000. Events and logs live in named volumes. Behind Docker's port publishing
the source address can be the bridge gateway rather than the attacker: check it on your host
before trusting the per-IP alerts.

## Geolocation

Resolution order per IP, with graceful degradation at every step:

1. **Local** ranges (private / loopback / reserved) are labelled `Local` with no
   lookup.
2. **Offline GeoLite2**: set `GEOIP_DB=/path/to/GeoLite2-City.mmdb` (or
   `--geoip-db`) to resolve country and lat/lon fully offline. The database is
   from MaxMind, is not redistributable, and is **not** included here; download
   your own free copy.
3. **Online** `ip-api.com` (enabled by default, disable with `--no-online`),
   results cached on disk.
4. Otherwise `Unknown`.

Localhost traffic resolves to `Local` (no map marker); public source IPs populate
the origin map.

## Alert heuristics

Sliding-window detectors, all thresholds in `AlertConfig` (`core/config.py`):

| Detector | Trigger |
| --- | --- |
| Brute force | one IP makes more than N login attempts within the window |
| Password spray | one IP tries more than N distinct passwords |
| Service scan | one IP touches more than N distinct services |

Alerts are deduplicated per window, so one sustained attack raises one alert, not
one per packet. These are intentionally simple and explainable, not a production
IDS.

## Data and logs

- `logs/honeypot-YYYYMMDD.jsonl` - append-only structured audit log.
- `data/honeypot.db` - SQLite mirror queried by the dashboard and `cli.py stats`.
- `data/ssh_host_key` - persisted SSH host key (stable fingerprint across restarts).
- `data/geo_cache.json` - cached geolocation results.

These are git-ignored. The fake shell and FTP/HTTP responders never touch the real
filesystem; `cat /etc/passwd` returns a canned fake file.

## Tests

The test and lint tools are dev-only dependencies:

```bash
pip install -r requirements-dev.txt
```

```bash
pytest -q
```

The suite spins each service on an ephemeral `127.0.0.1:0` port and drives it end
to end (asyncssh ships a client, so SSH login + interactive shell are tested for
real), and covers the fake shell, the geolocation fallback chain, every alert
detector, and the JSONL + SQLite persistence. It runs fully unprivileged and
offline.

> Note: if your shell exports a global `PYTHONPATH` (e.g. a ROS/conda setup), run
> commands with `PYTHONPATH=` so the virtualenv stays isolated.

## Dashboard security defaults

Defaults live in `ui/security.py` and are covered by `tests/test_ui_security.py`:

- **Origins**: Socket.IO accepts same-origin connections only. Add explicit origins with `DASHBOARD_ORIGINS=http://host:port,...`; `*` is refused.
- **Secret key**: read from `SECRET_KEY`. If unset, a random per-process key is generated, never a fixed default.
- **Bind**: the dashboard listens on loopback. A non-loopback host is refused unless `DASHBOARD_ALLOW_REMOTE=1` is set, and Werkzeug's dev server is only enabled on loopback, so remote exposure needs a production WSGI server.
