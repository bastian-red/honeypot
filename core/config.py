"""Runtime configuration for the honeypot.

Defaults bind to unprivileged ports so the honeypot runs without root. To expose
it on the real service ports (22/80/21), redirect with iptables/socat (see the
README) or run privileged and override the ports here.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

# Project root, used to anchor the data/ and logs/ directories regardless of the
# working directory the honeypot is launched from.
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@dataclass
class ServiceConfig:
    """Bind settings for one fake service. ``port=0`` disables the service."""

    enabled: bool = True
    host: str = "0.0.0.0"
    port: int = 0


@dataclass
class AlertConfig:
    """Thresholds for the sliding-window alert detectors (see enrich/alerts.py)."""

    window_seconds: float = 60.0
    brute_force_logins: int = 5      # failed/total logins from one IP -> brute force
    spray_passwords: int = 5         # distinct passwords from one IP -> spray
    multi_service: int = 3           # distinct services hit from one IP -> scan


@dataclass
class HoneypotConfig:
    """Top-level configuration aggregating per-service and enrichment settings."""

    ssh: ServiceConfig = field(default_factory=lambda: ServiceConfig(port=2222))
    http: ServiceConfig = field(default_factory=lambda: ServiceConfig(port=8080))
    ftp: ServiceConfig = field(default_factory=lambda: ServiceConfig(port=2121))

    # Persistence locations.
    data_dir: str = field(default_factory=lambda: os.path.join(ROOT, "data"))
    log_dir: str = field(default_factory=lambda: os.path.join(ROOT, "logs"))

    # Geolocation. geoip_db points at a MaxMind GeoLite2-City .mmdb if available;
    # geo_online enables the ip-api.com fallback when the DB is absent.
    geoip_db: str | None = field(
        default_factory=lambda: os.environ.get("GEOIP_DB") or None)
    geo_online: bool = True

    # SSH/FTP login policy. When True, any credentials are accepted (more captured
    # commands / deeper interaction); when False the service always rejects.
    accept_logins: bool = True

    alerts: AlertConfig = field(default_factory=AlertConfig)

    # Persisted SSH host key path so the honeypot presents a stable fingerprint.
    @property
    def host_key_path(self) -> str:
        return os.path.join(self.data_dir, "ssh_host_key")

    @property
    def db_path(self) -> str:
        return os.path.join(self.data_dir, "honeypot.db")

    def ensure_dirs(self) -> None:
        os.makedirs(self.data_dir, exist_ok=True)
        os.makedirs(self.log_dir, exist_ok=True)
