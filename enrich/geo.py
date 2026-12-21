"""Attacker geolocation with a graceful fallback chain.

Resolution order for an IP:

1. Private / loopback / reserved ranges -> resolved locally as "Local" (no lookup).
2. A MaxMind GeoLite2-City database, if a path was configured and opens cleanly.
3. The free ip-api.com HTTP endpoint, if online lookups are enabled.
4. Otherwise "Unknown".

Every successful or failed lookup is cached in memory (and optionally on disk) so
a noisy attacker IP is only resolved once. Any error degrades to "Unknown" rather
than propagating, because geolocation must never take a service down.
"""

from __future__ import annotations

import ipaddress
import json
import os
import threading
from typing import Any, Optional

UNKNOWN: dict[str, Any] = {"country": "Unknown", "country_code": None, "lat": None, "lon": None}


class GeoResolver:
    def __init__(
        self, db_path: Optional[str] = None, online: bool = True, cache_path: Optional[str] = None
    ) -> None:
        self.online = online
        self.cache_path = cache_path
        self._lock = threading.Lock()
        self._cache: dict[str, dict[str, Any]] = {}
        self._reader: Any = None  # geoip2.database.Reader when a DB loads
        if db_path:
            try:
                import geoip2.database

                self._reader = geoip2.database.Reader(db_path)
            except Exception:
                # Missing/corrupt DB is non-fatal; we fall through to online/local.
                self._reader = None
        if cache_path and os.path.exists(cache_path):
            try:
                with open(cache_path, encoding="utf-8") as fh:
                    self._cache = json.load(fh)
            except Exception:
                self._cache = {}

    def lookup(self, ip: str) -> dict[str, Any]:
        with self._lock:
            if ip in self._cache:
                return self._cache[ip]

        result = self._resolve(ip)

        with self._lock:
            self._cache[ip] = result
            self._persist_cache()
        return result

    # -- resolution stages ------------------------------------------------------

    def _resolve(self, ip: str) -> dict[str, Any]:
        local = self._local(ip)
        if local is not None:
            return local
        if self._reader is not None:
            db = self._from_db(ip)
            if db is not None:
                return db
        if self.online:
            api = self._from_api(ip)
            if api is not None:
                return api
        return dict(UNKNOWN)

    @staticmethod
    def _local(ip: str) -> Optional[dict[str, Any]]:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return dict(UNKNOWN)
        if (
            addr.is_private
            or addr.is_loopback
            or addr.is_reserved
            or addr.is_link_local
            or addr.is_multicast
        ):
            return {"country": "Local", "country_code": "LO", "lat": None, "lon": None}
        return None

    def _from_db(self, ip: str) -> Optional[dict[str, Any]]:
        if self._reader is None:
            return None
        try:
            resp = self._reader.city(ip)
            return {
                "country": resp.country.name or "Unknown",
                "country_code": resp.country.iso_code,
                "lat": resp.location.latitude,
                "lon": resp.location.longitude,
            }
        except Exception:
            return None

    def _from_api(self, ip: str) -> Optional[dict[str, Any]]:
        try:
            import requests

            r = requests.get(
                f"http://ip-api.com/json/{ip}",
                params={"fields": "status,country,countryCode,lat,lon"},
                timeout=3,
            )
            j = r.json()
            if j.get("status") != "success":
                return None
            return {
                "country": j.get("country") or "Unknown",
                "country_code": j.get("countryCode"),
                "lat": j.get("lat"),
                "lon": j.get("lon"),
            }
        except Exception:
            return None

    def _persist_cache(self) -> None:
        if not self.cache_path:
            return
        try:
            with open(self.cache_path, "w", encoding="utf-8") as fh:
                json.dump(self._cache, fh)
        except Exception:
            pass

    def close(self) -> None:
        if self._reader is not None:
            self._reader.close()
