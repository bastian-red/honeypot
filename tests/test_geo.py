from enrich.geo import GeoResolver


def test_private_addresses_resolved_locally_without_network():
    geo = GeoResolver(db_path=None, online=False)
    for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.9"):
        result = geo.lookup(ip)
        assert result["country"] == "Local"
        assert result["country_code"] == "LO"


def test_public_ip_unknown_when_no_db_and_offline():
    geo = GeoResolver(db_path=None, online=False)
    result = geo.lookup("8.8.8.8")
    assert result["country"] == "Unknown"


def test_invalid_ip_is_unknown():
    geo = GeoResolver(db_path=None, online=False)
    assert geo.lookup("not-an-ip")["country"] == "Unknown"


def test_lookup_is_cached(monkeypatch):
    geo = GeoResolver(db_path=None, online=False)
    calls = {"n": 0}
    real = geo._resolve

    def counting(ip):
        calls["n"] += 1
        return real(ip)

    monkeypatch.setattr(geo, "_resolve", counting)
    geo.lookup("8.8.8.8")
    geo.lookup("8.8.8.8")
    assert calls["n"] == 1


def test_cache_persists_to_disk(tmp_path):
    cache = tmp_path / "geo.json"
    geo = GeoResolver(db_path=None, online=False, cache_path=str(cache))
    geo.lookup("10.0.0.1")
    assert cache.exists()
    reloaded = GeoResolver(db_path=None, online=False, cache_path=str(cache))
    assert "10.0.0.1" in reloaded._cache
