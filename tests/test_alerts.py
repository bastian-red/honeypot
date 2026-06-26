from core.config import AlertConfig
from core.events import Event
from enrich.alerts import AlertEngine


def _login(ip, password, ts, service="ssh"):
    return Event(service=service, event="login", src_ip=ip, src_port=1234,
                 data={"username": "root", "password": password}, ts=ts)


def test_brute_force_fires_at_threshold():
    engine = AlertEngine(AlertConfig(brute_force_logins=5, window_seconds=60))
    alerts = []
    for i in range(5):
        alerts += engine.feed(_login("1.2.3.4", f"pw{i}", ts=100 + i))
    kinds = {a.kind for a in alerts}
    assert "brute_force" in kinds
    brute = next(a for a in alerts if a.kind == "brute_force")
    assert brute.src_ip == "1.2.3.4"
    assert brute.count >= 5


def test_below_threshold_does_not_fire():
    engine = AlertEngine(AlertConfig(brute_force_logins=5, spray_passwords=99,
                                     multi_service=99))
    alerts = []
    for i in range(4):
        alerts += engine.feed(_login("9.9.9.9", f"pw{i}", ts=100 + i))
    assert all(a.kind != "brute_force" for a in alerts)


def test_old_events_fall_out_of_window():
    engine = AlertEngine(AlertConfig(brute_force_logins=3, window_seconds=10,
                                     spray_passwords=99, multi_service=99))
    alerts = []
    # Spread attempts 20s apart so no 3 fall within the 10s window.
    for i in range(5):
        alerts += engine.feed(_login("5.5.5.5", f"pw{i}", ts=100 + i * 20))
    assert all(a.kind != "brute_force" for a in alerts)


def test_password_spray_detected():
    engine = AlertEngine(AlertConfig(spray_passwords=3, brute_force_logins=99,
                                     multi_service=99))
    alerts = []
    for i in range(3):
        alerts += engine.feed(_login("7.7.7.7", f"distinct{i}", ts=100 + i))
    assert any(a.kind == "password_spray" for a in alerts)


def test_multi_service_scan_detected():
    engine = AlertEngine(AlertConfig(multi_service=3, brute_force_logins=99,
                                     spray_passwords=99))
    alerts = []
    for i, svc in enumerate(("ssh", "http", "ftp")):
        ev = Event(service=svc, event="connect", src_ip="3.3.3.3",
                   src_port=1, data={}, ts=100 + i)
        alerts += engine.feed(ev)
    assert any(a.kind == "service_scan" for a in alerts)


def test_duplicate_alerts_suppressed_within_window():
    engine = AlertEngine(AlertConfig(brute_force_logins=3, window_seconds=60,
                                     spray_passwords=99, multi_service=99))
    alerts = []
    for i in range(8):
        alerts += engine.feed(_login("4.4.4.4", "same", ts=100 + i))
    brute = [a for a in alerts if a.kind == "brute_force"]
    assert len(brute) == 1
