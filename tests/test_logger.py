import json
import os

from core.events import Alert, Event
from core.logger import HoneypotStore


def _store(tmp_path):
    return HoneypotStore(str(tmp_path / "honeypot.db"), str(tmp_path / "logs"))


def test_event_written_to_jsonl_and_sqlite(tmp_path):
    store = _store(tmp_path)
    ev = Event(
        service="ssh",
        event="login",
        src_ip="1.2.3.4",
        src_port=5555,
        data={"username": "root", "password": "toor"},
        geo={"country": "Narnia", "lat": 1.0, "lon": 2.0},
    )
    store.record_event(ev)

    logs = os.listdir(tmp_path / "logs")
    assert len(logs) == 1
    with open(tmp_path / "logs" / logs[0], encoding="utf-8") as fh:
        rec = json.loads(fh.readline())
    assert rec["type"] == "event"
    assert rec["data"]["password"] == "toor"

    recent = store.recent_events()
    assert recent[-1]["src_ip"] == "1.2.3.4"
    store.close()


def test_stats_aggregates_top_values(tmp_path):
    store = _store(tmp_path)
    for _i in range(3):
        store.record_event(
            Event(
                service="ssh",
                event="login",
                src_ip="8.8.8.8",
                src_port=1,
                data={"username": "root", "password": "123"},
                geo={"country": "Testland"},
            )
        )
    store.record_event(
        Event(
            service="http",
            event="request",
            src_ip="9.9.9.9",
            src_port=2,
            data={"path": "/admin"},
            geo={"country": "Testland"},
        )
    )
    s = store.stats()
    assert s["total"] == 4
    assert s["unique_ips"] == 2
    assert s["per_service"]["ssh"] == 3
    assert s["top_ips"][0] == {"value": "8.8.8.8", "count": 3}
    assert s["top_passwords"][0]["value"] == "123"
    assert {"value": "Testland", "count": 4} in s["countries"]
    store.close()


def test_geo_points_extracted_for_mappable_ips(tmp_path):
    store = _store(tmp_path)
    store.record_event(
        Event(
            service="ssh",
            event="connect",
            src_ip="1.1.1.1",
            src_port=1,
            geo={"country": "X", "lat": 10.0, "lon": 20.0},
        )
    )
    store.record_event(
        Event(
            service="ssh",
            event="connect",
            src_ip="2.2.2.2",
            src_port=1,
            geo={"country": "Local", "lat": None, "lon": None},
        )
    )
    s = store.stats()
    points = s["geo_points"]
    assert len(points) == 1
    assert points[0]["src_ip"] == "1.1.1.1"
    store.close()


def test_alert_persisted(tmp_path):
    store = _store(tmp_path)
    store.record_alert(Alert(kind="brute_force", src_ip="6.6.6.6", detail="too many", count=9))
    alerts = store.recent_alerts()
    assert alerts[-1]["kind"] == "brute_force"
    assert alerts[-1]["count"] == 9
    store.close()
