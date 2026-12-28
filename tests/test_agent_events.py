from datetime import UTC, datetime, timedelta

from agent.cache import Store
from server import reports
from server.models import DeviceSecurityLog, Event
from tests.conftest import bearer


def test_offline_app_events_reach_server_once_after_d7(tmp_path, client, db, device):
    path = tmp_path / "agent.db"
    store = Store(path)
    store.event("app_start", {"name": "game.exe"})
    store.event("app_stop", {"name": "game.exe", "duration_sec": 75})
    store.event("session_blocked", {})
    store.event("tray_failure", {})

    def send(path, body):
        response = client.post("/api/v1" + path, json=body, headers=bearer(device))
        assert response.status_code == 200
        assert response.json()["rejected"] == []
        return response.json()

    store.flush(send, paused=lambda: True)
    assert db.query(DeviceSecurityLog).one().type == "tray_failure"
    assert db.query(Event).count() == 0
    assert len(store.pending()) == 3

    def lost_ack(path, body):
        send(path, body)
        return {"accepted_ids": []}

    store.flush(lost_ack)
    Store(path).flush(send)
    assert store.pending() == []
    report = reports.build(db, device["child_id"], "7d")
    assert report["top_apps"] == [{"name": "game.exe", "value": 75, "percent": 100}]
    rows = db.query(Event).order_by(Event.id).all()
    assert [(row.type, row.subject, row.duration_sec) for row in rows] == [
        ("app_start", "game.exe", None),
        ("app_stop", "game.exe", 75),
        ("locked", None, None),
    ]


def test_server_accepts_extreme_clock_and_duration_without_losing_alerts(
    tmp_path, client, db, device
):
    store = Store(tmp_path / "agent.db")
    now = datetime.now(UTC)
    future = now + timedelta(days=36500)
    store.insert_event(store.make_event("tray_failure", {}, future))
    store.event("clock_changed", {"value": -(2**32)})
    store.event("app_stop", {"name": "game.exe", "duration_sec": 90000})

    def send(path, body):
        response = client.post("/api/v1" + path, json=body, headers=bearer(device))
        assert response.json()["rejected"] == []
        return response.json()

    store.flush(send, paused=lambda: True, server_date=now)
    assert db.query(DeviceSecurityLog).one().ts == now.replace(tzinfo=None)
    store.flush(send, server_date=now)
    assert db.query(DeviceSecurityLog).filter_by(type="clock_changed").one().value == -(2**31 - 1)
    assert db.query(Event).one().duration_sec == 86400
    assert not store.pending()
