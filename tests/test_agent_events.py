from datetime import UTC, datetime, timedelta

from agent.cache import Store
from server import reports
from server.crud import latest_policy
from server.models import DeviceSecurityLog, Event
from tests.conftest import bearer
from tests.test_service import service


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


def test_every_agent_event_tells_which_policy_was_in_force(tmp_path, client, db, child, device):
    policy = latest_policy(db, child.id)
    controller = service.Controller({"policy": {**policy.body, "version": policy.version}})
    store = Store(tmp_path / "agent.db")
    writes = service.PendingWrites(store, controller)
    writes.event("app_start", {"name": "game.exe"})
    writes.event("app_stop", {"name": "game.exe", "duration_sec": 75})
    writes.event("blocked_app", {"name": "game.exe"})
    writes.event("quota_warning", {})
    writes.event("session_blocked", {})
    writes.event("blocked_domain", {"subject": "example.com", "policy_version": 99})
    assert writes.flush()

    def send(path, body):
        response = client.post("/api/v1" + path, json=body, headers=bearer(device))
        assert response.json()["rejected"] == []
        return response.json()

    store.flush(send)
    rows = {row.type: row.policy_id for row in db.query(Event)}
    # The DNS filter reports its own version, which wins over the service's.
    assert rows.pop("blocked_domain") is None
    assert rows == dict.fromkeys(
        ["app_start", "app_stop", "blocked_app", "quota_warning", "locked"], policy.id
    )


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
