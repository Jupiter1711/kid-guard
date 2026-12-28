from datetime import timedelta

from server import privacy
from server.crud import get_child_of_parent
from server.models import (
    AuditLog,
    ChildRequest,
    Command,
    DailyUsage,
    Device,
    DeviceSecurityLog,
    DeviceStatus,
    DeviceToken,
    Event,
    EventReceipt,
    utcnow,
)
from tests.conftest import assert_private, login_as, text_of
from tests.test_child_requests import item, sync
from tests.test_events import ago, event, send
from tests.test_heartbeat import beat


def test_purge_removes_only_rows_older_than_90_days(client, db, device):
    send(client, device, event(), event("tray_failure"))
    sync(client, device, item("false_block"))
    beat(client, device)
    privacy.purge_expired(db, utcnow() + timedelta(days=89))
    assert db.query(Event).count() == 2
    assert db.query(DeviceToken).count() == 2

    privacy.purge_expired(db, utcnow() + timedelta(days=92))
    for model in (Event, DeviceSecurityLog, EventReceipt, ChildRequest, DailyUsage, AuditLog):
        assert db.query(model).count() == 0, model


def test_purge_forgets_silent_and_revoked_devices(client, db, device):
    beat(client, device)
    privacy.purge_expired(db, utcnow() + timedelta(days=92))
    assert db.query(DeviceStatus).count() == 0
    assert db.query(Device).count() == 1

    login_as(client, "a@example.test")
    assert client.delete(f"/api/v1/devices/{device['device_id']}").status_code == 204
    privacy.purge_expired(db, utcnow() + timedelta(days=89))
    assert db.query(Device).count() == 1
    privacy.purge_expired(db, utcnow() + timedelta(days=92))
    assert db.query(Device).count() == 0


def test_wipe_clears_server_and_tells_agent(client, db, device, two_families):
    a, _ = two_families
    ask, late = item("false_block"), event(ts=ago(minutes=5))
    send(client, device, event(), event("clock_changed", value=60))
    sync(client, device, ask)
    beat(client, device)

    child = get_child_of_parent(db, a.id, device["child_id"])
    privacy.wipe_child(db, child, a.id, "10.0.0.1")
    db.expire_all()
    for model in (Event, DeviceSecurityLog, ChildRequest, DailyUsage, DeviceStatus):
        assert db.query(model).count() == 0, model
    entry = db.query(AuditLog).filter_by(action="data.wipe").one()
    assert (entry.parent_id, entry.ip) == (a.id, "10.0.0.1")

    assert [c["type"] for c in beat(client, device).json()["commands"]] == ["wipe_data"]
    assert send(client, device, late).json()["rejected"][0]["reason"] == "wiped"
    assert sync(client, device, ask).json()["responses"][0]["state"] == "rejected"
    assert db.query(Event).count() == db.query(ChildRequest).count() == 0


def test_wipe_waits_for_a_device_that_was_off(client, db, device, two_families):
    a, _ = two_families
    client.post(f"/api/v1/devices/{device['device_id']}/commands", json={"type": "lock_now"})
    privacy.wipe_child(db, get_child_of_parent(db, a.id, device["child_id"]), a.id, None)
    for command in db.query(Command):
        command.created_at -= timedelta(days=29)
    db.commit()

    (wipe,) = beat(client, device).json()["commands"]  # lệnh khóa cũ thì đã hết hạn
    assert wipe["type"] == "wipe_data"
    assert beat(client, device, acked_commands=[wipe["id"]]).json()["commands"] == []


def test_wipe_leaves_siblings_alone(client, db, device, two_families):
    a, _ = two_families
    send(client, device, event())
    privacy.wipe_child(db, a.children[1], a.id, None)
    assert db.query(Event).count() == 1


def test_wipe_needs_the_child_name(client, db, child, device):
    send(client, device, event())
    form = {"csrf_token": client.headers["X-CSRF-Token"], "confirm_name": "Sai"}
    assert "chưa xóa gì" in text_of(client.post(f"/children/{child.id}/wipe", data=form))
    assert db.query(Event).count() == 1
    form["confirm_name"] = " an "
    assert "Đã xóa dữ liệu" in text_of(client.post(f"/children/{child.id}/wipe", data=form))
    assert db.query(Event).count() == 0


def test_wipe_is_private(client, db, child, device):
    send(client, device, event())
    assert_private(client, writes=[f"/children/{child.id}/wipe"], form={"confirm_name": child.name})
    assert db.query(Event).count() == 1
