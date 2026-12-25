from datetime import UTC, datetime, timedelta

from server.crud import save_policy
from server.models import AuditLog, Command, Device, DeviceStatus
from server.seed import default_policy


def pair(client, child_id, fingerprint="d" * 64):
    code = client.post("/api/v1/pairing-codes", json={"child_id": child_id}).json()["code"]
    r = client.post(
        "/api/v1/enroll",
        json={"code": code, "device_name": "PC", "fingerprint": fingerprint},
    )
    return r.json()


def beat(client, dev, **overrides):
    body = {
        "policy_version": 1,
        "used_sec_today": 600,
        "state": "active",
        "agent_time": datetime.now(UTC).isoformat(),
        "acked_commands": [],
    }
    body.update(overrides)
    return client.post(
        "/api/v1/heartbeat",
        json=body,
        headers={"Authorization": f"Bearer {dev['access_token']}"},
    )


def test_heartbeat_basic_response(client, db, two_families):
    a, _ = two_families
    child = a.children[0]
    save_policy(db, child, default_policy(), a.id, None)
    dev = pair(client, child.id)
    r = beat(client, dev)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["server_time"].endswith("Z")
    assert body["policy_version"] == 1
    assert body["commands"] == []
    assert body["next_heartbeat_sec"] == 60


def test_heartbeat_reports_newer_policy_version(client, db, two_families):
    a, _ = two_families
    child = a.children[0]
    save_policy(db, child, default_policy(), a.id, None)
    dev = pair(client, child.id)
    save_policy(db, child, default_policy(), a.id, None)  # phụ huynh lưu lần 2
    assert beat(client, dev, policy_version=1).json()["policy_version"] == 2


def test_child_without_policy_gets_version_0(client, two_families):
    a, _ = two_families
    dev = pair(client, a.children[1].id)
    assert beat(client, dev).json()["policy_version"] == 0


def test_heartbeat_saves_status_and_clock_skew(client, db, two_families):
    a, _ = two_families
    dev = pair(client, a.children[0].id)
    three_hours_ago = datetime.now(UTC) - timedelta(hours=3)  # trẻ lùi đồng hồ 3 giờ
    beat(client, dev, state="locked", used_sec_today=1234, agent_time=three_hours_ago.isoformat())
    db.expire_all()
    status = db.get(DeviceStatus, dev["device_id"])
    assert status.state == "locked"
    assert status.used_sec_today == 1234
    assert -3 * 3600 - 60 < status.clock_skew_sec < -3 * 3600 + 60
    assert db.get(Device, dev["device_id"]).last_seen_at is not None


def test_command_delivered_until_acked(client, db, two_families):
    a, _ = two_families
    dev = pair(client, a.children[0].id)
    r = client.post(
        f"/api/v1/devices/{dev['device_id']}/commands",
        json={"type": "add_minutes", "value": 15},
    )
    assert r.status_code == 201, r.text
    cmd_id = r.json()["id"]

    first = beat(client, dev).json()["commands"]
    assert [(c["id"], c["type"], c["value"]) for c in first] == [(cmd_id, "add_minutes", 15)]
    assert beat(client, dev).json()["commands"][0]["id"] == cmd_id  # chưa ack thì gửi lại
    assert beat(client, dev, acked_commands=[cmd_id]).json()["commands"] == []
    assert db.query(AuditLog).filter_by(action="command.add_minutes").count() == 1


def test_device_cannot_ack_other_devices_command(client, db, two_families):
    a, _ = two_families
    dev1 = pair(client, a.children[0].id)
    dev2 = pair(client, a.children[1].id, fingerprint="e" * 64)
    cmd_id = client.post(
        f"/api/v1/devices/{dev2['device_id']}/commands", json={"type": "lock_now"}
    ).json()["id"]
    beat(client, dev1, acked_commands=[cmd_id, "garbage", "cmd_x"])
    assert beat(client, dev2).json()["commands"][0]["id"] == cmd_id


def test_old_commands_expire(client, db, two_families):
    a, _ = two_families
    dev = pair(client, a.children[0].id)
    client.post(f"/api/v1/devices/{dev['device_id']}/commands", json={"type": "lock_now"})
    cmd = db.query(Command).one()
    cmd.created_at -= timedelta(hours=25)
    db.commit()
    assert beat(client, dev).json()["commands"] == []


def test_command_validation(client, two_families):
    a, _ = two_families
    dev = pair(client, a.children[0].id)
    url = f"/api/v1/devices/{dev['device_id']}/commands"
    assert client.post(url, json={"type": "add_minutes"}).status_code == 422
    assert client.post(url, json={"type": "lock_now", "value": 5}).status_code == 422
    assert client.post(url, json={"type": "add_minutes", "value": 999}).status_code == 422
    assert client.post(url, json={"type": "format_disk"}).status_code == 422


def test_cannot_command_other_parents_device(client, two_families, monkeypatch):
    _, b = two_families
    monkeypatch.setenv("OGK_DEV_PARENT_EMAIL", "b@example.test")
    dev_b = pair(client, b.children[0].id)
    monkeypatch.setenv("OGK_DEV_PARENT_EMAIL", "a@example.test")
    r = client.post(f"/api/v1/devices/{dev_b['device_id']}/commands", json={"type": "unlock"})
    assert r.status_code == 404


def test_revoked_device_heartbeat_401(client, two_families):
    a, _ = two_families
    dev = pair(client, a.children[0].id)
    client.delete(f"/api/v1/devices/{dev['device_id']}")
    r = beat(client, dev)
    assert r.status_code == 401
    assert r.json()["error"] == "revoked"


def test_heartbeat_rejects_bad_state(client, two_families):
    a, _ = two_families
    dev = pair(client, a.children[0].id)
    assert beat(client, dev, state="hacked").status_code == 422
    assert beat(client, dev, used_sec_today=-5).status_code == 422
