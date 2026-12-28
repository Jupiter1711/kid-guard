import time
from datetime import timedelta

import pytest
from starlette.websockets import WebSocketDisconnect

from server.crud import save_policy
from server.models import Child, Command, DeviceToken
from server.realtime import hub
from server.seed import default_policy
from tests.conftest import assert_private, bearer, login_as, text_of
from tests.test_child_requests import item, pending, sync
from tests.test_heartbeat import beat


def connect(client, device):
    return client.websocket_connect("/api/v1/ws", headers=bearer(device))


def close_of(ws):
    with pytest.raises(WebSocketDisconnect) as caught:
        while True:
            ws.receive_json()
    return caught.value.code, caught.value.reason


def test_command_is_pushed_within_five_seconds(client, device):
    url = f"/api/v1/devices/{device['device_id']}/commands"
    with connect(client, device) as ws:
        assert ws.receive_json()["commands"] == []
        started = time.monotonic()
        created = client.post(url, json={"type": "lock_now"}).json()
        [command] = ws.receive_json()["commands"]
        assert time.monotonic() - started < 5
        assert (command["id"], command["type"]) == (created["id"], "lock_now")
    assert beat(client, device, acked_commands=[created["id"]]).json()["commands"] == []


def test_waiting_commands_arrive_on_connect_and_by_heartbeat(client, device):
    url = f"/api/v1/devices/{device['device_id']}/commands"
    created = client.post(url, json={"type": "add_minutes", "value": 15}).json()
    with connect(client, device) as ws:
        assert [c["id"] for c in ws.receive_json()["commands"]] == [created["id"]]
    assert [c["id"] for c in beat(client, device).json()["commands"]] == [created["id"]]


def test_new_policy_and_approval_are_pushed(client, db, device):
    with connect(client, device) as ws:
        assert ws.receive_json()["policy_version"] == 0
        save_policy(db, db.get(Child, device["child_id"]), default_policy(), None, None)
        assert ws.receive_json()["policy_version"] == 1
        sync(client, device, item())
        request_id = pending(client)[0]["request_id"]
        client.post(f"/api/v1/child-requests/{request_id}/decision", json={"decision": "approve"})
        assert ws.receive_json()["commands"][0]["value"] == 15


def test_bad_or_expired_token_is_closed_with_reason(client, db, device):
    for headers in ({}, {"Authorization": "Bearer sai"}):
        with client.websocket_connect("/api/v1/ws", headers=headers) as ws:
            assert close_of(ws) == (4401, "invalid_token")
    for token in db.query(DeviceToken).filter_by(kind="access"):
        token.expires_at -= timedelta(minutes=16)
    db.commit()
    with connect(client, device) as ws:
        assert close_of(ws) == (4401, "token_expired")


def test_revoking_device_closes_connection(client, device):
    with connect(client, device) as ws:
        ws.receive_json()
        assert client.delete(f"/api/v1/devices/{device['device_id']}").status_code == 204
        assert close_of(ws) == (4401, "revoked")


def test_new_connection_replaces_old_one(client, device):
    with connect(client, device) as old:
        old.receive_json()
        with connect(client, device) as new:
            new.receive_json()
            assert close_of(old) == (4409, "replaced")
            client.post(f"/api/v1/devices/{device['device_id']}/commands", json={"type": "unlock"})
            assert new.receive_json()["commands"][0]["type"] == "unlock"
    assert not hub.is_connected(device["device_id"])


def test_other_family_cannot_push_to_device(client, device):
    login_as(client, "b@example.test")
    with connect(client, device) as ws:
        ws.receive_json()
        r = client.post(
            f"/api/v1/devices/{device['device_id']}/commands", json={"type": "lock_now"}
        )
        assert r.status_code == 404
    assert beat(client, device).json()["commands"] == []


def test_dashboard_buttons_push_commands(client, device):
    url = f"/devices/{device['device_id']}/commands"
    form = {"csrf_token": client.headers["X-CSRF-Token"]}
    with connect(client, device) as ws:
        ws.receive_json()
        assert "Đã gửi lệnh khóa máy" in text_of(client.post(url, data=form | {"type": "lock_now"}))
        assert ws.receive_json()["commands"][0]["type"] == "lock_now"
    client.post(url, data=form | {"type": "add_minutes"})
    assert beat(client, device).json()["commands"][1]["value"] == 15


def test_dashboard_buttons_are_private(client, db, device):
    url = f"/devices/{device['device_id']}/commands"
    assert_private(client, writes=[url], form={"type": "lock_now"})
    assert db.query(Command).count() == 0
