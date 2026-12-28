import sqlite3
from unittest.mock import Mock

import pytest

from agent import device


def test_rotation_does_not_reuse_consumed_refresh_token(monkeypatch):
    agent = device.Device.__new__(device.Device)
    agent.server = "https://example.test"
    agent.tokens = {
        "device_id": "dev",
        "child_id": 1,
        "access_token": "old",
        "refresh_token": "old-refresh",
    }
    updated = dict(agent.tokens, access_token="new", refresh_token="new-refresh")
    agent.store = Mock()
    agent.store.put.side_effect = [sqlite3.OperationalError("locked"), None]
    send = Mock(side_effect=[device.Unauthorized("token_expired"), updated, {}])
    monkeypatch.setattr(device, "request", send)
    with pytest.raises(sqlite3.OperationalError):
        agent.send("/policy")
    agent.send("/policy")
    assert send.call_args.args[-1] == "new"
    assert agent.store.put.call_count == 2


def test_pending_repair_keeps_original_identity(tmp_path):
    store = device.Store(tmp_path / "agent.db")
    store.put("usage", {"used_seconds": 55})
    tokens = {"child_id": 1, "device_id": "first", "access_token": "a", "refresh_token": "b"}
    server = "https://example.test"
    device.save_pairing(store, server, tokens)
    store.put("device", {"child_id": 1, "revoked": True})
    with pytest.raises(ValueError):
        device.save_pairing(store, server, dict(tokens, child_id=2))
    with pytest.raises(ValueError):
        device.save_pairing(store, "https://other.test", tokens)
    assert store.get("device")["revoked"]
    device.save_pairing(store, server, dict(tokens, device_id="second"))
    assert store.get("device")["device_id"] == "second"
    assert store.get("usage")["used_seconds"] == 55
    store.put("signed", {"policy": {}})
    with pytest.raises(ValueError):
        device.save_pairing(store, server, tokens)


def test_pending_restarts_and_accepts_only_verified_policy(tmp_path, monkeypatch):
    import base64
    import json

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    key = Ed25519PrivateKey.generate()
    pem = tmp_path / "key.pem"
    pem.write_bytes(key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    monkeypatch.setattr(device, "KEY", pem)
    store = device.Store(tmp_path / "db")
    store.put("device", {"child_id": 1, "access_token": "x"})
    policy = {"child_id": 1, "quota_minutes": 5, "version": 1}
    raw = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()
    envelope = {"policy": policy, "kid": "k1", "sig": base64.b64encode(key.sign(raw)).decode()}
    for response in (TimeoutError(), dict(envelope, sig="AAAA"), envelope):
        agent = device.Device(store)
        assert agent.cached is None
        agent.send = Mock(side_effect=[response])
        controller = Mock()
        controller.stop.is_set.side_effect = [False, True]
        agent.wake = Mock()
        agent.sync(controller)
    assert device.Device(store).cached[0] == policy


def test_paused_device_only_sends_alert_and_explicit_requests(tmp_path):
    import threading
    from uuid import uuid4

    agent = device.Device.__new__(device.Device)
    agent.wipe_lock = threading.Lock()
    agent.pending_wipes = set()
    agent.store = device.Store(tmp_path / "db")
    agent.store.event("session_blocked", {})
    agent.store.event("tray_failure", {})
    agent.store.submit({"kind": "extra_time", "id": str(uuid4()), "minutes": 5, "reason": "học"})
    controller = Mock(paused=threading.Event())
    controller.paused.set()
    controller.stop.is_set.side_effect = [False, True]
    agent.cached = ({"version": 1}, None)
    agent.checked = Mock(return_value=agent.cached)
    agent.send = Mock(side_effect=[{}, {"accepted_ids": []}, {"responses": []}])
    agent.wake = Mock()
    agent.sync(controller)
    assert [c.args[0] for c in agent.send.call_args_list] == [
        "/policy",
        "/events/batch",
        "/child-requests/sync",
    ]
    assert [e["type"] for e in agent.send.call_args_list[1].args[1]["events"]] == ["tray_failure"]


@pytest.mark.parametrize(
    "path,body", [("/heartbeat", {}), ("/events/batch", {"events": [{"type": "locked"}]})]
)
def test_pause_during_refresh_prevents_activity_retry(monkeypatch, path, body):
    import threading

    agent = device.Device.__new__(device.Device)
    agent.server = "https://example.test"
    agent.store = Mock()
    agent.tokens = {"device_id": "dev", "child_id": 1, "access_token": "a", "refresh_token": "b"}
    agent.wipe_lock = threading.Lock()
    agent.pending_wipes = set()
    agent.paused = threading.Event()

    def respond(server, url, *args):
        if url == "/token/refresh":
            agent.paused.set()
            return dict(agent.tokens, access_token="new")
        raise device.Unauthorized("token_expired")

    send = Mock(side_effect=respond)
    monkeypatch.setattr(device, "request", send)
    with pytest.raises(OSError):
        agent.send(path, body)
    assert send.call_count == 2
    assert agent.tokens["access_token"] == "new"


def test_received_wipe_blocks_upload_until_durable(tmp_path):
    import threading
    from queue import SimpleQueue

    agent = device.Device.__new__(device.Device)
    agent.store = device.Store(tmp_path / "db")
    agent.wipe_lock = threading.Lock()
    agent.pending_wipes = set()
    agent.inbox = SimpleQueue()
    agent.receive(
        {"server_time": "2026-12-28T12:00:00Z", "commands": [{"id": "w", "type": "wipe_data"}]}
    )
    assert not agent.can_upload()
    with pytest.raises(InterruptedError):
        agent.authorized_request("/child-requests/sync", {})
    agent.store.wipe_activity({"commands": {"seen": ["w"]}})
    assert agent.can_upload()


def test_wipe_during_token_rotation_blocks_retry(monkeypatch):
    import threading
    from queue import SimpleQueue

    agent = device.Device.__new__(device.Device)
    agent.wipe_lock = threading.Lock()
    agent.pending_wipes = set()
    agent.inbox = SimpleQueue()
    agent.store = Mock()
    agent.server = "https://example.test"
    agent.tokens = {"device_id": "dev", "child_id": 1, "access_token": "a", "refresh_token": "b"}

    def respond(server, path, *args):
        if path == "/token/refresh":
            agent.receive(
                {
                    "server_time": "2026-12-28T12:00:00Z",
                    "commands": [{"id": "w", "type": "wipe_data"}],
                }
            )
            return dict(agent.tokens, access_token="new")
        raise device.Unauthorized("token_expired")

    send = Mock(side_effect=respond)
    monkeypatch.setattr(device, "request", send)
    with pytest.raises(InterruptedError):
        agent.send("/child-requests/sync", {"requests": []})
    assert send.call_count == 2
