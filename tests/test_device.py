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
        agent.sync(controller)
    assert device.Device(store).cached[0] == policy
