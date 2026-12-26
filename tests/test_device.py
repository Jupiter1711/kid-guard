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
