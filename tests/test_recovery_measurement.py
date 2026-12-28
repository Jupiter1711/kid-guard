from unittest.mock import Mock

import pytest

from agent.ipc import serve
from docs import measure_recovery as probe


def test_probe_reads_service_without_simulating_tray_pulse(monkeypatch):
    token = "a" * 32
    store = Mock()
    store.summary.return_value = {}
    with serve(token, port=0, store=store) as ipc:
        ipc.status = {"online": False, "used_seconds": 35, "day": "2026-12-28"}
        monkeypatch.setattr(probe, "PORT", ipc.server_port)
        assert probe.sample(token) == (False, 35, "2026-12-28")
        assert ipc.pulse == 0
        with pytest.raises(RuntimeError, match="401"):
            probe.sample("b" * 32)


def test_recovery_requires_fresh_online_status(monkeypatch):
    monkeypatch.setattr(probe, "time", Mock(monotonic=Mock(side_effect=[0, 0, 1, 2, 2.25])))
    monkeypatch.setattr(
        probe, "sample", Mock(side_effect=[(None, None, None), (False, 6, "d"), (True, 7, "d")])
    )
    assert probe.wait_for("token", True) == (2.25, 7, "d")
