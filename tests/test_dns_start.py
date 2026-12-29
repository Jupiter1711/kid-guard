"""Phần DNS khởi động chậm không được làm service ngừng tính giờ và khóa máy."""

import threading
from unittest.mock import Mock

import pytest

from agent import dns_service
from tests.test_service import service

POLICY = {"version": 1, "quota_minutes": 1, "blocked_domains": ["slow.example"]}


@pytest.fixture
def slow(tmp_path, monkeypatch):
    """DNS chỉ khởi động xong khi `release` được bật."""
    release = threading.Event()
    done = threading.Event()
    calls = []

    def start():
        calls.append("start")
        assert release.wait(10)
        calls.append("ready")
        done.set()

    runtime = Mock(spec=dns_service.DNSProxyRuntime, cache_path=tmp_path / "cache.json")
    runtime.start = start
    runtime.stop = lambda: calls.append("stop")
    controller = service.Controller({"policy": POLICY, "used_seconds": 60, "day": "2026-12-29"})
    monkeypatch.setattr(controller, "poll_loop", lambda: None)
    monkeypatch.setattr(service, "DNS_WAIT_SECONDS", 0.01)
    monkeypatch.setattr(service, "active_child", lambda: (1, 0))
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)
    monkeypatch.setattr(service, "disconnect_child", lambda _: calls.append("lock"))
    monkeypatch.setattr(
        service, "sync_dns_policy", lambda *_: calls.append("rules") or (None, None)
    )
    ipc = Mock(pulse=0)

    def run(tick):
        monkeypatch.setattr(controller.stop, "wait", tick)
        store = service.Store(tmp_path / "agent.db")
        service.run(
            controller, store, ipc, saved_time="2026-12-29T10:00:00+07:00", dns_runtime=runtime
        )

    return Mock(run=run, controller=controller, release=release, done=done, calls=calls, ipc=ipc)


def test_child_is_locked_while_dns_is_still_starting(slow):
    def tick(_):
        if "lock" not in slow.calls:
            assert slow.ipc.status["title"] == "Hết giờ"
            slow.controller.over_since -= 61
        elif not slow.release.is_set():
            assert "rules" not in slow.calls
            slow.release.set()
            assert slow.done.wait(10)
        elif "rules" in slow.calls:
            slow.controller.stop.set()

    slow.run(tick)
    calls = [name for i, name in enumerate(slow.calls) if name not in slow.calls[:i]]
    assert calls == ["start", "lock", "ready", "rules", "stop"]
    assert slow.calls.count("start") == 1


def test_stopping_early_waits_for_dns_before_restoring_it(slow):
    def tick(_):
        slow.controller.stop.set()
        threading.Timer(0.2, slow.release.set).start()

    slow.run(tick)
    assert slow.calls == ["start", "ready", "stop"]


def test_unexpected_dns_error_still_stops_the_service():
    starter = service.DnsStarter(Mock(start=Mock(side_effect=ValueError("bad"))))
    with pytest.raises(ValueError, match="bad"):
        for _ in range(500):
            starter.poll()
            threading.Event().wait(0.01)
    starter.stop()
