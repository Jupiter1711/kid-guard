import pytest

from agent.cache import Store


def test_retry_after_restart_uses_same_event_key(tmp_path):
    path = tmp_path / "events.db"
    store = Store(path)
    store.event("blocked", {})
    batch = store.pending()
    with pytest.raises(TimeoutError):
        store.flush(lambda *_: (_ for _ in ()).throw(TimeoutError()))
    assert Store(path).pending() == batch


def test_partial_ack_only_removes_matching_events(tmp_path):
    store = Store(tmp_path / "events.db")
    store.event("blocked", {})
    store.event("blocked", {})
    first, second = store.pending()
    store.flush(lambda *_: {"accepted_ids": [first["event_id"], "unknown"]})
    assert store.pending() == [second]


def test_migration_preserves_usage_once(tmp_path):
    path = tmp_path / "cache.db"
    store = Store(path)
    store.migrate({"used_seconds": 80})
    store.put("usage", {"used_seconds": 95})
    Store(path).migrate({"used_seconds": 80})
    assert store.get("usage")["used_seconds"] == 95
