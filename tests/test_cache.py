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


def test_local_summary_survives_ack_and_does_not_cross_days(tmp_path):
    store = Store(tmp_path / "events.db")
    store.record_block("2026-12-22", "Trò chơi")
    store.record_block("2026-12-22", "Trò chơi")
    store.record_block("2026-12-23", "Ngoài lịch")
    store.flush(lambda _, body: {"accepted_ids": [e["event_id"] for e in body["events"]]})
    assert store.summary("2026-12-22") == {"Trò chơi": 2}
    assert store.summary("2026-12-23") == {"Ngoài lịch": 1}
