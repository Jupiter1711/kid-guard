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


@pytest.mark.parametrize("count", [10, 60])
def test_pause_filters_before_batch_and_resumes_without_loss(tmp_path, count):
    path = tmp_path / "queue.db"
    store = Store(path)
    ids = []
    for _ in range(count):
        event = store.make_event("session_blocked", {})
        ids.append(event["event_id"])
        store.insert_event(event)
    before = store.pending()
    store.event("tray_failure", {})
    store = Store(path)

    def alert_only(_, body):
        assert [e["type"] for e in body["events"]] == ["tray_failure"]
        return {"accepted_ids": [body["events"][0]["event_id"], before[0]["event_id"]]}

    store.flush(alert_only, paused=lambda: True)
    assert store.pending() == before
    store.flush(lambda *_: {"accepted_ids": [e["event_id"] for e in before[:6]]})
    with pytest.raises(TimeoutError):
        store.flush(lambda *_: (_ for _ in ()).throw(TimeoutError()))
    store = Store(path)
    assert store.pending()[: len(before) - 6] == before[6:]
    remaining = []

    def accept(_, body):
        remaining.extend(e["event_id"] for e in body["events"])
        return {"accepted_ids": [e["event_id"] for e in body["events"]]}

    for _ in range(2):
        store.flush(accept)
    assert remaining == ids[6:]
    assert not store.pending()


def test_permanent_rejections_do_not_starve_next_batch(tmp_path):
    store = Store(tmp_path / "queue.db")
    for _ in range(50):
        store.event("session_blocked", {})
    store.event("app_start", {"name": "editor.exe"})

    def reject(_, body):
        return {
            "accepted_ids": [],
            "rejected": [{"event_id": e["event_id"], "reason": "too_old"} for e in body["events"]],
        }

    store.flush(reject)
    assert [e["kind"] for e in store.pending()] == ["app_start"]
