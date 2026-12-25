from uuid import uuid4

import pytest

from agent.cache import Store


@pytest.mark.parametrize("minutes", [0, 241, True])
def test_reject_invalid_minutes(tmp_path, minutes):
    with pytest.raises(ValueError):
        Store(tmp_path / "test.db").submit(
            {"id": str(uuid4()), "kind": "extra_time", "minutes": minutes, "reason": "Học"}
        )


@pytest.mark.parametrize("minutes", [1, 240])
def test_response_does_not_grant_time_locally(tmp_path, minutes):
    store = Store(tmp_path / "test.db")
    item = {"id": str(uuid4()), "kind": "extra_time", "minutes": minutes, "reason": "Học"}
    store.submit(item)
    store.submit(item)
    assert len(store.requests()) == 1
    store.sync_requests(
        lambda *_: {"responses": [{"id": item["id"], "state": "approved", "message": "Được"}]}
    )
    assert store.requests()[0]["state"] == "approved"
    assert store.get("usage") is None
