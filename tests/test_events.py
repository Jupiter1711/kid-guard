from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from server.crud import save_policy
from server.events import registrable_domain
from server.models import DeviceSecurityLog, Event, Policy
from server.seed import default_policy
from tests.conftest import bearer


def ago(**delta):
    return (datetime.now(UTC) - timedelta(**delta)).isoformat()


def event(kind="blocked_app", **fields):
    base = {"event_id": str(uuid4()), "type": kind, "ts": ago(minutes=1)}
    if kind in ("app_start", "app_stop", "blocked_app"):
        base["subject"] = "game.exe"
    if kind == "app_stop":
        base["duration_sec"] = 60
    return base | fields


def send(client, device, *events):
    return client.post("/api/v1/events/batch", json={"events": events}, headers=bearer(device))


def test_event_stored_with_exactly_the_seven_fields(client, db, device, two_families):
    child = two_families[0].children[0]
    save_policy(db, child, default_policy(), None, None)
    item = event("app_stop", duration_sec=1260, policy_version=1, title="Bài tập.docx - Word")
    assert send(client, device, item).json() == {"accepted_ids": [item["event_id"]], "rejected": []}
    row = db.query(Event).one()
    assert (row.device_id, row.child_id) == (device["device_id"], child.id)
    assert (row.type, row.subject, row.duration_sec) == ("app_stop", "game.exe", 1260)
    assert row.policy_id == db.query(Policy).one().id
    columns = {c.name for c in Event.__table__.columns} - {"id"}
    assert columns == {
        "ts",
        "device_id",
        "child_id",
        "type",
        "subject",
        "duration_sec",
        "policy_id",
    }


def test_resending_a_batch_does_not_count_twice(client, db, device):
    items = [event(), event("clock_changed", value=-10800)]
    first = send(client, device, *items).json()
    again = send(client, device, *items, items[0]).json()
    assert first["accepted_ids"] == [e["event_id"] for e in items]
    assert set(again["accepted_ids"]) == set(first["accepted_ids"])
    assert again["rejected"] == []
    assert db.query(Event).count() == 1
    assert db.query(DeviceSecurityLog).one().value == -10800


def test_one_bad_event_does_not_block_the_batch(client, db, device):
    good = event()
    bad = {
        "bad_type": event("session_blocked"),
        "bad_subject": event(subject="C:\\Users\\be\\game.exe"),
        "bad_ts": event(ts=(datetime.now(UTC) + timedelta(hours=3)).isoformat()),
        "bad_duration": event("app_stop", duration_sec=90000),
        "bad_value": event("clock_changed", value="nhiều"),
        "too_old": event(ts=ago(days=91)),
    }
    body = send(client, device, *bad.values(), good).json()
    assert body["accepted_ids"] == [good["event_id"]]
    assert {r["event_id"]: r["reason"] for r in body["rejected"]} == {
        e["event_id"]: reason for reason, e in bad.items()
    }
    assert db.query(Event).count() == 1


@pytest.mark.parametrize(
    "ts", [None, "hôm qua", "2026-12-28T12:00:00", "0001-01-01T00:00:00+14:00"]
)
def test_unusable_timestamps_are_rejected(client, device, ts):
    assert send(client, device, event(ts=ts)).json()["rejected"][0]["reason"] == "bad_ts"


@pytest.mark.parametrize("kind", ["unlock_request", "override_granted"])
def test_agent_cannot_write_server_side_types(client, device, kind):
    assert send(client, device, event(kind)).json()["rejected"][0]["reason"] == "bad_type"


@pytest.mark.parametrize(
    ("raw", "stored"),
    [
        ("Mail.Google.com.", "google.com"),
        ("a.b.truong.edu.vn", "truong.edu.vn"),
        ("example.com", "example.com"),
        ("https://example.com/bai-viet?id=1", None),
        ("localhost", None),
        ("example.com/duong-dan", None),
    ],
)
def test_domains_are_cut_to_second_level(raw, stored):
    assert registrable_domain(raw) == stored


def test_full_url_is_never_stored(client, db, device):
    items = [
        event("domain_query", subject="https://example.com/a"),
        event("blocked_domain", subject="video.example.com"),
    ]
    body = send(client, device, *items).json()
    assert body["rejected"][0]["reason"] == "bad_subject"
    assert db.query(Event).one().subject == "example.com"


def test_batch_level_errors(client, device):
    assert send(client, device, {"type": "locked"}).status_code == 422
    assert send(client, device, event(event_id="1")).status_code == 422
    assert send(client, device, *(event() for _ in range(101))).status_code == 422
    assert send(client, device, *(event() for _ in range(100))).status_code == 200
    r = client.post("/api/v1/events/batch", json={"events": []})
    assert (r.status_code, r.json()["error"]) == (401, "invalid_token")


def test_rate_limit_is_per_device(client, device):
    codes = [send(client, device).status_code for _ in range(121)]
    assert codes == [200] * 120 + [429]
