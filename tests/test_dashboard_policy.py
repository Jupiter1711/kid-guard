from datetime import datetime

import pytest

from agent.device import verify
from agent.time_policy import VIETNAM, TimePolicy
from server import signing
from server.crud import latest_policy
from tests.conftest import text_of
from tests.test_rules import post_rules, rules_form
from tests.test_signing import get_policy


def test_legacy_policy_round_trip(client, two_families):
    form = {
        "csrf_token": client.headers["X-CSRF-Token"],
        "quota_minutes": 20,
        "blocked_domains": "EXAMPLE.test.",
    }
    html = text_of(client.post("/", data=form))
    assert 'name="quota_minutes"' in html and 'value="20"' in html
    assert "example.test" in html
    policy = client.get("/policy").json()
    assert policy == {"version": 2, "quota_minutes": 20, "blocked_domains": ["example.test"]}
    assert TimePolicy.from_policy(policy).weekday_minutes == 20


@pytest.mark.parametrize(("weekday", "weekend"), [(20, 10), (0, 1440)])
def test_agent_reads_signed_dashboard_rules(
    client, child, device, tmp_path, monkeypatch, weekday, weekend
):
    path = tmp_path / "signing.pem"
    monkeypatch.setenv("OGK_SIGNING_KEY_FILE", str(path))
    key = signing.generate_key(path)
    url = f"/children/{child.id}/rules"
    original = get_policy(client, device["access_token"]).json()["policy"]
    response = post_rules(
        client, child, quota_weekday_min=str(weekday), quota_weekend_min=str(weekend)
    )
    assert response.status_code == 303
    form = rules_form(client.get(url).text)
    assert form["quota_weekday_min"] == [str(weekday)]
    assert form["quota_weekend_min"] == [str(weekend)]
    envelope = get_policy(client, device["access_token"]).json()
    policy, rules = verify(envelope, key.public_key(), child.id, original["version"] + 1)
    assert policy["version"] == original["version"] + 1
    assert policy["web"] == original["web"]
    assert policy["time"]["schedule"] == original["time"]["schedule"]
    for day, minutes in ((4, weekday), (5, weekend)):
        assert rules.evaluate(datetime(2026, 12, day, 12, tzinfo=VIETNAM), 0)[0] == minutes


@pytest.mark.parametrize(
    "changes",
    [
        {"quota_weekday_min": "-1"},
        {"quota_weekend_min": "1441"},
        {"quota_weekend_min": []},
        {"quota_minutes": "30", "quota_weekday_min": [], "quota_weekend_min": []},
    ],
)
def test_invalid_dashboard_quota_keeps_agent_policy(client, db, child, changes):
    before = latest_policy(db, child.id)
    assert post_rules(client, child, **changes).status_code == 422
    assert latest_policy(db, child.id).id == before.id
