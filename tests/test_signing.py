import base64
import copy
import json

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

from server import signing
from server.crud import save_policy
from server.seed import default_policy

FP = "c" * 64


@pytest.fixture
def signing_key(tmp_path, monkeypatch):
    path = tmp_path / "signing_key.pem"
    monkeypatch.setenv("OGK_SIGNING_KEY_FILE", str(path))
    return signing.generate_key(path)


def paired_device(client, db, family):
    """Ghép 1 máy cho trẻ đầu tiên của phụ huynh A, trẻ có sẵn policy mặc định."""
    a, _ = family
    child = a.children[0]
    save_policy(db, child, default_policy(), a.id, None)
    code = client.post("/api/v1/pairing-codes", json={"child_id": child.id}).json()["code"]
    r = client.post("/api/v1/enroll", json={"code": code, "device_name": "PC", "fingerprint": FP})
    return child, r.json()


def get_policy(client, access_token):
    return client.get("/api/v1/policy", headers={"Authorization": f"Bearer {access_token}"})


def test_canonical_bytes_ignore_key_order_and_keep_vietnamese():
    a = {"b": 1, "a": {"y": "Trò chơi", "x": [1, 2]}}
    b = {"a": {"x": [1, 2], "y": "Trò chơi"}, "b": 1}
    assert signing.canonical_bytes(a) == signing.canonical_bytes(b)
    assert signing.canonical_bytes(a) == '{"a":{"x":[1,2],"y":"Trò chơi"},"b":1}'.encode()


def test_sign_and_verify_roundtrip(signing_key):
    env = signing.sign_policy({"child_id": 1, "version": 3}, signing_key)
    assert env["kid"] == "k1"
    assert len(base64.b64decode(env["sig"])) == 64
    assert signing.verify_envelope(env, signing_key.public_key())["version"] == 3


def test_tampered_policy_is_rejected(signing_key):
    env = signing.sign_policy({"child_id": 1, "version": 3, "quota": 90}, signing_key)
    bad = copy.deepcopy(env)
    bad["policy"]["quota"] = 600
    with pytest.raises(InvalidSignature):
        signing.verify_envelope(bad, signing_key.public_key())


def test_device_gets_signed_policy_of_its_child(client, db, two_families, signing_key):
    child, dev = paired_device(client, db, two_families)
    r = get_policy(client, dev["access_token"])
    assert r.status_code == 200, r.text
    env = r.json()
    policy = signing.verify_envelope(env, signing_key.public_key())
    assert policy["child_id"] == child.id
    assert policy["version"] == 1
    assert policy["issued_at"].endswith("Z")
    assert set(policy) >= {"time", "apps", "web"}


def test_new_version_after_parent_saves(client, db, two_families, signing_key):
    child, dev = paired_device(client, db, two_families)
    body = default_policy()
    body["time"]["quota_weekday_min"] = 30
    save_policy(db, child, body, two_families[0].id, None)
    policy = get_policy(client, dev["access_token"]).json()["policy"]
    assert policy["version"] == 2
    assert policy["time"]["quota_weekday_min"] == 30


def test_policy_requires_device_token(client, two_families, signing_key):
    assert client.get("/api/v1/policy").status_code == 401
    assert get_policy(client, "not-a-token").json()["error"] == "invalid_token"


def test_revoked_device_cannot_get_policy(client, db, two_families, signing_key):
    _, dev = paired_device(client, db, two_families)
    client.delete(f"/api/v1/devices/{dev['device_id']}")
    r = get_policy(client, dev["access_token"])
    assert r.status_code == 401
    assert r.json()["error"] == "revoked"


def test_missing_key_returns_503(client, db, two_families, tmp_path, monkeypatch):
    _, dev = paired_device(client, db, two_families)
    monkeypatch.setenv("OGK_SIGNING_KEY_FILE", str(tmp_path / "nope.pem"))
    r = get_policy(client, dev["access_token"])
    assert r.status_code == 503
    assert r.json()["error"] == "signing_key_missing"


def test_published_vectors_match_code():
    """docs/policy_signing_vectors.json (gửi Minh) phải khớp code hiện tại."""
    on_disk = json.loads(signing.VECTORS_FILE.read_text(encoding="utf-8"))
    assert on_disk == signing.build_test_vectors()


def test_vectors_expectations_hold():
    vectors = signing.build_test_vectors()
    pub = serialization.load_pem_public_key(vectors["public_key_pem"].encode())
    state = vectors["agent_state"]
    for case in vectors["cases"]:
        try:
            policy = signing.verify_envelope(case["envelope"], pub)
        except InvalidSignature:
            result = "reject_signature"
        else:
            if policy["child_id"] != state["child_id"]:
                result = "reject_child"
            elif policy["version"] < state["current_version"]:
                result = "reject_version"
            else:
                result = "accept"
        assert result == case["expect"], case["name"]
