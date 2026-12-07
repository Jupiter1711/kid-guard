from datetime import timedelta

from server.devices import DeviceAuthError, device_from_access_token
from server.models import AuditLog, Device, DeviceToken, PairingCode
from server.security import PAIRING_ALPHABET, sha256_hex

FP = "a" * 64  # giả lập sha256 của MachineGuid


def make_code(client, child_id):
    r = client.post("/api/v1/pairing-codes", json={"child_id": child_id})
    assert r.status_code == 201, r.text
    return r.json()["code"]


def enroll(client, code, fingerprint=FP):
    return client.post(
        "/api/v1/enroll",
        json={"code": code, "device_name": "PC-cua-An", "fingerprint": fingerprint},
    )


def test_pairing_code_format(client, two_families):
    a, _ = two_families
    r = client.post("/api/v1/pairing-codes", json={"child_id": a.children[0].id})
    body = r.json()
    assert len(body["code"]) == 8
    assert all(ch in PAIRING_ALPHABET for ch in body["code"])
    assert body["expires_at"].endswith("Z")


def test_pairing_code_stored_only_as_hash(client, db, two_families):
    a, _ = two_families
    code = make_code(client, a.children[0].id)
    assert db.get(PairingCode, code) is None
    assert db.get(PairingCode, sha256_hex(code)) is not None


def test_cannot_create_code_for_other_parents_child(client, two_families):
    _, b = two_families
    r = client.post("/api/v1/pairing-codes", json={"child_id": b.children[0].id})
    assert r.status_code == 404
    assert r.json()["error"] == "not_found"


def test_not_logged_in_is_401(client, two_families, monkeypatch):
    monkeypatch.delenv("OGK_DEV_PARENT_EMAIL")
    r = client.post("/api/v1/pairing-codes", json={"child_id": 1})
    assert r.status_code == 401
    assert r.json()["error"] == "not_authenticated"


def test_enroll_success_returns_tokens(client, db, two_families):
    a, _ = two_families
    code = make_code(client, a.children[0].id)
    r = enroll(client, code.lower()[:4] + "-" + code.lower()[4:])  # gõ thường + gạch nối vẫn nhận
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["device_id"].startswith("dev_")
    assert body["child_id"] == a.children[0].id
    assert body["access_expires_in"] == 900
    assert body["heartbeat_sec"] == 60
    device = db.get(Device, body["device_id"])
    assert device is not None and device.fingerprint_hash == sha256_hex(FP)
    assert db.query(AuditLog).filter_by(action="device.enroll").count() == 1


def test_code_is_single_use(client, two_families):
    a, _ = two_families
    code = make_code(client, a.children[0].id)
    assert enroll(client, code).status_code == 201
    r = enroll(client, code, fingerprint="b" * 64)
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_code"


def test_expired_code_rejected(client, db, two_families):
    a, _ = two_families
    code = make_code(client, a.children[0].id)
    row = db.get(PairingCode, sha256_hex(code))
    row.expires_at -= timedelta(minutes=11)
    db.commit()
    assert enroll(client, code).status_code == 400


def test_one_child_many_devices_and_reenroll_replaces(client, db, two_families):
    a, _ = two_families
    child_id = a.children[0].id
    d1 = enroll(client, make_code(client, child_id)).json()["device_id"]
    d2 = enroll(client, make_code(client, child_id), fingerprint="b" * 64).json()["device_id"]
    assert d1 != d2
    # Ghép lại đúng máy 1: bản ghi cũ bị gỡ, không thành 3 thiết bị
    d1_new = enroll(client, make_code(client, child_id)).json()["device_id"]
    active = db.query(Device).filter(Device.revoked_at.is_(None)).all()
    assert {d.id for d in active} == {d2, d1_new}


def test_refresh_rotates_tokens(client, db, two_families):
    a, _ = two_families
    first = enroll(client, make_code(client, a.children[0].id)).json()
    r = client.post(
        "/api/v1/token/refresh",
        json={"device_id": first["device_id"], "refresh_token": first["refresh_token"]},
    )
    assert r.status_code == 200, r.text
    second = r.json()
    assert second["access_token"] != first["access_token"]
    # access token cũ hết hiệu lực ngay, access token mới dùng được
    try:
        device_from_access_token(db, first["access_token"])
        raise AssertionError("old access token still valid")
    except DeviceAuthError as e:
        assert e.code == "invalid_token"
    assert device_from_access_token(db, second["access_token"]).id == first["device_id"]


def test_reused_refresh_token_kills_all_tokens(client, db, two_families):
    a, _ = two_families
    first = enroll(client, make_code(client, a.children[0].id)).json()
    payload = {"device_id": first["device_id"], "refresh_token": first["refresh_token"]}
    second = client.post("/api/v1/token/refresh", json=payload).json()
    r = client.post("/api/v1/token/refresh", json=payload)  # dùng lại refresh cũ
    assert r.status_code == 401
    try:
        device_from_access_token(db, second["access_token"])
        raise AssertionError("token should be revoked after reuse")
    except DeviceAuthError as e:
        assert e.code == "invalid_token"


def test_expired_access_token(client, db, two_families):
    a, _ = two_families
    first = enroll(client, make_code(client, a.children[0].id)).json()
    tok = db.query(DeviceToken).filter_by(token_hash=sha256_hex(first["access_token"])).one()
    tok.expires_at -= timedelta(minutes=16)
    db.commit()
    try:
        device_from_access_token(db, first["access_token"])
        raise AssertionError("expired token accepted")
    except DeviceAuthError as e:
        assert e.code == "token_expired"


def test_revoke_device(client, db, two_families):
    a, _ = two_families
    first = enroll(client, make_code(client, a.children[0].id)).json()
    assert client.delete(f"/api/v1/devices/{first['device_id']}").status_code == 204
    r = client.post(
        "/api/v1/token/refresh",
        json={"device_id": first["device_id"], "refresh_token": first["refresh_token"]},
    )
    assert r.status_code == 401
    assert r.json()["error"] == "revoked"
    assert db.query(AuditLog).filter_by(action="device.revoke").count() == 1


def test_cannot_revoke_other_parents_device(client, db, two_families, monkeypatch):
    _, b = two_families
    monkeypatch.setenv("OGK_DEV_PARENT_EMAIL", "b@example.test")
    dev_b = enroll(client, make_code(client, b.children[0].id)).json()["device_id"]
    monkeypatch.setenv("OGK_DEV_PARENT_EMAIL", "a@example.test")
    assert client.delete(f"/api/v1/devices/{dev_b}").status_code == 404


def test_enroll_rate_limited(client, two_families):
    statuses = [enroll(client, "WRONGCOD").status_code for _ in range(11)]
    assert statuses[:10] == [400] * 10
    assert statuses[10] == 429


def test_validation_error_uses_contract_format(client, two_families):
    r = client.post("/api/v1/enroll", json={"code": "x"})
    assert r.status_code == 422
    assert r.json()["error"] == "invalid_request"
