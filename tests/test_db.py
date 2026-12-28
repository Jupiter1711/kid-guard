from datetime import datetime

import pytest
from sqlalchemy.orm import sessionmaker

from server.crud import (
    get_child_of_parent,
    get_device_of_parent,
    latest_policy,
    list_devices,
    policy_for_device,
    save_policy,
)
from server.db import init_db, make_engine
from server.models import AuditLog, Child, Device, Parent
from server.seed import default_policy


@pytest.fixture
def db(tmp_path):
    engine = make_engine(f"sqlite:///{(tmp_path / 't.db').as_posix()}")
    init_db(engine)
    with sessionmaker(bind=engine)() as session:
        yield session


def make_family(db, email, n_children=2, n_devices=2):
    p = Parent(email=email, password_hash="x")
    p.children = [Child(name=f"c{i}") for i in range(n_children)]
    for c in p.children:
        c.devices = [
            Device(id=f"dev_{email}_{c.name}_{j}", name="pc", fingerprint_hash="f")
            for j in range(n_devices)
        ]
    db.add(p)
    db.commit()
    return p


def test_one_parent_many_children_many_devices(db):
    p = make_family(db, "a@x.test", n_children=2, n_devices=3)
    assert len(p.children) == 2
    assert all(len(c.devices) == 3 for c in p.children)


def test_wal_and_foreign_keys_on(db):
    assert db.connection().exec_driver_sql("PRAGMA journal_mode").scalar() == "wal"
    assert db.connection().exec_driver_sql("PRAGMA foreign_keys").scalar() == 1


def test_idor_other_parent_child_is_none(db):
    a = make_family(db, "a@x.test")
    b = make_family(db, "b@x.test")
    assert get_child_of_parent(db, a.id, a.children[0].id) is not None
    assert get_child_of_parent(db, a.id, b.children[0].id) is None


def test_policy_version_increments_and_audited(db):
    p = make_family(db, "a@x.test")
    child = p.children[0]
    save_policy(db, child, default_policy(), p.id, "10.0.0.1")
    body = default_policy()
    body["time"]["quota_weekday_min"] = 30
    save_policy(db, child, body, p.id, "10.0.0.1")
    assert latest_policy(db, child.id).version == 2
    logs = db.query(AuditLog).filter_by(child_id=child.id).all()
    assert len(logs) == 2 and logs[1].old_value and '"quota_weekday_min": 30' in logs[1].new_value


def test_delete_parent_cascades(db):
    p = make_family(db, "a@x.test")
    db.delete(p)
    db.commit()
    assert db.query(Child).count() == 0 and db.query(Device).count() == 0


def test_idor_other_parent_device_is_hidden(db):
    a = make_family(db, "a@x.test")
    b = make_family(db, "b@x.test")
    other_device = b.children[0].devices[0]
    assert get_device_of_parent(db, a.id, other_device.id) is None
    assert len(list_devices(db, a.id)) == 4  # 2 trẻ x 2 thiết bị, không lẫn của nhà b
    assert len(list_devices(db, a.id, child_id=a.children[0].id)) == 2


def test_devices_of_same_child_share_policy(db):
    p = make_family(db, "a@x.test", n_children=1, n_devices=2)
    child = p.children[0]
    save_policy(db, child, default_policy(), p.id, None)
    d1, d2 = child.devices
    assert policy_for_device(db, d1.id).id == policy_for_device(db, d2.id).id


def test_revoked_device_gets_no_policy_and_is_not_listed(db):
    p = make_family(db, "a@x.test", n_children=1, n_devices=2)
    child = p.children[0]
    save_policy(db, child, default_policy(), p.id, None)
    child.devices[0].revoked_at = datetime(2026, 12, 6)
    db.commit()
    assert policy_for_device(db, child.devices[0].id) is None
    assert len(list_devices(db, p.id)) == 1
