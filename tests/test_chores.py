"""Việc có thưởng (F1): phụ huynh giao, con làm xong thì máy được cộng giờ."""

from datetime import timedelta

import pytest

from server import chores, privacy
from server.models import AuditLog, Chore, Command, Event, utcnow
from tests.conftest import assert_private, bearer, text_of
from tests.test_heartbeat import beat


def add(client, child_id, title="Dọn bàn học", minutes="15"):
    form = {"title": title, "minutes": minutes, "csrf_token": client.headers["X-CSRF-Token"]}
    return client.post(f"/children/{child_id}/chores", data=form)


def close(client, row, action="done", device_id=""):
    form = {
        "action": action,
        "device_id": device_id,
        "csrf_token": client.headers["X-CSRF-Token"],
    }
    return client.post(f"/children/{row.child_id}/chores/{row.id}", data=form)


def test_finished_chore_adds_time_once(client, db, child, device):
    assert "Đã giao việc" in text_of(add(client, child.id))
    row = db.query(Chore).one()
    assert "Dọn bàn học" not in row.title_enc
    seen_by_child = text_of(client.get(f"/children/{child.id}/preview"))
    assert "Dọn bàn học: <b>thêm 15 phút</b>" in seen_by_child

    assert "Đã cộng giờ thưởng" in text_of(close(client, row, device_id=device["device_id"]))
    assert "đánh dấu xong trước đó" in text_of(close(client, row, device_id=device["device_id"]))
    [command] = beat(client, device).json()["commands"]
    assert (command["type"], command["value"]) == ("add_minutes", 15)
    assert db.query(Command).count() == 1
    assert [e.type for e in db.query(Event)] == ["override_granted"]

    seen_by_child = text_of(client.get(f"/children/{child.id}/preview"))
    assert "Dọn bàn học: em đã được thêm 15 phút" in seen_by_child
    assert "báo bố mẹ" not in seen_by_child
    log = text_of(client.get(f"/children/{child.id}/audit"))
    assert "Giao việc có thưởng" in log and "Thưởng 15 phút" in log


def test_deleted_chore_gives_nothing(client, db, child, device):
    add(client, child.id)
    assert "Đã bỏ việc này" in text_of(close(client, db.query(Chore).one(), action="delete"))
    assert db.query(Chore).count() == db.query(Command).count() == 0
    assert [a.action for a in db.query(AuditLog).filter(AuditLog.action.like("chore.%"))] == [
        "chore.create",
        "chore.delete",
    ]


@pytest.mark.parametrize(
    ("title", "minutes", "message"),
    [
        ("   ", "15", "Tên việc cần từ 1 đến 100 ký tự"),
        ("x" * 101, "15", "Tên việc cần từ 1 đến 100 ký tự"),
        ("Tưới cây", "0", "Số phút thưởng phải từ 1 đến 240"),
        ("Tưới cây", "241", "Số phút thưởng phải từ 1 đến 240"),
        ("Tưới cây", "²", "Số phút thưởng phải từ 1 đến 240"),
    ],
)
def test_wrong_chore_is_refused_and_input_is_kept(client, db, child, title, minutes, message):
    r = add(client, child.id, title, minutes)
    assert r.status_code == 422
    assert message in r.text and f'value="{title}"' in r.text and f'value="{minutes}"' in r.text
    assert db.query(Chore).count() == 0


def test_chore_list_has_a_limit(client, db, child, monkeypatch):
    monkeypatch.setattr(chores, "OPEN_MAX", 1)
    add(client, child.id)
    r = add(client, child.id, "Tưới cây")
    assert r.status_code == 422 and "Đang có 1 việc chưa xong" in r.text


def test_time_goes_only_to_a_device_of_that_child(client, db, child, device, two_families):
    add(client, child.id)
    add(client, child.id + 1, "Rửa bát")
    mine, sibling = db.query(Chore).order_by(Chore.id)
    assert close(client, mine).status_code == 404
    assert close(client, sibling, device_id=device["device_id"]).status_code == 404
    # việc của Bình không gọi được qua đường dẫn của An
    sibling.child_id = child.id
    assert close(client, sibling, device_id=device["device_id"]).status_code == 404
    assert db.query(Command).count() == 0
    assert "Chưa ghép máy nào" in text_of(client.get(f"/children/{child.id + 1}/chores"))


def test_chores_are_private(client, db, child, device):
    add(client, child.id)
    row = db.query(Chore).one()
    page = f"/children/{child.id}/chores"
    form = {"title": "Tưới cây", "minutes": "5", "action": "done", "device_id": device["device_id"]}
    assert_private(client, reads=[page], writes=[page, f"{page}/{row.id}"], form=form)
    db.expire_all()
    assert db.query(Chore).one().done_at is None
    assert client.get(page, headers=bearer(device), follow_redirects=False).status_code == 303


def test_old_chores_are_purged(client, db, child):
    add(client, child.id)
    privacy.purge_expired(db, utcnow() + timedelta(days=89))
    assert db.query(Chore).count() == 1
    privacy.purge_expired(db, utcnow() + timedelta(days=91))
    assert db.query(Chore).count() == 0


def test_wipe_removes_chores_of_that_child_only(client, db, child, two_families):
    add(client, child.id)
    add(client, child.id + 1, "Rửa bát")
    privacy.wipe_child(db, child, two_families[0].id, None)
    assert db.query(Chore).one().child_id == child.id + 1
