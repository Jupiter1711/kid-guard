"""Phân quyền ba vai trò (parent, child-view, admin) và các thao tác của admin (F5).

Trong tệp này: A là phụ huynh thường, có con tên An dùng máy PC-An. B là admin.
"""

import pytest
from sqlalchemy import func, select

from server import admin, auth
from server.clock import to_vn
from server.db import Base
from server.models import AuditLog, Child, Parent
from tests.conftest import bearer, login_as, text_of
from tests.test_auth import post_login
from tests.test_child_requests import item, sync
from tests.test_events import event, send
from tests.test_heartbeat import beat
from tests.test_ws import close_of, connect

A, B = "a@example.test", "b@example.test"


@pytest.fixture
def boss(client, db, child, device, two_families):
    """B được đặt làm admin và đang đăng nhập; nhà A có đủ loại dữ liệu."""
    send(client, device, event(), event("tray_failure"))
    sync(client, device, item())
    beat(client, device)
    assert admin.make_admin(db, B)
    login_as(client, B)
    return two_families[1]


def post(client, account, action, **form):
    form = {"csrf_token": client.headers["X-CSRF-Token"]} | form
    return client.post(f"/admin/accounts/{account.id}/{action}", data=form, follow_redirects=False)


def lock_out(client, email):
    client.cookies.clear()
    for _ in range(5):
        post_login(client, email, "sai-mat-khau-roi")


# ---------- Ai vào được /admin ----------


def as_parent(client, device):
    login_as(client, A)


def as_child(client, device):
    path = client.post("/api/v1/child-view", headers=bearer(device)).json()["path"]
    client.cookies.clear()
    client.get(path)
    assert client.get("/child").status_code == 200


def as_stranger(client, device):
    client.cookies.clear()


def test_admin_role_opens_admin_page(client, boss):
    assert "Quản trị tài khoản" in text_of(client.get("/admin"))
    assert 'href="/admin"' in text_of(client.get("/"))


@pytest.mark.parametrize("become", [as_parent, as_child, as_stranger])
def test_other_roles_get_404_everywhere(client, db, boss, device, two_families, become):
    a, b = two_families
    become(client, device)
    missing = client.get("/khong-co-trang-nay")
    page = client.get("/admin", follow_redirects=False)
    assert (page.status_code, page.text) == (404, missing.text)
    for target in (a, b):
        assert post(client, target, "unlock").status_code == 404
        assert post(client, target, "reset-two-factor").status_code == 404
        assert post(client, target, "delete", confirm_email=target.email).status_code == 404
    assert db.query(Parent).count() == 2
    assert db.query(AuditLog).filter(AuditLog.action.in_(ADMIN_WRITES)).count() == 0


ADMIN_WRITES = ("admin.unlock_login", "admin.reset_two_factor", "admin.delete_account")


def test_parent_has_no_link_to_admin_page(client, two_families):
    assert "/admin" not in text_of(client.get("/"))


# ---------- Admin không xem được dữ liệu của trẻ nhà khác ----------


def test_admin_cannot_reach_other_family_data(client, db, boss, child, device):
    for page in ("report", "audit", "preview", "rules"):
        assert client.get(f"/children/{child.id}/{page}").status_code == 404, page
    form = {"csrf_token": client.headers["X-CSRF-Token"], "confirm_name": child.name}
    for write in ("rules", "wipe", "pairing-code"):
        assert client.post(f"/children/{child.id}/{write}", data=form).status_code == 404, write
    command = {"type": "lock_now"}
    url = f"/devices/{device['device_id']}/commands"
    assert client.post(url, data=form | command).status_code == 404
    assert client.post(f"/api/v1{url}", json=command).status_code == 404
    assert client.get("/api/v1/child-requests?state=pending").json()["requests"] == []


def test_admin_page_shows_counts_but_no_child_data(client, db, boss, two_families):
    page = text_of(client.get("/admin"))
    created = f"{to_vn(two_families[0].created_at):%d/%m/%Y}"
    assert f"Tạo ngày {created} · 2 con · 1 máy" in page  # nhà A
    assert f"Tạo ngày {created} · 1 con · 0 máy" in page  # nhà B
    for private in (">An<", "Bình", "Cúc", "PC-An", "game.exe", "Em làm nốt bài tập"):
        assert private not in page
    assert not {"name", "password_hash", "totp_secret"} & set(admin.list_accounts(db)[0]._fields)


# ---------- Thao tác ghi ----------


def test_writes_require_csrf(client, db, boss, two_families):
    a, _ = two_families
    for action in ("unlock", "delete"):
        r = post(client, a, action, confirm_email=A, csrf_token="sai")
        assert r.status_code == 403, action
    assert db.query(Parent).count() == 2


def test_unlock_login(client, db, boss, two_families):
    a, _ = two_families
    lock_out(client, A)
    assert post_login(client, A, "mat-khau-cua-A-2026").status_code == 423
    login_as(client, B)
    assert "Đang bị khóa đăng nhập đến" in text_of(client.get("/admin"))

    assert post(client, a, "unlock").headers["location"] == "/admin?notice=unlocked"
    assert "Đang bị khóa đăng nhập đến" not in text_of(client.get("/admin"))
    entry = db.query(AuditLog).filter_by(action="admin.unlock_login").one()
    assert (entry.parent_id, entry.old_value, entry.ip) == (boss.id, A, "testclient")
    assert post_login(client, A, "mat-khau-cua-A-2026").status_code == 303


def test_delete_needs_the_exact_email(client, db, boss, two_families):
    a, _ = two_families
    for wrong in ("", "a@example", B):
        r = post(client, a, "delete", confirm_email=wrong)
        assert r.headers["location"] == "/admin?notice=wrong_email"
    assert "chưa xóa gì" in text_of(client.get("/admin?notice=wrong_email"))
    assert db.query(Parent).count() == 2


def test_admin_cannot_delete_self(client, db, boss):
    r = post(client, boss, "delete", confirm_email=B)
    assert r.headers["location"] == "/admin?notice=self_delete"
    assert db.query(Parent).filter_by(email=B).count() == 1
    assert f"/admin/accounts/{boss.id}/delete" not in client.get("/admin").text


def test_delete_removes_the_whole_family(client, db, boss, child, device, two_families):
    a, _ = two_families
    gone = {"parent_id": [a.id], "child_id": [c.id for c in a.children]}
    gone["device_id"] = [device["device_id"]]

    def rows_left():
        return {
            f"{table.name}.{column}": count
            for table in Base.metadata.sorted_tables
            for column, ids in gone.items()
            if column in table.c
            and (count := db.scalar(select(func.count()).where(table.c[column].in_(ids))))
        }

    before = rows_left()
    assert {"events.child_id", "child_requests.child_id", "policies.child_id"} <= set(before)
    with connect(client, device) as ws:
        ws.receive_json()
        r = post(client, a, "delete", confirm_email=f" {A.upper()} ")
        assert r.headers["location"] == "/admin?notice=deleted"
        assert close_of(ws) == (4401, "revoked")
    assert beat(client, device).json()["error"] == "invalid_token"
    assert post(client, a, "delete", confirm_email=A).status_code == 404

    db.expire_all()
    assert rows_left() == {}
    assert [p.email for p in db.query(Parent)] == [B]
    assert [c.name for c in db.query(Child)] == ["Cúc"]
    entry = db.query(AuditLog).filter_by(action="admin.delete_account").one()
    assert (entry.parent_id, entry.old_value, entry.ip) == (boss.id, A, "testclient")


def test_deleted_account_is_logged_out_at_once(client, db, boss, two_families):
    a, _ = two_families
    login_as(client, A)
    old_cookie = client.cookies.get(auth.SESSION_COOKIE)
    login_as(client, B)
    post(client, a, "delete", confirm_email=A)
    client.cookies.clear()
    client.cookies.set(auth.SESSION_COOKIE, old_cookie)
    assert client.get("/", follow_redirects=False).headers["location"] == "/login"


# ---------- Đặt admin bằng dòng lệnh ----------


def test_command_line_grants_admin(db, db_session_factory, two_families, monkeypatch, capsys):
    monkeypatch.setattr(admin, "SessionLocal", db_session_factory)
    monkeypatch.setattr(admin, "init_db", lambda: None)
    assert admin.main(["admin", " B@Example.test "]) == 0
    db.expire_all()
    assert [p.role for p in db.query(Parent).order_by(Parent.id)] == ["parent", "admin"]
    entry = db.query(AuditLog).filter_by(action="admin.grant").one()
    assert (entry.old_value, entry.new_value) == ("parent", "admin")

    assert admin.main(["admin", "la@example.test"]) == 1
    assert "Chưa có tài khoản" in capsys.readouterr().out
    assert admin.main(["admin"]) == 1


def test_register_form_cannot_choose_role(client, db):
    form = {"email": "moi@example.test", "password": "du-muoi-ky-tu", "password2": "du-muoi-ky-tu"}
    client.post("/register", data=form | {"role": "admin"})
    assert db.query(Parent).one().role == "parent"
    assert client.get("/admin").status_code == 404
