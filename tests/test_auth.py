import re
from datetime import timedelta

from server import auth, web
from server.models import AuditLog, Parent, Policy, WebSession
from server.security import sha256_hex
from tests.conftest import PASSWORDS, login_as

A = "a@example.test"


def post_login(client, email, password):
    return client.post(
        "/login", data={"email": email, "password": password}, follow_redirects=False
    )


def test_login_sets_secure_session_cookie(client, db, two_families):
    r = login_as(client, A)
    cookie = r.headers["set-cookie"]
    assert cookie.startswith(f"{auth.SESSION_COOKIE}=")
    assert "HttpOnly" in cookie
    assert "Secure" in cookie
    assert "samesite=lax" in cookie.lower()
    assert "Max-Age=43200" in cookie  # 12 giờ
    token = client.cookies.get(auth.SESSION_COOKIE)
    # Server chỉ lưu bản băm của token phiên
    assert db.get(WebSession, token) is None
    assert db.get(WebSession, sha256_hex(token)) is not None


def test_password_stored_as_argon2id(db, two_families):
    parent = db.query(Parent).filter_by(email=A).one()
    assert parent.password_hash.startswith("$argon2id$")


def test_wrong_password_and_unknown_email_same_message(client, two_families):
    client.cookies.clear()
    r1 = post_login(client, A, "sai-mat-khau-roi")
    r2 = post_login(client, "khong-ton-tai@example.test", "sai-mat-khau-roi")
    assert r1.status_code == r2.status_code == 401
    assert "Email hoặc mật khẩu không đúng" in r1.text
    assert "Email hoặc mật khẩu không đúng" in r2.text


def test_lockout_after_5_failures(client, db, two_families):
    client.cookies.clear()
    for _ in range(5):
        assert post_login(client, A, "sai-mat-khau-roi").status_code == 401
    r = post_login(client, A, PASSWORDS[A])  # mật khẩu đúng vẫn bị chặn
    assert r.status_code == 423
    assert "tạm khóa" in r.text
    assert db.query(AuditLog).filter_by(action="auth.lockout").count() == 1

    db.expire_all()
    parent = db.query(Parent).filter_by(email=A).one()
    parent.locked_until -= timedelta(minutes=16)  # 15 phút đã trôi qua
    db.commit()
    assert post_login(client, A, PASSWORDS[A]).status_code == 303


def test_success_resets_failed_counter(client, db, two_families):
    client.cookies.clear()
    for _ in range(4):
        post_login(client, A, "sai-mat-khau-roi")
    assert post_login(client, A, PASSWORDS[A]).status_code == 303
    for _ in range(4):
        post_login(client, A, "sai-mat-khau-roi")
    assert post_login(client, A, PASSWORDS[A]).status_code == 303  # chưa bị khóa


def test_rate_limit_per_ip(client, two_families):
    client.cookies.clear()
    web.login_limiter.reset()  # bỏ lần đăng nhập của fixture
    codes = [
        post_login(client, f"x{i}@example.test", "sai-mat-khau-roi").status_code for i in range(21)
    ]
    assert codes[:20] == [401] * 20
    assert codes[20] == 429


def test_logout_destroys_session_server_side(client, db, two_families):
    token = client.cookies.get(auth.SESSION_COOKIE)
    csrf = client.headers["X-CSRF-Token"]
    r = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert r.status_code == 303
    assert db.get(WebSession, sha256_hex(token)) is None
    # Dùng lại cookie cũ (vd. bị đánh cắp trước khi đăng xuất) cũng không vào được
    client.cookies.set(auth.SESSION_COOKIE, token)
    assert client.get("/api/v1/me").status_code == 401


def test_logout_requires_csrf(client, two_families):
    r = client.post("/logout", data={"csrf_token": "sai"}, follow_redirects=False)
    assert r.status_code == 403
    assert client.get("/api/v1/me").status_code == 200  # vẫn còn đăng nhập


def test_session_expires_after_12_hours(client, db, two_families):
    token = client.cookies.get(auth.SESSION_COOKIE)
    session = db.get(WebSession, sha256_hex(token))
    session.expires_at -= timedelta(hours=12, minutes=1)
    db.commit()
    assert client.get("/api/v1/me").status_code == 401
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_api_write_requires_csrf_header(client, two_families):
    a, _ = two_families
    good = client.headers.pop("X-CSRF-Token")
    url, body = "/api/v1/pairing-codes", {"child_id": a.children[0].id}
    r = client.post(url, json=body)
    assert r.status_code == 403 and r.json()["error"] == "csrf_failed"
    r = client.post(url, json=body, headers={"X-CSRF-Token": "doan-bua"})
    assert r.status_code == 403
    assert client.get("/api/v1/me").status_code == 200  # GET không cần CSRF
    assert client.post(url, json=body, headers={"X-CSRF-Token": good}).status_code == 201


def test_dashboard_requires_login(client, two_families):
    client.cookies.clear()
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_register_rules(client, db):
    def reg(email, pw, pw2=None):
        return client.post(
            "/register",
            data={"email": email, "password": pw, "password2": pw2 or pw},
            follow_redirects=False,
        )

    assert reg("moi@example.test", "ngan").status_code == 400  # < 10 ký tự
    assert reg("moi@example.test", "du-muoi-ky-tu", "khac-nhau-roi").status_code == 400
    assert reg("khong-phai-email", "du-muoi-ky-tu").status_code == 400
    r = reg("Moi@Example.test", "du-muoi-ky-tu")
    assert r.status_code == 303  # đăng ký xong là đăng nhập luôn
    assert client.get("/api/v1/me").json()["email"] == "moi@example.test"
    assert reg("moi@example.test", "du-muoi-ky-tu-2").status_code == 400  # trùng email


def test_web_pairing_code_shown_and_idor(client, db, two_families):
    a, b = two_families
    csrf = client.headers["X-CSRF-Token"]
    r = client.post(f"/children/{a.children[0].id}/pairing-code", data={"csrf_token": csrf})
    assert r.status_code == 200
    assert re.search(r'class="code">[A-Z2-9]{8}<', r.text)
    r = client.post(f"/children/{b.children[0].id}/pairing-code", data={"csrf_token": csrf})
    assert r.status_code == 404


def test_add_child_creates_default_policy(client, db, two_families):
    csrf = client.headers["X-CSRF-Token"]
    r = client.post(
        "/children",
        data={"name": "Bé Mới", "birth_year": "2018", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert db.query(Policy).join(Policy.child).filter_by(name="Bé Mới").count() == 1


def test_web_forms_require_csrf(client, two_families):
    a, _ = two_families
    for url, data in [
        ("/", {"quota_minutes": "30"}),
        ("/children", {"name": "X"}),
        (f"/children/{a.children[0].id}/pairing-code", {}),
    ]:
        assert client.post(url, data=data).status_code == 403, url


def test_login_is_audited_with_ip(client, db, two_families):
    log = db.query(AuditLog).filter_by(action="auth.login").one()
    assert log.ip == "testclient"
