"""Đăng nhập hai bước (F5). A là phụ huynh thường, B là admin trong các test cần admin."""

import base64
import html
import re

import pytest

from server import admin, auth, crypto, totp, two_factor, web
from server.models import AuditLog, Parent, WebSession
from tests.conftest import PASSWORDS, login_as, text_of
from tests.test_auth import post_login

A, B = "a@example.test", "b@example.test"
PAGE = "/account/two-factor"


class Clock:
    step = 60_000_000


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    clock = Clock()
    monkeypatch.setattr(totp, "current_step", lambda: clock.step)
    return clock


def post(client, path, **form):
    form = {"csrf_token": client.headers.get("X-CSRF-Token", "")} | form
    return client.post(path, data=form, follow_redirects=False)


def read_setup(page):
    secret = re.search(r'class="code"[^>]*>([A-Z2-7 ]+)<', page)[1].replace(" ", "")
    return secret, re.search(r'name="sealed" value="([^"]+)"', page)[1]


def turn_on(client, clock, email=A):
    secret, sealed = read_setup(client.get(PAGE).text)
    code = totp.code_at(secret, clock.step)
    r = post(client, f"{PAGE}/enable", sealed=sealed, password=PASSWORDS[email], code=code)
    assert r.headers["location"] == f"{PAGE}?notice=on"
    clock.step += 5
    return secret


@pytest.fixture
def secret(client, clock, two_families):
    """A đã bật hai bước rồi đăng xuất."""
    secret = turn_on(client, clock)
    client.cookies.clear()
    return secret


def send_code(client, code):
    return client.post("/login/code", data={"code": code}, follow_redirects=False)


def wrong(code):
    return f"{(int(code) + 1) % 10**6:06d}"


def logged_in(client):
    return client.get("/api/v1/me").status_code == 200


# ---------- Thuật toán ----------


@pytest.mark.parametrize(
    ("seconds", "code"),
    [
        (59, "287082"),
        (1111111109, "081804"),
        (1111111111, "050471"),
        (1234567890, "005924"),
        (2000000000, "279037"),
        (20000000000, "353130"),
    ],
)
def test_codes_match_rfc_6238(seconds, code):
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp.code_at(secret, seconds // totp.STEP_SEC) == code


def test_setup_uri_names_the_app_and_account():
    uri = totp.setup_uri("ABCD", "me+be@example.test")
    assert uri == (
        "otpauth://totp/OpenGuard%20Kids%3Ame%2Bbe%40example.test"
        "?secret=ABCD&issuer=OpenGuard%20Kids"
    )


# ---------- Bật ----------


def test_turning_on_stores_only_an_encrypted_key(client, db, clock, two_families):
    r = client.get(PAGE)
    assert r.headers["cache-control"] == "no-store"
    assert "Đăng nhập hai bước: tắt" in text_of(client.get("/"))
    secret = turn_on(client, clock)
    db.expire_all()
    a = db.query(Parent).filter_by(email=A).one()
    assert secret not in a.totp_secret
    assert two_factor.open_secret(a, a.totp_secret) == secret
    assert "Đăng nhập hai bước: bật" in text_of(client.get("/"))
    page = text_of(client.get(PAGE))
    assert "Đang bật" in page and secret[:4] not in page and "otpauth" not in page
    assert db.query(AuditLog).filter_by(action="auth.totp_on").count() == 1


def test_qr_holds_the_same_key_and_is_gone_once_on(client, clock, two_families):
    page = client.get(PAGE).text
    secret, _ = read_setup(page)
    shown = html.unescape(re.search(r'<img src="([^"]+)"', page)[1])
    assert shown == totp.qr_image(totp.setup_uri(secret, A))
    assert shown.startswith("data:image/svg+xml")
    turn_on(client, clock)
    assert "<img" not in client.get(PAGE).text


def test_mistake_while_turning_on_keeps_the_same_key(client, db, clock, two_families):
    secret, sealed = read_setup(client.get(PAGE).text)
    good = totp.code_at(secret, clock.step)
    for form, message in [
        ({"password": PASSWORDS[A], "code": wrong(good)}, "Mã không đúng"),
        ({"password": "sai-mat-khau-roi", "code": good}, "Mật khẩu không đúng"),
    ]:
        r = post(client, f"{PAGE}/enable", sealed=sealed, **form)
        assert r.status_code == 400 and message in r.text
        assert read_setup(r.text)[0] == secret
    db.expire_all()
    assert db.query(Parent).filter_by(email=A).one().totp_secret is None


def test_key_sealed_for_another_account_is_refused(client, db, clock, two_families):
    a, b = two_families
    secret = totp.new_secret()
    code = totp.code_at(secret, clock.step)
    for sealed in (two_factor.seal_secret(b, secret), "", "rác", "AAAA", secret):
        r = post(client, f"{PAGE}/enable", sealed=sealed, password=PASSWORDS[A], code=code)
        assert r.headers["location"] == PAGE, sealed
    db.expire_all()
    assert db.get(Parent, a.id).totp_secret is None


def test_key_cannot_be_replaced_while_on(client, db, clock, two_families):
    first = turn_on(client, clock)
    a = db.query(Parent).filter_by(email=A).one()
    other = totp.new_secret()
    form = {"sealed": two_factor.seal_secret(a, other), "password": PASSWORDS[A]}
    r = post(client, f"{PAGE}/enable", code=totp.code_at(other, clock.step), **form)
    assert r.headers["location"] == PAGE
    db.expire_all()
    a = db.query(Parent).filter_by(email=A).one()
    assert two_factor.open_secret(a, a.totp_secret) == first


def test_turning_on_logs_out_other_browsers(client, db, clock, two_families):
    old = client.cookies.get(auth.SESSION_COOKIE)
    login_as(client, A)
    turn_on(client, clock)
    assert logged_in(client)
    assert db.query(WebSession).filter_by(parent_id=two_families[0].id).count() == 1
    client.cookies.clear()
    client.cookies.set(auth.SESSION_COOKIE, old)
    assert not logged_in(client)


# ---------- Đăng nhập ----------


def test_password_alone_does_not_log_in(client, db, clock, secret):
    r = post_login(client, A, PASSWORDS[A])
    assert r.headers["location"] == "/login/code"
    cookie = r.headers["set-cookie"]
    assert cookie.startswith(f"{two_factor.TICKET_COOKIE}=") and auth.SESSION_COOKIE not in cookie
    assert "HttpOnly" in cookie and "Secure" in cookie and "Max-Age=300" in cookie
    assert not logged_in(client)
    ticket = client.cookies.get(two_factor.TICKET_COOKIE)
    client.cookies.set(auth.SESSION_COOKIE, ticket)  # vé không dùng thay phiên được
    assert not logged_in(client)
    client.cookies.delete(auth.SESSION_COOKIE)

    assert "Nhập mã trên điện thoại" in text_of(client.get("/login/code"))
    code = totp.code_at(secret, clock.step)
    r = send_code(client, f" {code[:3]} {code[3:]} ")
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert logged_in(client)
    assert client.cookies.get(two_factor.TICKET_COOKIE) is None


def test_account_without_two_factor_logs_in_as_before(client, secret):
    assert post_login(client, B, PASSWORDS[B]).headers["location"] == "/"


def test_code_works_only_once(client, clock, secret):
    code = totp.code_at(secret, clock.step)
    for expected in (303, 401):
        client.cookies.clear()
        post_login(client, A, PASSWORDS[A])
        assert send_code(client, code).status_code == expected


@pytest.mark.parametrize(("drift", "status"), [(-2, 401), (-1, 303), (1, 303), (2, 401)])
def test_phone_clock_may_drift_one_step(client, clock, secret, drift, status):
    post_login(client, A, PASSWORDS[A])
    assert send_code(client, totp.code_at(secret, clock.step + drift)).status_code == status


def test_logging_in_again_does_not_reset_the_failure_count(client, db, clock, secret):
    bad = wrong(totp.code_at(secret, clock.step))
    for tries in (4, 1):
        client.cookies.clear()
        assert post_login(client, A, PASSWORDS[A]).status_code == 303
        for _ in range(tries):
            assert send_code(client, bad).status_code == 401
    assert send_code(client, totp.code_at(secret, clock.step)).status_code == 423
    assert post_login(client, A, PASSWORDS[A]).status_code == 423
    assert db.query(AuditLog).filter_by(action="auth.totp_failed").count() == 5


def test_code_step_shares_the_ip_limit(client, clock, secret):
    post_login(client, A, PASSWORDS[A])
    while web.login_limiter.hit("testclient"):
        pass
    assert send_code(client, totp.code_at(secret, clock.step)).status_code == 429


@pytest.mark.parametrize("code", ["", "12345", "１２３４５６", "không phải số"])
def test_malformed_codes_are_just_wrong(client, secret, code):
    post_login(client, A, PASSWORDS[A])
    assert send_code(client, code).status_code == 401


def test_ticket_expires_and_cannot_be_forged(client, clock, secret, two_families, monkeypatch):
    code = totp.code_at(secret, clock.step)
    for ticket in (None, "", "rac", "AAAA", crypto.encrypt("1:99999999999", "khác")):
        client.cookies.clear()
        if ticket is not None:
            client.cookies.set(two_factor.TICKET_COOKIE, ticket)
        assert client.get("/login/code", follow_redirects=False).headers["location"] == "/login"
        assert send_code(client, code).status_code == 401

    client.cookies.clear()
    client.cookies.set(two_factor.TICKET_COOKIE, two_factor.new_ticket(two_families[0]))
    assert "Nhập mã trên điện thoại" in client.get("/login/code").text
    monkeypatch.setattr(two_factor, "TICKET_TTL_SEC", 0)
    client.cookies.set(two_factor.TICKET_COOKIE, two_factor.new_ticket(two_families[0]))
    r = send_code(client, code)
    assert r.status_code == 401 and "quá 5 phút" in r.text
    assert not logged_in(client)


def test_lost_data_key_keeps_the_door_closed(client, clock, secret, monkeypatch):
    monkeypatch.setenv("OGK_DATA_KEY", base64.b64encode(b"x" * 32).decode())
    crypto._load_key.cache_clear()
    post_login(client, A, PASSWORDS[A])
    assert send_code(client, totp.code_at(secret, clock.step)).status_code == 401


# ---------- Tắt ----------


def test_turning_off_needs_password_and_code(client, db, clock, two_families):
    secret = turn_on(client, clock)
    good = totp.code_at(secret, clock.step)
    for form in (
        {"password": "sai-mat-khau-roi", "code": good},
        {"password": PASSWORDS[A], "code": wrong(good)},
    ):
        assert post(client, f"{PAGE}/disable", **form).status_code == 400
    r = post(client, f"{PAGE}/disable", password=PASSWORDS[A], code=good)
    assert r.headers["location"] == f"{PAGE}?notice=off"
    db.expire_all()
    a = db.query(Parent).filter_by(email=A).one()
    assert (a.totp_secret, a.totp_last_step) == (None, 0)
    assert db.query(AuditLog).filter_by(action="auth.totp_off").count() == 1
    assert post_login(client, A, PASSWORDS[A]).headers["location"] == "/"


def test_pages_require_login_and_csrf(client, two_families):
    for action in ("enable", "disable"):
        assert post(client, f"{PAGE}/{action}", csrf_token="sai").status_code == 403
    client.cookies.clear()
    assert client.get(PAGE, follow_redirects=False).headers["location"] == "/login"


# ---------- Mất điện thoại ----------


def test_admin_turns_it_off_for_someone_who_lost_the_phone(client, db, secret, two_families):
    a, b = two_families
    admin.make_admin(db, B)
    login_as(client, B)
    url = f"/admin/accounts/{a.id}/reset-two-factor"
    assert url in client.get("/admin").text
    assert post(client, url, csrf_token="sai").status_code == 403
    assert post(client, url).headers["location"] == "/admin?notice=two_factor_off"
    assert url not in client.get("/admin").text
    entry = db.query(AuditLog).filter_by(action="admin.reset_two_factor").one()
    assert (entry.parent_id, entry.old_value, entry.ip) == (b.id, A, "testclient")
    client.cookies.clear()
    assert post_login(client, A, "sai-mat-khau-roi").status_code == 401  # vẫn cần mật khẩu
    assert post_login(client, A, PASSWORDS[A]).headers["location"] == "/"


def test_admin_cannot_skip_the_check_on_their_own_account(client, db, clock, two_families):
    b = two_families[1]
    admin.make_admin(db, B)
    login_as(client, B)
    turn_on(client, clock, B)
    url = f"/admin/accounts/{b.id}/reset-two-factor"
    assert url not in client.get("/admin").text
    assert post(client, url).headers["location"] == "/admin?notice=self_reset"
    db.expire_all()
    assert db.get(Parent, b.id).totp_secret


def test_command_line_turns_it_off_for_the_only_admin(
    client, db, db_session_factory, secret, monkeypatch
):
    monkeypatch.setattr(admin, "SessionLocal", db_session_factory)
    monkeypatch.setattr(admin, "init_db", lambda: None)
    assert admin.main(["admin", admin.RESET_FLAG]) == 1
    assert admin.main(["admin", admin.RESET_FLAG, "la@example.test"]) == 1
    assert admin.main(["admin", admin.RESET_FLAG, A]) == 0
    db.expire_all()
    a = db.query(Parent).filter_by(email=A).one()
    assert (a.totp_secret, a.role) == (None, "parent")
