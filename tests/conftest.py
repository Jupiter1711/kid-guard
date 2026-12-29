import base64
import html

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from server import api_v1, auth, crypto, legacy, web
from server.crud import save_policy
from server.db import get_db, get_session_factory, init_db, make_engine
from server.main import app
from server.models import Child, Parent
from server.seed import default_policy

PASSWORDS = {"a@example.test": "mat-khau-cua-A-2026", "b@example.test": "mat-khau-cua-B-2026"}


@pytest.fixture(autouse=True)
def data_key(monkeypatch):
    """Khóa AES-GCM giả, để test không đụng tới khóa DPAPI thật trong server/data."""
    monkeypatch.setenv("OGK_DATA_KEY", base64.b64encode(b"k" * 32).decode())
    crypto._load_key.cache_clear()
    yield
    crypto._load_key.cache_clear()


@pytest.fixture
def db_session_factory(tmp_path):
    engine = make_engine(f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    init_db(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


@pytest.fixture
def db(db_session_factory):
    with db_session_factory() as session:
        yield session


@pytest.fixture
def client(db_session_factory, tmp_path, monkeypatch):
    """TestClient dùng database tạm; không dùng `with` nên không đụng ogk.db thật.

    base_url https để cookie Secure được gửi như khi chạy thật có TLS.
    """

    def override_get_db():
        with db_session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_session_factory] = lambda: db_session_factory
    monkeypatch.setattr(legacy, "DATA_FILE", tmp_path / "policy.json")
    # Argon2id tham số nhẹ cho test chạy nhanh; code thật dùng tham số mặc định
    monkeypatch.setattr(auth, "ph", PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1))
    for limiter in (
        api_v1.enroll_limiter,
        api_v1.refresh_limiter,
        api_v1.events_limiter,
        api_v1.requests_limiter,
        api_v1.child_view_limiter,
        api_v1.uninstall_limiter,
        web.login_limiter,
        web.register_limiter,
    ):
        limiter.reset()
    yield TestClient(app, base_url="https://testserver")
    app.dependency_overrides.clear()


def login_as(client, email, password=None):
    """Đăng nhập qua form thật, rồi gắn X-CSRF-Token cho các API ghi."""
    client.cookies.clear()
    client.headers.pop("X-CSRF-Token", None)
    r = client.post(
        "/login",
        data={"email": email, "password": password or PASSWORDS[email]},
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    client.headers["X-CSRF-Token"] = client.get("/api/v1/me").json()["csrf_token"]
    return r


@pytest.fixture
def two_families(db, client):
    """Phụ huynh A (đang đăng nhập) có 2 trẻ; phụ huynh B có 1 trẻ."""
    a = Parent(email="a@example.test", password_hash=auth.ph.hash(PASSWORDS["a@example.test"]))
    a.children = [Child(name="An"), Child(name="Bình")]
    b = Parent(email="b@example.test", password_hash=auth.ph.hash(PASSWORDS["b@example.test"]))
    b.children = [Child(name="Cúc")]
    db.add_all([a, b])
    db.commit()
    login_as(client, "a@example.test")
    return a, b


def bearer(device):
    return {"Authorization": f"Bearer {device['access_token']}"}


@pytest.fixture
def device(client, two_families):
    """Máy của An (con của A), ghép đôi qua API thật."""
    a, _ = two_families
    code = client.post("/api/v1/pairing-codes", json={"child_id": a.children[0].id}).json()["code"]
    body = {"code": code, "device_name": "PC-An", "fingerprint": "f" * 64}
    return client.post("/api/v1/enroll", json=body).json()


@pytest.fixture
def child(db, two_families):
    """An, đã có luật mặc định (phiên bản 1)."""
    child = two_families[0].children[0]
    save_policy(db, child, default_policy(), None, None)
    return child


def text_of(response):
    assert response.status_code == 200, response.text
    return html.unescape(response.text)


def assert_private(client, *, reads=(), writes=(), form=None):
    """Sai CSRF thì 403, nhà khác thì 404 (IDOR), chưa đăng nhập thì về trang đăng nhập."""
    form = {**(form or {}), "csrf_token": "sai"}
    for path in writes:
        assert client.post(path, data=form).status_code == 403, path
    login_as(client, "b@example.test")
    form["csrf_token"] = client.headers["X-CSRF-Token"]
    for path in reads:
        assert client.get(path).status_code == 404, path
    for path in writes:
        assert client.post(path, data=form).status_code == 404, path
    client.cookies.clear()
    for path in reads:
        r = client.get(path, follow_redirects=False)
        assert r.headers["location"] == "/login", path
    for path in writes:
        r = client.post(path, data=form, follow_redirects=False)
        assert r.headers["location"] == "/login", path
