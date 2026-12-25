import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from server import api_v1
from server.db import get_db, init_db, make_engine
from server.main import app
from server.models import Child, Parent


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
def client(db_session_factory, monkeypatch):
    """TestClient dùng database tạm; không dùng `with` nên không đụng ogk.db thật."""

    def override_get_db():
        with db_session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    api_v1.enroll_limiter.reset()
    api_v1.refresh_limiter.reset()
    yield TestClient(app)
    app.dependency_overrides.clear()


@pytest.fixture
def two_families(db, monkeypatch):
    """Phụ huynh A (đang "đăng nhập") có 2 trẻ; phụ huynh B có 1 trẻ."""
    a = Parent(email="a@example.test", password_hash="x")
    a.children = [Child(name="An"), Child(name="Bình")]
    b = Parent(email="b@example.test", password_hash="x")
    b.children = [Child(name="Cúc")]
    db.add_all([a, b])
    db.commit()
    monkeypatch.setenv("OGK_DEV_PARENT_EMAIL", "a@example.test")
    return a, b
