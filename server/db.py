"""Kết nối SQLite (chế độ WAL) cho server OpenGuard Kids."""

import os
import sqlite3
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB = ROOT / "server" / "data" / "ogk.db"
DB_URL = os.environ.get("OGK_DB_URL", f"sqlite:///{DEFAULT_DB.as_posix()}")
MIGRATIONS = Path(__file__).resolve().parent / "migrations"


class Base(DeclarativeBase):
    pass


def make_engine(url=DB_URL):
    if url.startswith("sqlite:///") and ":memory:" not in url:
        Path(url.removeprefix("sqlite:///")).parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")  # đọc và ghi cùng lúc không khóa nhau
        cur.execute("PRAGMA foreign_keys=ON")  # SQLite mặc định TẮT khóa ngoại
        cur.execute("PRAGMA busy_timeout=5000")
        cur.close()

    return engine


engine = make_engine()
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


def init_db(bind=None):
    """Chạy những tệp server/migrations/NNNN_*.sql mà database này chưa có.

    Số của tệp đã chạy gần nhất nằm trong PRAGMA user_version của chính database. Mỗi tệp là
    một giao dịch: lỗi giữa chừng thì database giữ nguyên như trước khi chạy tệp đó.
    """
    files = {int(p.name[:4]): p for p in sorted(MIGRATIONS.glob("[0-9]*.sql"))}
    connection = (bind or engine).raw_connection()
    try:
        db = connection.driver_connection
        current = db.execute("PRAGMA user_version").fetchone()[0]
        if current > max(files):
            raise RuntimeError(
                f"Database ở bản {current}, mới hơn code (bản {max(files)}). Hãy git pull main."
            )
        for number, path in files.items():
            if number <= current:
                continue
            sql = path.read_text(encoding="utf-8")
            try:
                db.executescript(f"BEGIN;\n{sql}\nPRAGMA user_version = {number};\nCOMMIT;")
            except sqlite3.Error:
                db.rollback()
                raise
    finally:
        connection.close()


def get_session_factory():
    """Dependency cho WebSocket: kết nối mở rất lâu nên chỉ mượn phiên database khi cần."""
    return SessionLocal


def get_db():
    """Dependency cho FastAPI: mỗi request một phiên, xong thì đóng."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
