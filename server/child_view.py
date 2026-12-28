"""Vai trò child-view: trẻ xem cùng báo cáo với phụ huynh (NT5), chỉ đọc.

Tray xin một mã dùng 1 lần, mở trình duyệt ở /child/open?code=..., server đổi mã lấy cookie
rồi chuyển hướng ngay để mã không nằm lại trên thanh địa chỉ.
"""

from datetime import timedelta

from sqlalchemy import delete
from sqlalchemy.orm import Session

from server.models import Child, ChildViewToken, Device, utcnow
from server.security import new_token, sha256_hex

CODE_TTL = timedelta(seconds=60)
SESSION_TTL = timedelta(minutes=30)
COOKIE = "ogk_child"
PATH = "/child"


def _issue(db: Session, child_id: int, kind: str, ttl: timedelta) -> str:
    token = new_token()
    db.add(
        ChildViewToken(
            token_hash=sha256_hex(token), child_id=child_id, kind=kind, expires_at=utcnow() + ttl
        )
    )
    db.commit()
    return token


def create_code(db: Session, device: Device) -> str:
    return _issue(db, device.child_id, "code", CODE_TTL)


def redeem(db: Session, code: str) -> str | None:
    child_id = db.scalar(
        delete(ChildViewToken)
        .where(
            ChildViewToken.token_hash == sha256_hex(code),
            ChildViewToken.kind == "code",
            ChildViewToken.expires_at > utcnow(),
        )
        .returning(ChildViewToken.child_id)
    )
    if child_id is None:
        db.rollback()
        return None
    return _issue(db, child_id, "session", SESSION_TTL)


def child_of_session(db: Session, token: str | None) -> Child | None:
    row = db.get(ChildViewToken, sha256_hex(token)) if token else None
    if row is None or row.kind != "session" or row.expires_at <= utcnow():
        return None
    return db.get(Child, row.child_id)
