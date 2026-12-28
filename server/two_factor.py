"""Đăng nhập hai bước cho phụ huynh (F5): mật khẩu, rồi mã TOTP trên điện thoại.

- Khóa TOTP nằm trong parents.totp_secret, mã hóa AES-GCM. NULL nghĩa là chưa bật.
- Qua bước mật khẩu thì chưa có phiên, chỉ có một vé 5 phút để nhập mã.
- Mã sai cộng chung bộ đếm với mật khẩu sai: 5 lần thì khóa 15 phút.
"""

import time

from sqlalchemy import delete, update
from sqlalchemy.orm import Session

from server import auth, crypto, totp
from server.models import Parent, WebSession

TICKET_COOKIE = "ogk_login"
TICKET_TTL_SEC = 300
_TICKET = "login.ticket"


def new_ticket(parent: Parent) -> str:
    return crypto.encrypt(f"{parent.id}:{int(time.time()) + TICKET_TTL_SEC}", _TICKET)


def ticket_owner(db: Session, ticket: str | None) -> Parent | None:
    try:
        parent_id, expires = crypto.decrypt(ticket, _TICKET).split(":")
        if int(expires) <= time.time():
            return None
        parent = db.get(Parent, int(parent_id))
    except ValueError:
        return None
    return parent if parent and parent.totp_secret else None


def _context(parent: Parent) -> str:
    return f"parents.totp_secret:{parent.id}"


def seal_secret(parent: Parent, secret: str) -> str:
    return crypto.encrypt(secret, _context(parent))


def open_secret(parent: Parent, sealed: str | None) -> str | None:
    try:
        secret = crypto.decrypt(sealed, _context(parent))
    except ValueError:
        return None
    return None if secret in ("", crypto.UNREADABLE) else secret


def check_code(db: Session, parent: Parent, code: str, ip: str | None) -> None:
    auth.check_not_locked(db, parent, ip)
    secret = open_secret(parent, parent.totp_secret)
    step = totp.matching_step(secret, code) if secret else None
    # Mã đã dùng thì không dùng lại được. Điều kiện nằm trong câu UPDATE nên hai yêu cầu gửi
    # cùng lúc cũng chỉ một cái qua
    used = step is not None and db.execute(
        update(Parent)
        .where(Parent.id == parent.id, Parent.totp_last_step < step)
        .values(totp_last_step=step)
    )
    if not used or used.rowcount != 1:
        auth.count_failure(db, parent, ip, "auth.totp_failed")
        raise auth.AuthError(
            "invalid_code",
            "Mã không đúng hoặc đã dùng rồi. Đợi mã mới trên điện thoại rồi thử lại.",
        )
    auth.clear_failures(parent)
    db.commit()


def enable(
    db: Session,
    parent: Parent,
    session: WebSession,
    password: str,
    secret: str,
    code: str,
    ip: str | None,
) -> None:
    """Chỉ lưu khóa khi điện thoại đã ra đúng mã, để không ai tự khóa mình ở ngoài."""
    auth.check_password(db, parent, password, ip)
    step = totp.matching_step(secret, code)
    if step is None:
        raise auth.AuthError("invalid_code", "Mã không đúng. Xem lại khóa và giờ trên điện thoại.")
    parent.totp_secret = seal_secret(parent, secret)
    parent.totp_last_step = step
    # Phiên khác có thể do người chỉ biết mật khẩu mở ra
    db.execute(
        delete(WebSession).where(
            WebSession.parent_id == parent.id, WebSession.token_hash != session.token_hash
        )
    )
    auth.audit(db, "auth.totp_on", parent.id, ip, None)
    db.commit()


def disable(db: Session, parent: Parent, password: str, code: str, ip: str | None) -> None:
    auth.check_password(db, parent, password, ip)
    check_code(db, parent, code, ip)
    clear(parent)
    auth.audit(db, "auth.totp_off", parent.id, ip, None)
    db.commit()


def clear(parent: Parent) -> None:
    parent.totp_secret = None
    parent.totp_last_step = 0
