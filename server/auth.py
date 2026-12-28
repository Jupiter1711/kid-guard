"""Đăng nhập phụ huynh theo F5.

- Mật khẩu băm Argon2id (argon2-cffi), tối thiểu 10 ký tự.
- Sai 5 lần liên tiếp → khóa tài khoản 15 phút. Giới hạn tần suất theo IP ở tầng route.
- Phiên lưu phía server (bảng web_sessions), hạn 12 giờ; đăng xuất là xóa phiên thật.
- Mỗi phiên có csrf_token riêng, bắt buộc cho mọi thao tác ghi.
"""

import hmac
import re
import secrets
from datetime import UTC, datetime, timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from server.clock import VN_TZ
from server.models import AuditLog, Parent, WebSession, utcnow
from server.security import new_token, sha256_hex

PASSWORD_MIN_LEN = 10
PASSWORD_MAX_LEN = 128
MAX_FAILED_LOGINS = 5
LOCKOUT = timedelta(minutes=15)
SESSION_TTL = timedelta(hours=12)
SESSION_COOKIE = "ogk_session"

ph = PasswordHasher()  # mặc định là Argon2id
# Băm giả để người dùng email không tồn tại cũng mất thời gian như email có thật
_DUMMY_HASH = ph.hash("openguard-dummy-password")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class AuthError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def normalize_email(email: str) -> str:
    return email.strip().lower()


def check_new_password(email: str, password: str) -> None:
    if len(password) < PASSWORD_MIN_LEN:
        raise AuthError("weak_password", f"Mật khẩu cần ít nhất {PASSWORD_MIN_LEN} ký tự")
    if len(password) > PASSWORD_MAX_LEN:
        raise AuthError("weak_password", f"Mật khẩu tối đa {PASSWORD_MAX_LEN} ký tự")
    if password.strip().lower() == normalize_email(email):
        raise AuthError("weak_password", "Mật khẩu không được trùng email")


def audit(db: Session, action: str, parent_id: int | None, ip: str | None, note: str | None):
    db.add(AuditLog(parent_id=parent_id, ip=ip, action=action, new_value=note))


def register_parent(db: Session, email: str, password: str, ip: str | None) -> Parent:
    email = normalize_email(email)
    if not _EMAIL_RE.match(email) or len(email) > 254:
        raise AuthError("invalid_email", "Email không hợp lệ")
    check_new_password(email, password)
    if db.scalar(select(Parent).where(Parent.email == email)):
        raise AuthError("email_taken", "Email này đã có tài khoản")
    parent = Parent(email=email, password_hash=ph.hash(password))
    db.add(parent)
    db.flush()
    audit(db, "auth.register", parent.id, ip, None)
    db.commit()
    return parent


INVALID_LOGIN = "Email hoặc mật khẩu không đúng"


def check_not_locked(db: Session, parent: Parent, ip: str | None) -> None:
    if parent.locked_until and parent.locked_until > utcnow():
        audit(db, "auth.login_blocked", parent.id, ip, None)
        db.commit()
        until = parent.locked_until.replace(tzinfo=UTC).astimezone(VN_TZ)
        raise AuthError(
            "locked", f"Tài khoản tạm khóa do nhập sai nhiều lần, thử lại sau {until:%H:%M}"
        )


def count_failure(db: Session, parent: Parent, ip: str | None, action: str) -> None:
    parent.failed_logins += 1
    audit(db, action, parent.id, ip, f"lần {parent.failed_logins}")
    if parent.failed_logins >= MAX_FAILED_LOGINS:
        parent.locked_until = utcnow() + LOCKOUT
        parent.failed_logins = 0
        audit(db, "auth.lockout", parent.id, ip, "khóa 15 phút")
    db.commit()


def clear_failures(parent: Parent) -> None:
    parent.failed_logins = 0
    parent.locked_until = None


def check_password(db: Session, parent: Parent, password: str, ip: str | None) -> None:
    check_not_locked(db, parent, ip)
    try:
        ph.verify(parent.password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        count_failure(db, parent, ip, "auth.login_failed")
        raise AuthError("invalid_credentials", INVALID_LOGIN) from None


def authenticate(db: Session, email: str, password: str, ip: str | None) -> Parent:
    parent = db.scalar(select(Parent).where(Parent.email == normalize_email(email)))
    if parent is None:
        try:
            ph.verify(_DUMMY_HASH, password)
        except VerificationError:
            pass
        audit(db, "auth.login_failed", None, ip, "unknown email")
        db.commit()
        raise AuthError("invalid_credentials", INVALID_LOGIN)

    check_password(db, parent, password, ip)
    # Còn bước nhập mã thì chưa xóa bộ đếm, nếu không người biết mật khẩu sẽ đoán mã được mãi
    if not parent.totp_secret:
        clear_failures(parent)
    if ph.check_needs_rehash(parent.password_hash):
        parent.password_hash = ph.hash(password)
    db.commit()
    return parent


def create_session(db: Session, parent: Parent, ip: str | None) -> tuple[str, WebSession]:
    """Trả (token gốc để đặt vào cookie, bản ghi phiên). Chỉ bản băm được lưu."""
    now = utcnow()
    # dọn phiên đã hết hạn của phụ huynh này
    db.execute(
        delete(WebSession).where(WebSession.parent_id == parent.id, WebSession.expires_at <= now)
    )
    token = new_token()
    session = WebSession(
        token_hash=sha256_hex(token),
        parent_id=parent.id,
        csrf_token=secrets.token_urlsafe(32),
        created_at=now,
        expires_at=now + SESSION_TTL,
    )
    db.add(session)
    audit(db, "auth.login", parent.id, ip, None)
    db.commit()
    return token, session


def get_session(db: Session, token: str | None) -> WebSession | None:
    if not token:
        return None
    session = db.get(WebSession, sha256_hex(token))
    if session is None or session.expires_at <= utcnow():
        return None
    return session


def destroy_session(db: Session, session: WebSession, ip: str | None) -> None:
    audit(db, "auth.logout", session.parent_id, ip, None)
    db.delete(session)
    db.commit()


def csrf_ok(session: WebSession, submitted: str | None) -> bool:
    return bool(submitted) and hmac.compare_digest(session.csrf_token, submitted)


def session_expires_at_utc(session: WebSession) -> datetime:
    return session.expires_at.replace(tzinfo=UTC)
