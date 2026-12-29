"""Ghép đôi thiết bị và vòng đời token (docs/API.md mục 3).

- Mã ghép: 8 ký tự, hạn 10 phút, dùng 1 lần.
- Access token 15 phút, refresh token 30 ngày; mỗi lần refresh đổi cả cặp (rotation).
- Gỡ thiết bị (revoke): mọi token của thiết bị hết hiệu lực ngay.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from server.models import AuditLog, Child, Device, DeviceToken, PairingCode, utcnow
from server.realtime import hub
from server.security import (
    new_device_id,
    new_pairing_code,
    new_token,
    normalize_pairing_code,
    sha256_hex,
)

PAIRING_TTL = timedelta(minutes=10)
ACCESS_TTL = timedelta(minutes=15)
REFRESH_TTL = timedelta(days=30)
HEARTBEAT_SEC = 60


class DeviceAuthError(Exception):
    """code: invalid_code | invalid_token | token_expired | revoked"""

    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclass
class TokenPair:
    device_id: str
    child_id: int
    access_token: str
    refresh_token: str
    access_expires_in: int = int(ACCESS_TTL.total_seconds())


def _audit(db, action, parent_id=None, child_id=None, ip=None, old=None, new=None):
    db.add(
        AuditLog(
            parent_id=parent_id,
            child_id=child_id,
            ip=ip,
            action=action,
            old_value=old,
            new_value=new,
        )
    )


def create_pairing_code(db: Session, child: Child, parent_id: int, ip: str | None):
    """Trả (mã gốc, hạn). Chỉ bản băm được lưu; mã gốc chỉ hiện một lần trên dashboard."""
    while True:
        code = new_pairing_code()
        if db.get(PairingCode, sha256_hex(code)) is None:
            break
    expires_at = utcnow() + PAIRING_TTL
    db.add(PairingCode(code_hash=sha256_hex(code), child_id=child.id, expires_at=expires_at))
    _audit(db, "pairing_code.create", parent_id, child.id, ip)
    db.commit()
    return code, expires_at


def _issue_tokens(db: Session, device: Device) -> TokenPair:
    now = utcnow()
    access, refresh = new_token(), new_token()
    db.add_all(
        [
            DeviceToken(
                device_id=device.id,
                kind="access",
                token_hash=sha256_hex(access),
                expires_at=now + ACCESS_TTL,
            ),
            DeviceToken(
                device_id=device.id,
                kind="refresh",
                token_hash=sha256_hex(refresh),
                expires_at=now + REFRESH_TTL,
            ),
        ]
    )
    return TokenPair(device.id, device.child_id, access, refresh)


def _revoke_all_tokens(db: Session, device_id: str, now: datetime):
    db.execute(
        update(DeviceToken)
        .where(DeviceToken.device_id == device_id, DeviceToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )


def enroll_device(
    db: Session, raw_code: str, device_name: str, fingerprint: str, ip: str | None
) -> TokenPair:
    now = utcnow()
    pairing = db.get(PairingCode, sha256_hex(normalize_pairing_code(raw_code)))
    if pairing is None or pairing.used_at is not None or pairing.expires_at <= now:
        raise DeviceAuthError("invalid_code", "Mã ghép sai, đã hết hạn hoặc đã được dùng")
    pairing.used_at = now

    # Cùng một máy ghép lại cho cùng một trẻ: gỡ bản ghi cũ để không bị đếm trùng thiết bị
    fingerprint_hash = sha256_hex(fingerprint)
    old_devices = db.scalars(
        select(Device).where(
            Device.child_id == pairing.child_id,
            Device.fingerprint_hash == fingerprint_hash,
            Device.revoked_at.is_(None),
        )
    ).all()
    for old in old_devices:
        old.revoked_at = now
        _revoke_all_tokens(db, old.id, now)

    device = Device(
        id=new_device_id(),
        child_id=pairing.child_id,
        name=device_name,
        fingerprint_hash=fingerprint_hash,
        enrolled_at=now,
    )
    db.add(device)
    db.flush()
    tokens = _issue_tokens(db, device)
    # Ghép đôi là thời điểm ghi nhận sự đồng ý của cha mẹ (Nghị định 13/2023)
    _audit(db, "device.enroll", child_id=device.child_id, ip=ip, new=device.id)
    db.commit()
    for old in old_devices:
        hub.kick(old.id, "revoked")
    return tokens


def refresh_tokens(db: Session, device_id: str, refresh_token: str) -> TokenPair:
    now = utcnow()
    token = db.scalar(
        select(DeviceToken).where(
            DeviceToken.token_hash == sha256_hex(refresh_token),
            DeviceToken.kind == "refresh",
            DeviceToken.device_id == device_id,
        )
    )
    device = db.get(Device, device_id)
    if device is not None and device.revoked_at is not None:
        raise DeviceAuthError("revoked", "Thiết bị đã bị phụ huynh gỡ")
    if token is None or device is None:
        raise DeviceAuthError("invalid_token", "Refresh token không hợp lệ")
    if token.revoked_at is not None:
        # Refresh token cũ bị dùng lại: có thể đã bị đánh cắp -> hủy mọi token của máy
        _revoke_all_tokens(db, device.id, now)
        db.commit()
        raise DeviceAuthError("invalid_token", "Refresh token đã được dùng, cần ghép lại")
    if token.expires_at <= now:
        raise DeviceAuthError("token_expired", "Refresh token hết hạn, cần ghép lại")

    _revoke_all_tokens(db, device.id, now)  # đổi cả cặp: token cũ hết hiệu lực ngay
    tokens = _issue_tokens(db, device)
    db.commit()
    return tokens


def device_from_access_token(db: Session, access_token: str) -> Device:
    now = utcnow()
    token = db.scalar(
        select(DeviceToken).where(
            DeviceToken.token_hash == sha256_hex(access_token),
            DeviceToken.kind == "access",
        )
    )
    if token is None or token.revoked_at is not None:
        device = db.get(Device, token.device_id) if token else None
        if device is not None and device.revoked_at is not None:
            raise DeviceAuthError("revoked", "Thiết bị đã bị phụ huynh gỡ")
        raise DeviceAuthError("invalid_token", "Access token không hợp lệ")
    if token.expires_at <= now:
        raise DeviceAuthError("token_expired", "Access token hết hạn, gọi /token/refresh")
    device = db.get(Device, token.device_id)
    if device is None or device.revoked_at is not None:
        raise DeviceAuthError("revoked", "Thiết bị đã bị phụ huynh gỡ")
    return device


def revoke_device(
    db: Session, device: Device, parent_id: int, ip: str | None, action: str = "device.revoke"
):
    now = utcnow()
    device.revoked_at = device.revoked_at or now
    _revoke_all_tokens(db, device.id, now)
    _audit(db, action, parent_id, device.child_id, ip, old=device.id)
    db.commit()
    hub.kick(device.id, "revoked")
