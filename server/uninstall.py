"""Gỡ cài đặt hợp pháp (F4, docs/API.md mục 3.5).

Máy của trẻ hỏi mật khẩu phụ huynh rồi gửi về đây. Đúng thì server ghi sự kiện `uninstalled`
và thu hồi máy, sau đó máy mới tự gỡ. Tìm máy bằng fingerprint chứ không bằng token, nên máy
đã mất token vẫn gỡ được. Gọi lại nhiều lần cũng chỉ ghi một sự kiện.
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from server import auth, devices, two_factor
from server.models import Child, Device, DeviceSecurityLog, utcnow
from server.security import sha256_hex

KIND = "uninstalled"


def approve(
    db: Session, *, email: str, password: str, code: str, fingerprint: str, ip: str | None
) -> None:
    parent = auth.authenticate(db, email, password, ip)
    if parent.totp_secret:
        if not code:
            raise auth.AuthError("code_required", "Tài khoản bật đăng nhập hai bước, cần mã 6 số")
        two_factor.check_code(db, parent, code, ip)

    found = db.scalars(
        select(Device)
        .join(Child)
        .where(
            Child.parent_id == parent.id,
            Device.fingerprint_hash == sha256_hex(fingerprint),
        )
        .order_by(Device.enrolled_at.desc())
    ).all()
    if not found:
        raise devices.DeviceAuthError("not_found", "Tài khoản này không quản lý máy này")

    # Máy đã bị gỡ trên dashboard thì vẫn ghi sự kiện cho lần ghép gần nhất
    for device in [d for d in found if d.revoked_at is None] or found[:1]:
        recorded = select(DeviceSecurityLog.id).where(
            DeviceSecurityLog.device_id == device.id, DeviceSecurityLog.type == KIND
        )
        if db.scalar(recorded.limit(1)) is None:
            db.add(
                DeviceSecurityLog(
                    ts=utcnow(), device_id=device.id, child_id=device.child_id, type=KIND
                )
            )
            devices.revoke_device(db, device, parent.id, ip, action="device.uninstall")
