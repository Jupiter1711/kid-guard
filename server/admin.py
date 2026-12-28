"""Vai trò admin: quản lý tài khoản phụ huynh, không xem được dữ liệu của trẻ (F5).

Đặt một tài khoản đã đăng ký thành admin, chạy từ thư mục gốc repo:
    python -m server.admin email@example.com
Chỉ có cách này. Trên web không có form nào đổi được vai trò.
"""

import sys

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from server.auth import normalize_email
from server.crud import list_devices
from server.db import SessionLocal, init_db
from server.models import AuditLog, Child, Device, Parent
from server.realtime import hub

ROLE = "admin"


def make_admin(db: Session, email: str) -> bool:
    account = db.scalar(select(Parent).where(Parent.email == normalize_email(email)))
    if account is None:
        return False
    db.add(
        AuditLog(parent_id=account.id, action="admin.grant", old_value=account.role, new_value=ROLE)
    )
    account.role = ROLE
    db.commit()
    return True


def list_accounts(db: Session):
    """Chỉ lấy những cột trang admin cần. Trẻ và máy chỉ được đếm, không lấy tên."""
    return db.execute(
        select(
            Parent.id,
            Parent.email,
            Parent.role,
            Parent.created_at,
            Parent.locked_until,
            func.count(Child.id.distinct()).label("children"),
            func.count(Device.id).label("devices"),
        )
        .select_from(Parent)
        .outerjoin(Parent.children)
        .outerjoin(Child.devices.and_(Device.revoked_at.is_(None)))
        .group_by(Parent.id)
        .order_by(Parent.id)
    ).all()


def unlock_login(db: Session, account: Parent, admin_id: int, ip: str | None) -> None:
    account.failed_logins = 0
    account.locked_until = None
    db.add(
        AuditLog(parent_id=admin_id, ip=ip, action="admin.unlock_login", old_value=account.email)
    )
    db.commit()


def delete_account(db: Session, account: Parent, admin_id: int, ip: str | None) -> None:
    """Xóa một dòng trong parents; khóa ngoại ON DELETE CASCADE xóa mọi dữ liệu còn lại:
    phiên đăng nhập, trẻ, máy, luật, báo cáo, yêu cầu."""
    device_ids = [d.id for d in list_devices(db, account.id)]
    db.add(
        AuditLog(parent_id=admin_id, ip=ip, action="admin.delete_account", old_value=account.email)
    )
    db.execute(delete(Parent).where(Parent.id == account.id))
    db.commit()
    for device_id in device_ids:
        hub.kick(device_id, "revoked")


def main(argv: list[str]) -> int:
    if len(argv) != 2 or "@" not in argv[1]:
        print(__doc__)
        return 1
    init_db()
    with SessionLocal() as db:
        if not make_admin(db, argv[1]):
            print(f"Chưa có tài khoản {argv[1]}. Hãy đăng ký trên web trước.")
            return 1
    print(f"{argv[1]} đã là admin. Mở trang /admin để quản lý tài khoản.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
