"""Truy vấn dùng chung. Mọi hàm của phụ huynh đều lọc theo parent_id ngay trong câu
truy vấn để chống IDOR (F5): đoán id của trẻ nhà khác cũng chỉ nhận về None."""

import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from server.models import AuditLog, Child, Device, Policy
from server.realtime import hub


def get_child_of_parent(db: Session, parent_id: int, child_id: int):
    return db.scalar(select(Child).where(Child.id == child_id, Child.parent_id == parent_id))


def list_children(db: Session, parent_id: int):
    return db.scalars(select(Child).where(Child.parent_id == parent_id).order_by(Child.id)).all()


def list_devices(db: Session, parent_id: int, child_id: int | None = None):
    """Thiết bị đang hoạt động (chưa gỡ) của phụ huynh, có thể lọc theo một trẻ."""
    query = (
        select(Device)
        .join(Child)
        .where(Child.parent_id == parent_id, Device.revoked_at.is_(None))
        .order_by(Device.enrolled_at)
    )
    if child_id is not None:
        query = query.where(Device.child_id == child_id)
    return db.scalars(query).all()


def get_device_of_parent(db: Session, parent_id: int, device_id: str):
    return db.scalar(
        select(Device).join(Child).where(Device.id == device_id, Child.parent_id == parent_id)
    )


def policy_for_device(db: Session, device_id: str):
    device = db.get(Device, device_id)
    if device is None or device.revoked_at is not None:
        return None
    return latest_policy(db, device.child_id)


def latest_policy(db: Session, child_id: int):
    return db.scalar(
        select(Policy).where(Policy.child_id == child_id).order_by(Policy.version.desc()).limit(1)
    )


def save_policy(db: Session, child: Child, body: dict, parent_id: int | None, ip: str | None):
    """Tạo phiên bản mới (version + 1) và ghi audit cũ/mới trong cùng một giao dịch."""
    old = latest_policy(db, child.id)
    new = Policy(
        child_id=child.id,
        version=(old.version + 1) if old else 1,
        body_json=json.dumps(body, ensure_ascii=False, sort_keys=True),
        created_by=parent_id,
    )
    db.add(new)
    db.add(
        AuditLog(
            parent_id=parent_id,
            child_id=child.id,
            ip=ip,
            action="policy.update",
            old_value=old.body_json if old else None,
            new_value=new.body_json,
        )
    )
    db.commit()
    hub.notify(
        *db.scalars(
            select(Device.id).where(Device.child_id == child.id, Device.revoked_at.is_(None))
        )
    )
    return new
