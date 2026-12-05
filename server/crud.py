"""Truy vấn dùng chung. Mọi hàm của phụ huynh đều lọc theo parent_id ngay trong câu
truy vấn để chống IDOR (F5): đoán id của trẻ nhà khác cũng chỉ nhận về None."""
import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from server.models import AuditLog, Child, Policy


def get_child_of_parent(db: Session, parent_id: int, child_id: int):
    return db.scalar(select(Child).where(Child.id == child_id, Child.parent_id == parent_id))


def list_children(db: Session, parent_id: int):
    return db.scalars(select(Child).where(Child.parent_id == parent_id).order_by(Child.id)).all()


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
    db.add(AuditLog(
        parent_id=parent_id,
        child_id=child.id,
        ip=ip,
        action="policy.update",
        old_value=old.body_json if old else None,
        new_value=new.body_json,
    ))
    db.commit()
    return new
