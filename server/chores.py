"""Việc có thưởng: phụ huynh giao, con làm xong thì được cộng giờ (F1).

Cộng giờ bằng lệnh add_minutes có sẵn nên agent không phải sửa.
"""

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from server import crypto, heartbeat
from server.clock import day_start_utc, vn_day
from server.models import AuditLog, Child, Chore, Device, utcnow
from server.realtime import hub

OPEN_MAX = 20
TITLE_MAX = 100


class ChoreError(ValueError):
    pass


def _context(child_id: int) -> str:
    return f"chore:{child_id}:title"


def _view(row: Chore) -> dict:
    title = crypto.decrypt(row.title_enc, _context(row.child_id))
    return {"id": row.id, "title": title, "minutes": row.minutes, "done_at": row.done_at}


def for_child(db: Session, child_id: int) -> dict:
    """Việc đang chờ và việc xong hôm nay. Phụ huynh và trẻ thấy như nhau (NT5)."""
    mine = select(Chore).where(Chore.child_id == child_id).order_by(Chore.id)
    today = day_start_utc(vn_day(utcnow()))
    return {
        "open": [_view(row) for row in db.scalars(mine.where(Chore.done_at.is_(None)))],
        "done": [_view(row) for row in db.scalars(mine.where(Chore.done_at >= today))],
    }


def find(db: Session, child: Child, chore_id: int) -> Chore | None:
    return db.scalar(select(Chore).where(Chore.id == chore_id, Chore.child_id == child.id))


def _audit(action: str, row: Chore, parent_id: int, ip: str | None) -> AuditLog:
    return AuditLog(
        parent_id=parent_id,
        child_id=row.child_id,
        ip=ip,
        action=action,
        new_value=f"chore_{row.id} value={row.minutes}",
    )


def create(
    db: Session, child: Child, title: str, minutes: str, parent_id: int, ip: str | None
) -> None:
    title = " ".join(title.split())
    if not 1 <= len(title) <= TITLE_MAX:
        raise ChoreError(f"Tên việc cần từ 1 đến {TITLE_MAX} ký tự")
    most = heartbeat.ADD_MINUTES_MAX
    if not (minutes.isascii() and minutes.isdigit() and 1 <= int(minutes) <= most):
        raise ChoreError(f"Số phút thưởng phải từ 1 đến {most}")
    waiting = select(func.count()).where(Chore.child_id == child.id, Chore.done_at.is_(None))
    if db.scalar(waiting) >= OPEN_MAX:
        raise ChoreError(f"Đang có {OPEN_MAX} việc chưa xong, hãy bỏ bớt trước khi giao thêm")
    row = Chore(
        child_id=child.id,
        title_enc=crypto.encrypt(title, _context(child.id)),
        minutes=int(minutes),
    )
    db.add(row)
    db.flush()
    db.add(_audit("chore.create", row, parent_id, ip))
    db.commit()


def finish(db: Session, row: Chore, device: Device, parent_id: int, ip: str | None) -> bool:
    """Đánh dấu xong và cộng giờ trong một giao dịch. Bấm hai lần thì chỉ cộng một lần."""
    changed = db.execute(
        update(Chore).where(Chore.id == row.id, Chore.done_at.is_(None)).values(done_at=utcnow())
    )
    if changed.rowcount != 1:
        db.rollback()
        return False
    heartbeat.add_command(db, device, "add_minutes", row.minutes, parent_id, ip)
    db.add(_audit("chore.done", row, parent_id, ip))
    db.commit()
    hub.notify(device.id)
    return True


def remove(db: Session, row: Chore, parent_id: int, ip: str | None) -> None:
    db.add(_audit("chore.delete", row, parent_id, ip))
    db.delete(row)
    db.commit()
