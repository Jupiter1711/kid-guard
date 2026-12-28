"""Yêu cầu của trẻ: xin thêm giờ, báo chặn nhầm (NT3 — docs/API.md mục 4c)."""

from datetime import datetime

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from server import crypto, events, heartbeat
from server.clock import day_start_utc, vn_day
from server.models import AuditLog, Child, ChildRequest, Device, EventReceipt, utcnow
from server.realtime import hub

SYNC_MAX = 20
PAGE_SIZE = 50
TEXT_MAX = 300

EXPIRED_MESSAGE = "Hôm nay bố mẹ chưa kịp trả lời. Nếu vẫn cần thêm giờ, em gửi lại nhé."
WIPED_MESSAGE = "Bố mẹ đã xóa dữ liệu cũ. Nếu vẫn cần, em gửi lại nhé."
REJECT_MESSAGE = "Lần này bố mẹ chưa đồng ý. Em hỏi trực tiếp bố mẹ nhé."
UNBLOCK_MESSAGE = "Bố mẹ đã xem lại và đồng ý với em."


class NotFound(LookupError):
    pass


class AlreadyDecided(ValueError):
    pass


def request_id(row: ChildRequest) -> str:
    return f"req_{row.id}"


def parse_request_id(raw: str) -> int | None:
    prefix, _, number = raw.partition("_")
    if prefix != "req" or not number.isascii() or not number.isdigit() or len(number) > 18:
        return None
    return int(number)


def _seal(row: ChildRequest, column: str, text: str) -> str:
    return crypto.encrypt(text, f"{row.device_id}:{row.client_id}:{column}")


def _open(row: ChildRequest, column: str, sealed: str | None) -> str:
    return crypto.decrypt(sealed, f"{row.device_id}:{row.client_id}:{column}")


def _clean_subject(raw: str | None) -> str | None:
    """Tên tệp hoặc tên miền cấp hai; thứ khác, ví dụ URL đầy đủ, thì không lưu (NT2)."""
    name = events.app_name(raw)
    if name is None or name.endswith(".exe"):
        return name
    return events.registrable_domain(name) or name


def view(row: ChildRequest) -> dict:
    return {
        "request_id": request_id(row),
        "child_id": row.child_id,
        "device_id": row.device_id,
        "kind": row.kind,
        "minutes": row.minutes,
        "granted_minutes": row.granted_minutes,
        "subject": row.subject,
        "reason": _open(row, "reason", row.reason_enc),
        "state": row.state,
        "message": _open(row, "message", row.message_enc),
        "created_at": row.created_at,
        "decided_at": row.decided_at,
    }


def expire_stale(db: Session, now: datetime) -> None:
    """Xin thêm giờ chỉ có nghĩa trong ngày: sang ngày mới thì trả lời "chưa kịp"."""
    stale = db.scalars(
        select(ChildRequest).where(
            ChildRequest.state == "pending",
            ChildRequest.kind == "extra_time",
            ChildRequest.created_at < day_start_utc(vn_day(now)),
        )
    ).all()
    for row in stale:
        row.state = "rejected"
        row.message_enc = _seal(row, "message", EXPIRED_MESSAGE)
        row.decided_at = now


def sync(db: Session, device: Device, items: list[dict]) -> list[dict]:
    now = utcnow()
    expire_stale(db, now)
    responses = []
    for item in items:
        client_id = str(item["id"])
        row = db.scalar(
            select(ChildRequest).where(
                ChildRequest.device_id == device.id, ChildRequest.client_id == client_id
            )
        )
        if row is None and db.get(EventReceipt, (device.id, client_id)):
            responses.append({"id": client_id, "state": "rejected", "message": WIPED_MESSAGE})
            continue
        if row is None:
            row = ChildRequest(
                device_id=device.id,
                child_id=device.child_id,
                client_id=client_id,
                kind=item["kind"],
                minutes=item["minutes"],
                subject=_clean_subject(item["subject"]),
                state="pending",
                created_at=now,
            )
            row.reason_enc = _seal(row, "reason", item["reason"])
            db.add(row)
            events.record(db, device, "unlock_request", row.subject)
            db.flush()
        responses.append(
            {
                "id": client_id,
                "state": row.state,
                "message": _open(row, "message", row.message_enc),
            }
        )
    db.commit()
    return responses


def list_for_parent(
    db: Session,
    parent_id: int,
    *,
    state: str | None = None,
    child_id: int | None = None,
    before: int | None = None,
    limit: int = PAGE_SIZE,
) -> list[dict]:
    expire_stale(db, utcnow())
    db.commit()
    query = (
        select(ChildRequest)
        .join(Child, Child.id == ChildRequest.child_id)
        .join(Device, Device.id == ChildRequest.device_id)
        .where(Child.parent_id == parent_id)
        .order_by(ChildRequest.id.desc())
        .limit(limit)
    )
    if state is not None:
        query = query.where(ChildRequest.state == state)
    if state == "pending":
        query = query.where(Device.revoked_at.is_(None))
    if child_id is not None:
        query = query.where(ChildRequest.child_id == child_id)
    if before is not None:
        query = query.where(ChildRequest.id < before)
    return [view(row) for row in db.scalars(query)]


def decide(
    db: Session,
    parent_id: int,
    raw_id: str,
    *,
    approve: bool,
    minutes: int | None,
    message: str,
    ip: str | None,
) -> ChildRequest:
    """Đổi trạng thái, tạo lệnh cộng giờ, ghi sự kiện và audit trong cùng một giao dịch."""
    now = utcnow()
    number = parse_request_id(raw_id)
    found = db.execute(
        select(ChildRequest, Device)
        .join(Child, Child.id == ChildRequest.child_id)
        .join(Device, Device.id == ChildRequest.device_id)
        .where(
            ChildRequest.id == number,
            Child.parent_id == parent_id,
            Device.revoked_at.is_(None),
        )
    ).first()
    if found is None:
        raise NotFound(raw_id)
    row, device = found
    if minutes is not None and (not approve or row.kind != "extra_time"):
        raise ValueError("Chỉ gửi minutes khi duyệt extra_time")
    expire_stale(db, now)
    db.commit()

    extra_time = approve and row.kind == "extra_time"
    granted = (minutes or row.minutes) if extra_time else None
    if not message:
        if extra_time:
            message = f"Bố mẹ cho em thêm {granted} phút."
        else:
            message = UNBLOCK_MESSAGE if approve else REJECT_MESSAGE
    changed = db.execute(
        update(ChildRequest)
        .where(ChildRequest.id == row.id, ChildRequest.state == "pending")
        .values(
            state="approved" if approve else "rejected",
            granted_minutes=granted,
            message_enc=_seal(row, "message", message),
            decided_at=now,
        )
    )
    if changed.rowcount != 1:
        db.rollback()
        raise AlreadyDecided(raw_id)
    if extra_time:
        heartbeat.add_command(db, device, "add_minutes", granted, parent_id, ip)
    db.add(
        AuditLog(
            parent_id=parent_id,
            child_id=row.child_id,
            ip=ip,
            action="request.approve" if approve else "request.reject",
            old_value="pending",
            new_value=f"{request_id(row)} {row.kind}" + (f" value={granted}" if granted else ""),
        )
    )
    db.commit()
    if extra_time:
        hub.notify(device.id)
    db.refresh(row)
    return row
