"""Lưu tối đa 90 ngày và nút "Xóa toàn bộ dữ liệu của con tôi" (F3)."""

import asyncio
import logging
from datetime import datetime

from fastapi.concurrency import run_in_threadpool
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from server.clock import vn_day
from server.crud import list_devices
from server.db import SessionLocal
from server.events import RETENTION, WIPE_ACTION, claim
from server.models import (
    AuditLog,
    Child,
    ChildRequest,
    ChildViewToken,
    Chore,
    Command,
    DailyUsage,
    Device,
    DeviceSecurityLog,
    DeviceStatus,
    DeviceToken,
    Event,
    EventReceipt,
    PairingCode,
    WebSession,
    utcnow,
)
from server.realtime import hub

PURGE_EVERY_SEC = 6 * 3600

log = logging.getLogger("openguard.privacy")


def purge_expired(db: Session, now: datetime | None = None) -> int:
    """Token thiết bị cũng giữ 90 ngày: máy tắt lâu ngày quay lại phải còn nhận được
    token_expired để đi refresh, thay vì invalid_token khiến agent tự gỡ ghép."""
    now = now or utcnow()
    cutoff = now - RETENTION
    removed = 0
    for statement in (
        delete(Event).where(Event.ts < cutoff),
        delete(DeviceSecurityLog).where(DeviceSecurityLog.ts < cutoff),
        delete(EventReceipt).where(EventReceipt.received_at < cutoff),
        delete(ChildRequest).where(ChildRequest.created_at < cutoff),
        delete(Chore).where(Chore.created_at < cutoff),
        delete(DailyUsage).where(DailyUsage.day < vn_day(cutoff)),
        delete(AuditLog).where(AuditLog.ts < cutoff),
        delete(Command).where(Command.created_at < cutoff),
        delete(DeviceStatus).where(DeviceStatus.updated_at < cutoff),
        delete(Device).where(Device.revoked_at < cutoff),
        delete(DeviceToken).where(DeviceToken.expires_at < cutoff),
        delete(WebSession).where(WebSession.expires_at < now),
        delete(PairingCode).where(PairingCode.expires_at < now),
        delete(ChildViewToken).where(ChildViewToken.expires_at < now),
    ):
        removed += db.execute(statement).rowcount
    db.commit()
    return removed


def _purge_once() -> int:
    with SessionLocal() as db:
        return purge_expired(db)


async def purge_forever() -> None:
    while True:
        try:
            log.info("Đã xóa %d dòng quá hạn", await run_in_threadpool(_purge_once))
        except Exception:
            log.exception("Không xóa được dữ liệu quá hạn, sẽ thử lại")
        await asyncio.sleep(PURGE_EVERY_SEC)


def wipe_child(db: Session, child: Child, parent_id: int, ip: str | None) -> None:
    """Xóa mọi dữ liệu hoạt động của trẻ và ra lệnh cho agent xóa bộ đệm.

    Giữ lại hồ sơ, luật, thiết bị đã ghép và nhật ký thay đổi của phụ huynh. Sự kiện xảy ra
    trước lúc xóa mà agent gửi lên muộn sẽ bị từ chối (xem events.last_wipe).
    """
    now = utcnow()
    for row in db.scalars(select(ChildRequest).where(ChildRequest.child_id == child.id)):
        claim(db, row.device_id, row.client_id, now)
    for model in (Event, DeviceSecurityLog, DailyUsage, ChildRequest, Chore):
        db.execute(delete(model).where(model.child_id == child.id))
    device_ids = select(Device.id).where(Device.child_id == child.id)
    db.execute(delete(DeviceStatus).where(DeviceStatus.device_id.in_(device_ids)))

    devices = list_devices(db, parent_id, child_id=child.id)
    db.add_all(Command(device_id=d.id, type="wipe_data", created_at=now) for d in devices)
    db.add(AuditLog(ts=now, parent_id=parent_id, child_id=child.id, ip=ip, action=WIPE_ACTION))
    db.commit()
    hub.notify(*(d.id for d in devices))
