"""Heartbeat 60 giây và hàng đợi lệnh (docs/API.md mục 4).

Agent gửi trạng thái → server ghi lại, trả giờ server, policy_version mới nhất và các lệnh
chưa được xác nhận. Lệnh được gửi lại ở mỗi heartbeat cho tới khi agent báo đã làm (ack).
WebSocket (mục 4d) đẩy đúng nội dung này ngay khi có lệnh mới.
"""

from datetime import datetime, timedelta
from typing import Literal

from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from server import events
from server.clock import iso_utc, to_naive_utc, vn_day
from server.crud import latest_policy
from server.devices import HEARTBEAT_SEC
from server.models import AuditLog, Command, DailyUsage, Device, DeviceStatus, utcnow
from server.realtime import hub

ParentCommand = Literal["lock_now", "unlock", "add_minutes", "suspend", "resume"]
COMMAND_TTL = timedelta(hours=24)  # lệnh quá 24 giờ chưa làm thì bỏ, tránh "khóa ngay" từ hôm qua
OVERRIDE_TYPES = {"unlock", "add_minutes", "suspend"}
ADD_MINUTES_MAX = 240
SUSPEND_MINUTES = 120  # tạm nghỉ của phụ huynh (F4)


def command_id(cmd: Command) -> str:
    return f"cmd_{cmd.id}"


def _parse_command_ids(ids: list[str]) -> list[int]:
    out = []
    for raw in ids:
        prefix, _, num = raw.partition("_")
        if prefix == "cmd" and num.isdigit():
            out.append(int(num))
    return out


def pending_payload(db: Session, device: Device, now: datetime) -> dict:
    """Phần chung của phản hồi heartbeat và tin WebSocket."""
    pending = db.scalars(
        select(Command)
        .where(
            Command.device_id == device.id,
            Command.acked_at.is_(None),
            # Lệnh xóa không hết hạn: máy tắt lâu ngày bật lại vẫn phải xóa bộ đệm
            or_(Command.created_at > now - COMMAND_TTL, Command.type == "wipe_data"),
        )
        .order_by(Command.id)
    ).all()
    policy = latest_policy(db, device.child_id)
    return {
        "server_time": iso_utc(now),
        "policy_version": policy.version if policy else 0,
        "commands": [
            {
                "id": command_id(c),
                "type": c.type,
                "value": c.value,
                "created_at": iso_utc(c.created_at),
            }
            for c in pending
        ],
    }


def process_heartbeat(
    db: Session,
    device: Device,
    *,
    policy_version: int,
    used_sec_today: int,
    state: str,
    agent_time: datetime,
    acked_commands: list[str],
) -> dict:
    now = utcnow()

    status = db.get(DeviceStatus, device.id) or DeviceStatus(device_id=device.id)
    status.state = state
    status.policy_version = policy_version
    status.clock_skew_sec = int((to_naive_utc(agent_time) - now).total_seconds())
    status.updated_at = now
    db.add(status)

    usage = db.get(DailyUsage, (device.id, vn_day(now))) or DailyUsage(
        device_id=device.id, day=vn_day(now), child_id=device.child_id
    )
    usage.used_sec = used_sec_today
    db.add(usage)

    # Chỉ ack được lệnh của CHÍNH thiết bị này (không đụng được lệnh của máy khác)
    ack_ids = _parse_command_ids(acked_commands)
    if ack_ids:
        db.execute(
            update(Command)
            .where(
                Command.id.in_(ack_ids),
                Command.device_id == device.id,
                Command.acked_at.is_(None),
            )
            .values(acked_at=now)
        )

    payload = pending_payload(db, device, now)
    db.commit()
    return {**payload, "next_heartbeat_sec": HEARTBEAT_SEC}


def add_command(
    db: Session, device: Device, cmd_type: str, value: int | None, parent_id: int, ip: str | None
) -> Command:
    """Xếp lệnh vào hàng đợi, chưa commit để người gọi gộp vào giao dịch của mình."""
    if cmd_type == "suspend":
        value = SUSPEND_MINUTES
    cmd = Command(device_id=device.id, type=cmd_type, value=value)
    db.add(cmd)
    db.flush()
    db.add(
        AuditLog(
            parent_id=parent_id,
            child_id=device.child_id,
            ip=ip,
            action=f"command.{cmd_type}",
            new_value=f"{device.id} value={value}",
        )
    )
    if cmd_type in OVERRIDE_TYPES:
        events.record(db, device, "override_granted")
    return cmd


def suspended_until(db: Session, device_id: str, now: datetime) -> datetime | None:
    """Máy đang tạm nghỉ tới lúc nào. Tính từ lúc phụ huynh bấm, giống cách agent tính."""
    last = db.scalar(
        select(Command)
        .where(Command.device_id == device_id, Command.type.in_(("suspend", "resume", "lock_now")))
        .order_by(Command.id.desc())
        .limit(1)
    )
    if last is None or last.type != "suspend":
        return None
    until = last.created_at + timedelta(minutes=last.value)
    return until if until > now else None


def enqueue_command(
    db: Session, device: Device, cmd_type: str, value: int | None, parent_id: int, ip: str | None
) -> Command:
    cmd = add_command(db, device, cmd_type, value, parent_id, ip)
    db.commit()
    hub.notify(device.id)
    return cmd
