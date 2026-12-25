"""Heartbeat 60 giây và hàng đợi lệnh (docs/API.md mục 4).

Agent gửi trạng thái → server ghi lại, trả giờ server, policy_version mới nhất và các lệnh
chưa được xác nhận. Lệnh được gửi lại ở mỗi heartbeat cho tới khi agent báo đã làm (ack).
"""

from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from server.crud import latest_policy
from server.devices import HEARTBEAT_SEC
from server.models import AuditLog, Command, Device, DeviceStatus, utcnow

COMMAND_TTL = timedelta(hours=24)  # lệnh quá 24 giờ chưa làm thì bỏ, tránh "khóa ngay" từ hôm qua
COMMAND_TYPES = {"lock_now", "unlock", "add_minutes"}
ADD_MINUTES_MAX = 240


def command_id(cmd: Command) -> str:
    return f"cmd_{cmd.id}"


def _parse_command_ids(ids: list[str]) -> list[int]:
    out = []
    for raw in ids:
        prefix, _, num = raw.partition("_")
        if prefix == "cmd" and num.isdigit():
            out.append(int(num))
    return out


def to_naive_utc(dt: datetime) -> datetime:
    if dt.tzinfo is not None:
        dt = dt.astimezone(UTC).replace(tzinfo=None)
    return dt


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
    device.last_seen_at = now

    status = db.get(DeviceStatus, device.id) or DeviceStatus(device_id=device.id)
    status.state = state
    status.used_sec_today = used_sec_today
    status.policy_version = policy_version
    status.clock_skew_sec = int((to_naive_utc(agent_time) - now).total_seconds())
    status.updated_at = now
    db.add(status)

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

    pending = db.scalars(
        select(Command)
        .where(
            Command.device_id == device.id,
            Command.acked_at.is_(None),
            Command.created_at > now - COMMAND_TTL,
        )
        .order_by(Command.id)
    ).all()
    policy = latest_policy(db, device.child_id)
    db.commit()

    return {
        "server_time": now.replace(microsecond=0).isoformat() + "Z",
        "policy_version": policy.version if policy else 0,
        "commands": [
            {
                "id": command_id(c),
                "type": c.type,
                "value": c.value,
                "created_at": c.created_at.replace(microsecond=0).isoformat() + "Z",
            }
            for c in pending
        ],
        "next_heartbeat_sec": HEARTBEAT_SEC,
    }


def enqueue_command(
    db: Session, device: Device, cmd_type: str, value: int | None, parent_id: int, ip: str | None
) -> Command:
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
    db.commit()
    return cmd
