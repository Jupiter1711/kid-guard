"""Lược đồ dữ liệu: 1 phụ huynh : n trẻ : m thiết bị (F4).

Quy ước:
- Mã bí mật (mã ghép, token, phiên) chỉ lưu bản băm SHA-256, không lưu bản gốc (F5).
- Thời gian lưu dạng UTC.
"""

import json
from datetime import UTC, date, datetime

from sqlalchemy import ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from server.db import Base


def utcnow():
    return datetime.now(UTC).replace(tzinfo=None)


class Parent(Base):
    __tablename__ = "parents"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))  # Argon2id
    role: Mapped[str] = mapped_column(String(16), default="parent")  # parent | admin
    failed_logins: Mapped[int] = mapped_column(default=0)
    locked_until: Mapped[datetime | None]
    totp_secret: Mapped[str | None] = mapped_column(String(255))  # AES-GCM, NULL là chưa bật
    totp_last_step: Mapped[int] = mapped_column(default=0)  # mã đã dùng không dùng lại được
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

    children: Mapped[list["Child"]] = relationship(
        back_populates="parent", cascade="all, delete-orphan"
    )


class Child(Base):
    __tablename__ = "children"

    id: Mapped[int] = mapped_column(primary_key=True)
    parent_id: Mapped[int] = mapped_column(ForeignKey("parents.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

    parent: Mapped[Parent] = relationship(back_populates="children")
    devices: Mapped[list["Device"]] = relationship(
        back_populates="child", cascade="all, delete-orphan"
    )
    policies: Mapped[list["Policy"]] = relationship(
        back_populates="child", cascade="all, delete-orphan"
    )


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)  # "dev_<hex>"
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(64))
    fingerprint_hash: Mapped[str] = mapped_column(String(64))
    enrolled_at: Mapped[datetime] = mapped_column(default=utcnow)
    revoked_at: Mapped[datetime | None]  # khác NULL = đã gỡ, mọi token bị từ chối

    child: Mapped[Child] = relationship(back_populates="devices")


class Policy(Base):
    """Giữ mọi phiên bản: sự kiện ghi policy_id, audit cần giá trị cũ và mới."""

    __tablename__ = "policies"
    __table_args__ = (UniqueConstraint("child_id", "version"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"), index=True)
    version: Mapped[int]
    body_json: Mapped[str] = mapped_column(Text)  # phần "time/apps/web" theo docs/API.md mục 1
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("parents.id", ondelete="SET NULL"))

    child: Mapped[Child] = relationship(back_populates="policies")

    @property
    def body(self):
        return json.loads(self.body_json)


class PairingCode(Base):
    __tablename__ = "pairing_codes"

    code_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"))
    expires_at: Mapped[datetime]
    used_at: Mapped[datetime | None]


class DeviceToken(Base):
    __tablename__ = "device_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(8))  # access | refresh
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]


class WebSession(Base):
    """Phiên đăng nhập của phụ huynh; lưu phía server để đăng xuất là hủy thật (F5)."""

    __tablename__ = "web_sessions"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    parent_id: Mapped[int] = mapped_column(ForeignKey("parents.id", ondelete="CASCADE"), index=True)
    csrf_token: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime]


class Command(Base):
    """Lệnh chờ gửi xuống agent: lock_now | unlock | add_minutes | suspend | resume | wipe_data."""

    __tablename__ = "commands"

    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    type: Mapped[str] = mapped_column(String(16))
    value: Mapped[int | None]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    acked_at: Mapped[datetime | None]


class DeviceStatus(Base):
    """Trạng thái mới nhất agent báo qua heartbeat (1 dòng / thiết bị, ghi đè mỗi 60 giây).

    Bảng riêng thay vì thêm cột vào `devices` để database cũ không phải tạo lại.
    """

    __tablename__ = "device_status"

    device_id: Mapped[str] = mapped_column(
        ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True
    )
    state: Mapped[str] = mapped_column(String(8))  # active | idle | locked
    policy_version: Mapped[int]
    clock_skew_sec: Mapped[int]  # giờ agent - giờ server; lệch nhiều = có thể chỉnh đồng hồ
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)


class AuditLog(Base):
    """Ai, lúc nào, từ IP nào, giá trị cũ và mới (F4). Trẻ được xem (NT5)."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(default=utcnow, index=True)
    parent_id: Mapped[int | None] = mapped_column(ForeignKey("parents.id", ondelete="SET NULL"))
    child_id: Mapped[int | None] = mapped_column(
        ForeignKey("children.id", ondelete="CASCADE"), index=True
    )
    ip: Mapped[str | None] = mapped_column(String(45))
    action: Mapped[str] = mapped_column(String(40))  # vd: policy.update, device.revoke
    old_value: Mapped[str | None] = mapped_column(Text)
    new_value: Mapped[str | None] = mapped_column(Text)


class Event(Base):
    """Sự kiện hoạt động, đúng 7 trường của đề (F3); id chỉ là khóa chính."""

    __tablename__ = "events"
    __table_args__ = (Index("ix_events_child_ts", "child_id", "ts"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime]
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"))
    type: Mapped[str] = mapped_column(String(20))
    subject: Mapped[str | None] = mapped_column(String(253))
    duration_sec: Mapped[int | None]
    policy_id: Mapped[int | None] = mapped_column(ForeignKey("policies.id", ondelete="SET NULL"))


class EventReceipt(Base):
    """Khóa chống trùng: id ngẫu nhiên đã nhận từ từng máy, tách khỏi 7 trường của sự kiện."""

    __tablename__ = "event_receipts"

    device_id: Mapped[str] = mapped_column(
        ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True
    )
    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    received_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)


class DeviceSecurityLog(Base):
    """Sự kiện an ninh của máy (D8): clock_changed | tray_failure | uninstalled."""

    __tablename__ = "device_security_log"
    __table_args__ = (Index("ix_security_child_ts", "child_id", "ts"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime]
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"))
    type: Mapped[str] = mapped_column(String(20))
    value: Mapped[int | None]


class DailyUsage(Base):
    """Thời gian dùng mỗi ngày (giờ VN), lấy từ used_sec_today của heartbeat."""

    __tablename__ = "daily_usage"

    device_id: Mapped[str] = mapped_column(
        ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True
    )
    day: Mapped[date] = mapped_column(primary_key=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"), index=True)
    used_sec: Mapped[int]


class ChildRequest(Base):
    """Trẻ xin thêm giờ hoặc báo chặn nhầm (NT3). Lời nhắn hai phía mã hóa AES-GCM."""

    __tablename__ = "child_requests"
    __table_args__ = (UniqueConstraint("device_id", "client_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(String(36))
    kind: Mapped[str] = mapped_column(String(16))
    minutes: Mapped[int | None]
    subject: Mapped[str | None] = mapped_column(String(253))
    reason_enc: Mapped[str] = mapped_column(Text)
    state: Mapped[str] = mapped_column(String(8), default="pending")
    granted_minutes: Mapped[int | None]
    message_enc: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    decided_at: Mapped[datetime | None]


class Chore(Base):
    """Việc phụ huynh giao, con làm xong thì được cộng giờ (F1). Tên việc mã hóa AES-GCM."""

    __tablename__ = "chores"

    id: Mapped[int] = mapped_column(primary_key=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"), index=True)
    title_enc: Mapped[str] = mapped_column(Text)
    minutes: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    done_at: Mapped[datetime | None]


class ChildViewToken(Base):
    """Vai trò child-view: mã mở trang (code, dùng 1 lần) và phiên xem chỉ đọc (session)."""

    __tablename__ = "child_view_tokens"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(8))
    expires_at: Mapped[datetime]
