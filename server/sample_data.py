"""Dữ liệu mẫu để xem thử báo cáo khi chưa có agent gửi sự kiện.

    python -m server.sample_data

Thêm một máy ảo "PC mẫu" cho trẻ đầu tiên của tài khoản demo. Muốn bỏ thì bấm "Xóa toàn bộ dữ
liệu" ở trang báo cáo rồi gỡ máy. Số liệu là giả và cố định, không lấy từ ai.
"""

import sys
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from server.clock import day_start_utc, vn_day
from server.crud import latest_policy
from server.db import SessionLocal, init_db
from server.models import (
    Child,
    DailyUsage,
    Device,
    DeviceSecurityLog,
    DeviceStatus,
    Event,
    Parent,
    utcnow,
)
from server.seed import DEMO_EMAIL

DEVICE_ID = "dev_mau"
DAYS = 56
APPS = ("chrome.exe", "scratch.exe", "minecraft.exe", "winword.exe", "mspaint.exe", "vlc.exe")
SITES = ("khanacademy.org", "wikipedia.org", "vnexpress.net", "mit.edu", "google.com")
BLOCKED_SITES = ("example.com", "example.net", "example.org")


def add_sample(db: Session, child: Child) -> None:
    now = utcnow()
    today = vn_day(now)
    policy = latest_policy(db, child.id)
    device = Device(id=DEVICE_ID, child_id=child.id, name="PC mẫu", fingerprint_hash="mau")
    db.add(device)
    db.flush()
    owner = {"device_id": device.id, "child_id": child.id}

    def event(ts, kind, subject=None, seconds=None):
        if ts <= now:
            db.add(
                Event(
                    ts=ts,
                    type=kind,
                    subject=subject,
                    duration_sec=seconds,
                    policy_id=policy.id if policy else None,
                    **owner,
                )
            )

    for back in range(DAYS):
        day = today - timedelta(days=back)
        minutes = 35 + (back * 37) % 55 + (25 if day.weekday() >= 5 else 0)
        db.add(DailyUsage(day=day, used_sec=minutes * 60, **owner))
        start = day_start_utc(day) + timedelta(hours=8)
        for i, app in enumerate(APPS):
            share = minutes * 60 * (len(APPS) - i) // 21
            if (back + i) % 4 != 3:
                event(start + timedelta(minutes=20 * i), "app_stop", app, share)
        for i, site in enumerate(SITES):
            for n in range((back + i) % 3 + 1):
                event(start + timedelta(minutes=7 * i + n), "domain_query", site)
        for i, site in enumerate(BLOCKED_SITES[: back % 4]):
            event(start + timedelta(minutes=30 + i), "blocked_domain", site)
        if back % 3 == 0:
            event(start + timedelta(minutes=50), "blocked_app", "game.exe")
        if minutes > 80:
            event(start + timedelta(minutes=90), "locked")
    db.add(
        DeviceSecurityLog(ts=now - timedelta(days=2), type="clock_changed", value=-10800, **owner)
    )
    db.add(
        DeviceStatus(
            device_id=device.id,
            state="idle",
            used_sec_today=35 * 60,
            policy_version=policy.version if policy else 0,
            clock_skew_sec=0,
        )
    )
    db.commit()


def main() -> int:
    init_db()
    with SessionLocal() as db:
        child = db.scalar(
            select(Child).join(Parent).where(Parent.email == DEMO_EMAIL).order_by(Child.id)
        )
        if child is None:
            print("Chưa có tài khoản demo. Chạy trước: python -m server.seed")
            return 1
        if db.get(Device, DEVICE_ID):
            print("Đã có máy mẫu, bỏ qua.")
            return 0
        add_sample(db, child)
        print(f"Đã thêm {DAYS} ngày dữ liệu mẫu cho {child.name}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
