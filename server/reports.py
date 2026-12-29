"""Số liệu báo cáo (F3). Phụ huynh và trẻ dùng CHUNG hàm này nên luôn thấy như nhau (NT5).

Người gọi phải lấy child_id từ get_child_of_parent hoặc từ phiên child-view.
"""

from datetime import date, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from server.clock import day_start_utc, vn_day
from server.crud import latest_policy
from server.models import (
    ChildRequest,
    Command,
    DailyUsage,
    Device,
    DeviceSecurityLog,
    Event,
    utcnow,
)
from server.policy_form import DAYS

EYE_REST_SEC = 20 * 60  # quy tắc 20-20-20: cứ 20 phút thì nghỉ mắt một lần
RANGES = {"today": "Hôm nay", "7d": "7 ngày qua", "8w": "8 tuần qua"}
WEEKS = 8
TOP = 10
SECURITY_LIMIT = 20

# Chương trình Windows tự chạy nền, không phải trẻ mở. Top ứng dụng bỏ qua các tên này,
# bảng events vẫn giữ nguyên. Muốn bỏ thêm thì ghi thêm một dòng, viết chữ thường.
BACKGROUND_APPS = (
    "defendersessionhelper.exe",
    "filecoauth.exe",
    "filesyncconfig.exe",
    "gamebar.exe",
    "gamebarftserver.exe",
    "identity_helper.exe",
    "msedgewebview2.exe",
    "onedrive.exe",
    "onedrive.sync.service.exe",
    "onedrivesetup.exe",
    "onedrivestandaloneupdater.exe",
    "openconsole.exe",
    "storedesktopextension.exe",
    "widgets.exe",
    "widgetservice.exe",
    "windowspackagemanagerserver.exe",
    "xboxgamebarwidgets.exe",
    "xboxpcappft.exe",
)

SECURITY_TEXT = {
    "clock_changed": "Đồng hồ Windows bị chỉnh",
    "tray_failure": "Biểu tượng OpenGuard bị tắt nhiều lần",
    "uninstalled": "Đã gỡ cài đặt OpenGuard",
}


def usage_by_day(db: Session, child_id: int, start: date, end: date) -> dict[date, int]:
    rows = db.execute(
        select(DailyUsage.day, func.sum(DailyUsage.used_sec))
        .where(DailyUsage.child_id == child_id, DailyUsage.day.between(start, end))
        .group_by(DailyUsage.day)
    )
    return dict(rows.all())


def today_summary(db: Session, child_id: int, today: date | None = None) -> dict:
    today = today or vn_day(utcnow())
    used = usage_by_day(db, child_id, today, today).get(today, 0)
    policy = latest_policy(db, child_id)
    quota = 0
    if policy:
        time = policy.body["time"]
        quota = time["quota_weekday_min" if today.weekday() < 5 else "quota_weekend_min"]
    bonus = db.scalar(
        select(func.coalesce(func.sum(Command.value), 0))
        .join(Device, Device.id == Command.device_id)
        .where(
            Device.child_id == child_id,
            Command.type == "add_minutes",
            Command.acked_at.is_not(None),
            Command.acked_at >= day_start_utc(today),
        )
    )
    total = (quota + bonus) * 60
    return {
        "used": used,
        "quota": quota * 60,
        "bonus": bonus * 60,
        "left": max(0, total - used),
        "eye_rests": used // EYE_REST_SEC,
        "percent": min(100, round(used * 100 / total)) if total else 100,
    }


def _columns(db: Session, child_id: int, range_key: str, today: date) -> list[dict]:
    if range_key == "7d":
        start = today - timedelta(days=6)
        usage = usage_by_day(db, child_id, start, today)
        days = [start + timedelta(days=i) for i in range(7)]
        columns = [
            {
                "label": f"{'CN' if d.weekday() == 6 else f'T{d.weekday() + 2}'}",
                "sub": f"{d:%d/%m}",
                "title": f"{DAYS[d.weekday()]} {d:%d/%m}",
                "seconds": usage.get(d, 0),
            }
            for d in days
        ]
    else:
        monday = today - timedelta(days=today.weekday())
        weeks = [monday - timedelta(weeks=i) for i in reversed(range(WEEKS))]
        usage = usage_by_day(db, child_id, weeks[0], today)
        columns = [
            {
                "label": f"{w:%d/%m}",
                "sub": "",
                "title": f"Tuần {w:%d/%m}–{w + timedelta(days=6):%d/%m}",
                "seconds": sum(usage.get(w + timedelta(days=i), 0) for i in range(7)),
            }
            for w in weeks
        ]
    peak = max((c["seconds"] for c in columns), default=0)
    for column in columns:
        column["percent"] = round(column["seconds"] * 100 / peak, 1) if peak else 0
    return columns


def _ranked(rows) -> list[dict]:
    items = [{"name": name, "value": value} for name, value in rows]
    peak = max((i["value"] for i in items), default=0)
    for item in items:
        item["percent"] = round(item["value"] * 100 / peak, 1) if peak else 0
    return items


def build(db: Session, child_id: int, range_key: str, today: date | None = None) -> dict:
    today = today or vn_day(utcnow())
    first_day = {
        "today": today,
        "7d": today - timedelta(days=6),
        "8w": today - timedelta(days=today.weekday(), weeks=WEEKS - 1),
    }[range_key]
    since, until = day_start_utc(first_day), day_start_utc(today + timedelta(days=1))
    in_range = (Event.child_id == child_id, Event.ts >= since, Event.ts < until)

    def top(kind: str, measure, *conditions):
        return _ranked(
            db.execute(
                select(Event.subject, measure)
                .where(*in_range, Event.type == kind, Event.subject.is_not(None), *conditions)
                .group_by(Event.subject)
                .having(measure > 0)
                .order_by(measure.desc(), Event.subject)
                .limit(TOP)
            )
        )

    counts = dict(
        db.execute(select(Event.type, func.count()).where(*in_range).group_by(Event.type)).all()
    )
    request_counts = dict(
        db.execute(
            select(ChildRequest.state, func.count())
            .where(
                ChildRequest.child_id == child_id,
                ChildRequest.created_at >= since,
                ChildRequest.created_at < until,
            )
            .group_by(ChildRequest.state)
        ).all()
    )
    security = db.execute(
        select(DeviceSecurityLog, Device.name)
        .join(Device, Device.id == DeviceSecurityLog.device_id)
        .where(
            DeviceSecurityLog.child_id == child_id,
            DeviceSecurityLog.ts >= since,
            DeviceSecurityLog.ts < until,
        )
        .order_by(DeviceSecurityLog.ts.desc())
        .limit(SECURITY_LIMIT)
    )
    columns = [] if range_key == "today" else _columns(db, child_id, range_key, today)
    return {
        "range": range_key,
        "today": today_summary(db, child_id, today),
        "columns": columns,
        "total": sum(c["seconds"] for c in columns),
        "top_apps": top(
            "app_stop",
            func.sum(Event.duration_sec),
            func.lower(Event.subject).not_in(BACKGROUND_APPS),
        ),
        "top_domains": top("domain_query", func.count()),
        "blocked_apps": top("blocked_app", func.count()),
        "blocked_domains": top("blocked_domain", func.count()),
        "blocked_app_count": counts.get("blocked_app", 0),
        "blocked_domain_count": counts.get("blocked_domain", 0),
        "locked_count": counts.get("locked", 0),
        "requests": request_counts,
        "security": [
            {"ts": row.ts, "device": name, "text": _security_text(row)} for row, name in security
        ],
    }


def _security_text(row: DeviceSecurityLog) -> str:
    text = SECURITY_TEXT.get(row.type, row.type)
    if row.type == "clock_changed" and row.value:
        minutes = max(1, abs(row.value) // 60)
        text += f", {'lùi' if row.value < 0 else 'nhanh'} {minutes} phút"
    return text
