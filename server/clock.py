"""Giờ dùng chung: lưu UTC không kèm múi giờ, "ngày" tính theo giờ Việt Nam (docs/API.md).

Không dùng zoneinfo vì Windows thiếu dữ liệu múi giờ; Việt Nam không đổi giờ nên +7 là đủ.
"""

from datetime import UTC, date, datetime, time, timedelta, timezone

VN_TZ = timezone(timedelta(hours=7))


def to_naive_utc(dt: datetime) -> datetime:
    if dt.tzinfo is not None:
        dt = dt.astimezone(UTC).replace(tzinfo=None)
    return dt


def iso_utc(dt: datetime) -> str:
    return dt.replace(microsecond=0).isoformat() + "Z"


def to_vn(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC).astimezone(VN_TZ)


def vn_day(dt: datetime) -> date:
    return to_vn(dt).date()


def day_start_utc(day: date) -> datetime:
    """0 giờ của một ngày Việt Nam, đổi sang UTC để so với cột thời gian trong database."""
    return to_naive_utc(datetime.combine(day, time.min, tzinfo=VN_TZ))
