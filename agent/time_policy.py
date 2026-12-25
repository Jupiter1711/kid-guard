"""Daily quotas and half-hour slots in Vietnamese civil time."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

VIETNAM = timezone(timedelta(hours=7))
OPEN_WEEK = ("1" * 48,) * 7


@dataclass(frozen=True)
class TimePolicy:
    weekday_minutes: int
    weekend_minutes: int
    schedule: tuple[str, ...]
    grace_seconds: int
    idle_limit_seconds: int = 300
    warn_before_minutes: tuple[int, ...] = (10, 5, 1)

    @classmethod
    def from_policy(cls, policy):
        if not isinstance(policy, dict):
            raise ValueError("Policy phải là một object")
        if "time" in policy:
            settings = policy["time"]
            if not isinstance(settings, dict):
                raise ValueError("time phải là một object")
            weekday = settings.get("quota_weekday_min")
            weekend = settings.get("quota_weekend_min")
            rows = settings.get("schedule")
            grace = settings.get("grace_sec", 60)
            idle_limit = settings.get("idle_limit_sec", 300)
            warn_before = settings.get("warn_before_min", (10, 5, 1))
        else:
            weekday = weekend = policy.get("quota_minutes")
            rows = OPEN_WEEK
            grace = 60
            idle_limit = 300
            warn_before = (10, 5, 1)

        for minutes in (weekday, weekend):
            if type(minutes) is not int or not 0 <= minutes <= 1440:
                raise ValueError("Quota phải là số nguyên từ 0 đến 1440 phút")
        if (
            not isinstance(rows, (list, tuple))
            or len(rows) != 7
            or any(
                not isinstance(row, str) or len(row) != 48 or set(row) - {"0", "1"} for row in rows
            )
        ):
            raise ValueError("Lịch cần 7 chuỗi, mỗi chuỗi có 48 ký tự 0 hoặc 1")
        if type(grace) is not int or grace < 0:
            raise ValueError("grace_sec phải là số giây nguyên không âm")
        if type(idle_limit) is not int or idle_limit < 0:
            raise ValueError("idle_limit_sec phải là số giây nguyên không âm")
        if not isinstance(warn_before, (list, tuple)) or any(
            type(minutes) is not int or minutes <= 0 for minutes in warn_before
        ):
            raise ValueError("warn_before_min phải là danh sách số phút nguyên dương")
        return cls(
            weekday,
            weekend,
            tuple(rows),
            grace,
            idle_limit,
            tuple(sorted(set(warn_before), reverse=True)),
        )

    def evaluate(self, when: datetime, used_seconds: float, bonus_minutes: int = 0):
        if when.utcoffset() is None:
            raise ValueError("Thời điểm phải có múi giờ")
        local = when.astimezone(VIETNAM)
        day = local.weekday()  # Monday = 0, Sunday = 6.
        slot = local.hour * 2 + local.minute // 30
        minutes = self.weekday_minutes if day < 5 else self.weekend_minutes
        minutes += bonus_minutes
        remaining = max(0, minutes * 60 - used_seconds)
        if self.schedule[day][slot] == "0":
            return minutes, remaining, "outside_schedule"
        if remaining == 0:
            return minutes, remaining, "quota_exhausted"
        return minutes, remaining, "allowed"
