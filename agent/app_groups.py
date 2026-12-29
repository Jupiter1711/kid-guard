"""Daily time budgets for groups of apps (F1). Every group has its own counter."""

import time

# A longer gap means the machine slept, so do not count it.
MAX_TICK_SECONDS = 5


def read_groups(policy):
    """Return (name, app names, limit in seconds or None) for each valid group."""
    apps = policy.get("apps") if isinstance(policy, dict) else None
    rows = apps.get("groups") if isinstance(apps, dict) else None
    groups = []
    for row in rows if isinstance(rows, list) else ():
        if not isinstance(row, dict) or not isinstance(row.get("apps"), list):
            continue
        minutes = row.get("minutes")
        if minutes is not None and (type(minutes) is not int or minutes < 0):
            continue
        names = {str(name).casefold() for name in row["apps"]}
        groups.append((str(row.get("name")), names, None if minutes is None else minutes * 60))
    return groups


def closed_apps(groups, used):
    """Map each app whose group has no time left to the reason shown to the child."""
    return {
        app: f"Hôm nay nhóm {name} đã hết {limit // 60} phút bố mẹ cho."
        for name, apps, limit in groups
        if limit is not None and used.get(name, 0) >= limit
        for app in apps
    }


def summary(groups, used):
    return [
        {
            "name": name,
            "used_seconds": int(used.get(name, 0)),
            "limit_minutes": None if limit is None else limit // 60,
        }
        for name, _, limit in groups
    ]


class GroupTimer:
    def __init__(self):
        self.last_tick = None

    def count(self, groups, used, running, warn_before):
        """Add the time since the last call to every open group. Return a warning or None."""
        now = time.monotonic()
        delta = 0 if self.last_tick is None else min(now - self.last_tick, MAX_TICK_SECONDS)
        self.last_tick = now
        warning = None
        for name, apps, limit in groups:
            if not apps & running:
                continue
            before = used.get(name, 0)
            used[name] = before + delta
            for minutes in warn_before if limit is not None else ():
                if limit - before > minutes * 60 >= limit - used[name] > 0:
                    warning = f"Nhóm {name} còn {minutes} phút, em lưu lại trước khi ứng dụng đóng."
        return warning
