"""Trusted Vietnamese civil time and durable command effects."""

from datetime import datetime, timedelta

if __package__:
    from .time_policy import VIETNAM
else:
    from time_policy import VIETNAM

MAX_DRIFT_SECONDS = 120


class Clock:
    def __init__(self, start, tick):
        self.anchor = start
        self.tick = tick
        self.synced = False
        self.reported = 0

    def sync(self, server_time, tick):
        self.anchor = server_time.astimezone(VIETNAM)
        self.tick = tick
        self.synced = True

    def now(self, tick):
        estimate = self.anchor + timedelta(seconds=tick - self.tick)
        if not self.synced and estimate.date() > self.anchor.date():
            return self.anchor.replace(hour=23, minute=59, second=59)
        return estimate

    def detect_change(self, wall, tick):
        if not self.synced:
            return False
        drift = (wall - self.now(tick)).total_seconds()
        if abs(drift) <= MAX_DRIFT_SECONDS:
            self.reported = 0
            return False
        # Compare with the last report so a clock that is already off can be reported again.
        if abs(drift - self.reported) <= MAX_DRIFT_SECONDS:
            return False
        self.reported = drift
        return True


def apply_commands(state, commands, confirmed=()):
    seen = set(state.get("seen", []))
    acks = [key for key in state.get("acks", []) if key not in confirmed]
    for command in commands:
        key = command.get("id")
        if not isinstance(key, str) or not key:
            continue
        if key not in seen:
            kind = command.get("type")
            if kind == "add_minutes":
                minutes = command.get("value")
                if type(minutes) is not int or not 1 <= minutes <= 240:
                    continue
                state["bonus"] = state.get("bonus", 0) + minutes
            elif kind == "wipe_data":
                state["wipe_pending"] = True
            elif kind in {"lock_now", "unlock"}:
                state["remote_lock"] = kind == "lock_now"
            else:
                continue
            seen.add(key)
        if key not in acks:
            acks.append(key)
    state.update(seen=sorted(seen), acks=acks)


def parse_response(response):
    when = datetime.fromisoformat(response["server_time"])
    commands = response.get("commands", [])
    if (
        when.tzinfo is None
        or not isinstance(commands, list)
        or not all(isinstance(c, dict) for c in commands)
    ):
        raise ValueError("Heartbeat không hợp lệ")
    return when, commands
