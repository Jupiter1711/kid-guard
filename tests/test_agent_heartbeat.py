from datetime import datetime, timedelta

from agent.heartbeat import Clock, apply_commands
from agent.time_policy import VIETNAM


def test_wall_clock_rollback_does_not_move_quota_day():
    start = datetime(2026, 12, 7, 1, tzinfo=VIETNAM)
    clock = Clock(start, 0)
    clock.sync(start, 0)
    wall = start - timedelta(hours=3)
    assert clock.now(10) == start + timedelta(seconds=10)
    assert clock.detect_change(wall, 10)
    assert not clock.detect_change(wall, 11)


def test_clock_already_off_reports_the_next_change_once():
    start = datetime(2026, 12, 29, 6, 27, tzinfo=VIETNAM)
    clock = Clock(start, 0)
    clock.sync(start, 0)
    drifts = [-447, -450, -10797, -10797, 0, -10797]
    reported = [d for d in drifts if clock.detect_change(start + timedelta(seconds=d), 0)]
    assert reported == [-447, -10797, -10797]


def test_reboot_without_sync_cannot_grant_tomorrow():
    start = datetime(2026, 12, 7, 23, 59, tzinfo=VIETNAM)
    clock = Clock(start, 0)
    assert clock.now(61).date() == start.date()
    clock.sync(start + timedelta(seconds=61), 61)
    assert clock.now(61).day == 8


def test_duplicate_command_across_restart():
    state = {}
    command = {"id": "cmd_7", "type": "add_minutes", "value": 30}
    apply_commands(state, [command])
    restored = dict(state)
    apply_commands(restored, [command])
    assert restored["bonus"] == 30
    assert restored["acks"] == ["cmd_7"]


def test_clock_requires_sync_after_power_off():
    start = datetime(2026, 12, 7, 1, tzinfo=VIETNAM)
    clock = Clock(start, 0)
    assert not clock.detect_change(start + timedelta(seconds=121), 0)
    clock.sync(start, 0)
    for seconds in (119, 120, 121):
        assert clock.detect_change(start + timedelta(seconds=seconds), 0) == (seconds > 120)
