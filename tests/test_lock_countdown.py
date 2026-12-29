"""Đếm ngược trước khi khóa: khay báo theo từng câu mới, nên chỉ đổi câu ở vài mốc."""

import re
from datetime import datetime

import pytest

from agent import time_policy
from server.seed import default_policy
from tests.test_service import service

NOON = datetime(2026, 12, 29, 12, tzinfo=time_policy.VIETNAM)


@pytest.mark.parametrize(
    ("grace", "marks"),
    [
        (60, {60: 60, 30: 30, 10: 10}),
        (45, {45: 45, 30: 30, 10: 10}),
        (5, {5: 5}),
        (120, {120: 120, 60: 60, 30: 30, 10: 10}),
    ],
)
def test_countdown_changes_only_at_a_few_marks(grace, marks, monkeypatch):
    policy = default_policy()
    policy["time"]["grace_sec"] = grace
    controller = service.Controller(
        {"policy": policy, "used_seconds": 24 * 3600, "day": "2026-12-29"}
    )
    controller.last_tick = 1000.0
    start = controller.last_tick + 1
    shown = {}
    for passed in range(grace):
        monkeypatch.setattr(service.time, "monotonic", lambda now=start + passed: now)
        assert not controller.step(False, 0, local=NOON)
        assert "lưu bài" in controller.notice
        seconds = int(re.search(r"sau (\d+) giây", controller.notice)[1])
        shown.setdefault(seconds, grace - passed)
    assert shown == marks

    monkeypatch.setattr(service.time, "monotonic", lambda: start + grace)
    assert controller.step(False, 0, local=NOON)
