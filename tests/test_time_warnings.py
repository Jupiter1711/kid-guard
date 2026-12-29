"""Dòng nhắc sắp hết giờ: đúng số phút còn lại và nhắc lại sau khi được cộng giờ."""

from datetime import datetime

import pytest

from agent import time_policy
from tests.test_service import service

NOON = datetime(2026, 12, 29, 12, tzinfo=time_policy.VIETNAM)


@pytest.fixture
def child(monkeypatch):
    """`child(giây)` cho trẻ dùng máy thêm chừng đó giây, trả về các dòng nhắc mới hiện ra."""
    controller = service.Controller({"policy": {"quota_minutes": 12}, "day": "2026-12-29"})
    controller.last_tick = 1000.0
    clock = [controller.last_tick]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])

    def use(seconds):
        shown = []
        for _ in range(seconds):
            clock[0] += 1
            before = controller.notice
            controller.step(False, 0, local=NOON)
            if controller.notice and controller.notice != before:
                shown.append(controller.notice)
        return shown

    use.controller = controller
    return use


def text(minutes):
    return f"Còn {minutes} phút nữa là hết giờ hôm nay."


def test_every_mark_is_shown_once_and_then_goes_away(child):
    assert child(7 * 60) == [text(10), text(5)]
    assert child.controller.title == "Còn 5:00"
    child(15)
    assert child.controller.notice == ""


def test_added_time_clears_the_old_text_and_warns_again(child):
    child(7 * 60 + 5)
    assert child.controller.notice == text(5)
    child.controller.commands["bonus"] = 3
    assert child(1) == []
    assert child.controller.title == "Còn 7:54"
    assert child.controller.notice == ""
    assert child(4 * 60) == [text(5)]


def test_old_warning_does_not_come_back_after_a_break(child):
    child(3 * 60)
    child.controller.commands["suspended_until"] = "2026-12-29T14:00:00+07:00"
    child(5)
    assert "tạm nghỉ" in child.controller.notice
    child.controller.commands["suspended_until"] = None
    assert child(30) == []


def test_text_uses_the_time_left_after_a_restart(child):
    child.controller.used = 4 * 60 + 39
    assert child(1) == [text(7)]
