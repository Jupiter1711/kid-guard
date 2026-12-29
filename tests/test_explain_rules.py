"""NT4: khi khóa hoặc chặn, câu hiện cho trẻ phải nói rõ ai đặt luật."""

from datetime import datetime

import pytest

from agent import app_groups, dns_proxy
from server.seed import default_policy
from tests.test_service import service

NOON = datetime(2026, 12, 29, 12, tzinfo=service.VIETNAM)


def names_the_parent(text):
    return "bố mẹ" in text.casefold() or "phụ huynh" in text.casefold()


def test_out_of_schedule_names_the_parent():
    body = default_policy()
    body["time"]["schedule"] = ["0" * 48] * 7
    controller = service.Controller({"policy": body, "day": "2026-12-29"})
    assert controller.step(False, 0, local=NOON)
    assert names_the_parent(controller.notice)


@pytest.mark.parametrize("signed_out", [False, True])
def test_out_of_time_names_the_parent(signed_out):
    saved = {"policy": {"quota_minutes": 3}, "used_seconds": 180, "day": "2026-12-29"}
    controller = service.Controller(saved)
    controller.step(signed_out, 0, local=NOON)
    assert controller.title == "Hết giờ"
    assert names_the_parent(controller.notice)


def test_remote_lock_names_the_parent():
    saved = {"commands": {"remote_lock": True}, "day": "2026-12-29"}
    controller = service.Controller(saved)
    assert controller.step(False, 0, local=NOON)
    assert names_the_parent(controller.notice)


def test_closed_app_group_names_the_parent():
    closed = app_groups.closed_apps([("Trò chơi", {"game.exe"}, 60)], {"Trò chơi": 60})
    assert names_the_parent(closed["game.exe"])


@pytest.mark.parametrize("reason", [*dns_proxy.REASON_LABELS_VI, "khác"])
def test_blocked_website_names_the_parent(reason):
    assert names_the_parent(dns_proxy.format_block_reason_vi(reason))
