"""Tạm nghỉ của phụ huynh (F4): dừng toàn bộ kiểm soát trong 2 giờ, có ghi nhật ký."""

import threading
from datetime import datetime, timedelta
from queue import SimpleQueue
from unittest.mock import MagicMock, Mock

import pytest

from agent import dns_guard, dns_proxy
from agent.heartbeat import apply_commands
from server.models import AuditLog, Command, Event
from server.seed import default_policy
from tests.conftest import assert_private, text_of
from tests.test_app_groups import GAMES, Desktop
from tests.test_heartbeat import beat
from tests.test_service import service

NOON = datetime(2026, 12, 29, 12, tzinfo=service.VIETNAM)


def command(kind, at=NOON, key="cmd_1", **fields):
    value = 120 if kind == "suspend" else None
    base = {"id": key, "type": kind, "value": value, "created_at": at.isoformat()}
    return base | fields


def controller(**saved):
    saved = {"policy": {"quota_minutes": 3}, "used_seconds": 180, "day": "2026-12-29"} | saved
    return service.Controller(saved)


def at(**later):
    return NOON + timedelta(**later)


# ---------- Agent ----------


def test_no_lock_and_no_counting_until_two_hours_pass():
    c = controller(locked_once=True)
    assert c.step(False, 0, local=NOON)
    assert not c.step(False, 0, local=NOON, commands=[command("suspend")])
    assert c.title == "Tạm nghỉ tới 14:00"
    assert "Bố mẹ cho tạm nghỉ" in c.notice
    used = c.used
    c.last_tick -= 3
    assert not c.step(False, 0, local=at(minutes=114))
    assert c.used == used
    assert not c.step(False, 0, local=at(minutes=115))
    assert "Sắp hết tạm nghỉ" in c.notice

    assert not c.step(False, 0, local=at(minutes=120))  # hết tạm nghỉ, trẻ có 60 giây lưu bài
    assert c.title == "Hết giờ" and "lưu bài" in c.notice
    c.over_since -= 61
    assert c.step(False, 0, local=at(minutes=121))


def test_break_beats_schedule_and_remote_lock_and_survives_restart():
    body = default_policy()
    body["time"]["schedule"] = ["0" * 48] * 7
    c = controller(policy=body, commands={"remote_lock": True})
    assert c.step(False, 0, local=NOON)
    assert not c.step(False, 0, local=NOON, commands=[command("suspend")])
    c = service.Controller(c.snapshot())
    assert not c.step(False, 0, local=at(minutes=119))
    assert c.step(False, 0, local=at(minutes=120))
    assert c.title == "Ngoài lịch"
    assert c.snapshot()["commands"]["suspended_until"] is None


def test_late_command_does_not_start_a_fresh_two_hours():
    c = controller(locked_once=True)
    assert not c.step(False, 0, local=at(minutes=119), commands=[command("suspend")])
    assert c.title == "Tạm nghỉ tới 14:00"
    late = controller(locked_once=True)
    assert late.step(False, 0, local=at(hours=5), commands=[command("suspend")])
    assert late.commands["acks"] == ["cmd_1"]


@pytest.mark.parametrize("kind", ["resume", "lock_now"])
def test_parent_can_end_the_break_early(kind):
    c = controller(used_seconds=0)
    c.step(False, 0, local=NOON, commands=[command("suspend")])
    stop = command(kind, at(minutes=5), "cmd_2")
    assert c.step(False, 0, local=at(minutes=5), commands=[stop]) is (kind == "lock_now")
    assert c.suspended_until is None
    assert c.title.startswith("Tạm khóa" if kind == "lock_now" else "Còn ")


@pytest.mark.parametrize(
    "wrong", [{"value": None}, {"value": 241}, {"created_at": "x"}, {"created_at": None}]
)
def test_broken_command_is_not_acknowledged(wrong):
    state = {}
    apply_commands(state, [command("suspend") | wrong])
    assert state == {"seen": [], "acks": []}


def test_apps_are_not_closed_and_group_time_stands_still(monkeypatch, tmp_path):
    body = default_policy()
    body["apps"] = {"rules": [{"name": "bad.exe", "action": "block"}], "groups": [GAMES]}
    desktop = Desktop(monkeypatch, tmp_path, body)
    desktop.controller.group_used = {"Trò chơi": 120.0}
    desktop.open = {"bad.exe", "game.exe"}
    desktop.controller.suspended_until = NOON
    desktop.run(20)
    assert desktop.closed == [] and desktop.used() == {"Trò chơi": 120}

    desktop.controller.suspended_until = None
    desktop.run(1)
    assert sorted(desktop.closed) == ["bad.exe", "game.exe"]


def test_websites_open_but_doh_stays_blocked(monkeypatch):
    monkeypatch.setattr(dns_proxy, "blocked", {"example.com"})
    monkeypatch.setattr(dns_proxy, "blocked_categories", {"game"})
    monkeypatch.setattr(dns_proxy, "classify_domain", lambda _: "game")
    monkeypatch.setattr(dns_proxy, "safesearch_enabled", True)
    names = ["example.com", "game.test", "dns.google"]

    def seen():
        reasons = [dns_proxy.block_reason(name) for name in names]
        return reasons, dns_proxy.get_safesearch_target("www.google.com") is not None

    normal = ["blocked_domains", "category:game", "doh_endpoint"], True
    assert seen() == normal
    monkeypatch.setattr(dns_proxy, "suspended", True)
    assert seen() == ([None, None, "doh_endpoint"], False)
    monkeypatch.setattr(dns_proxy, "suspended", False)
    assert seen() == normal


def test_service_switches_the_web_filter_and_clears_old_answers(tmp_path, monkeypatch):
    c = controller(used_seconds=0)
    agent = Mock(cached=True, inbox=SimpleQueue())
    flushed = MagicMock()
    states = []
    steps = [
        (NOON, [command("suspend")]),
        (at(minutes=1), []),
        (at(minutes=2), [command("resume", at(minutes=2), "cmd_2")]),
    ]
    monkeypatch.setattr(dns_proxy, "suspended", False)
    monkeypatch.setattr(service, "active_child", lambda: None)
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)
    monkeypatch.setattr(service, "flush_dns_cache", flushed)
    monkeypatch.setattr(service, "sync_dns_policy", lambda *_: (None, None))

    def feed():
        when, commands = steps[len(states)]
        agent.inbox.put((when, service.time.monotonic(), commands, []))

    def tick(_):
        states.append(service.dns_proxy.suspended)
        if len(states) == len(steps):
            c.stop.set()
        else:
            feed()

    feed()
    monkeypatch.setattr(c.stop, "wait", tick)
    service.run(c, service.Store(tmp_path / "a.db"), Mock(pulse=0), agent, dns_runtime=Mock())
    for thread in threading.enumerate():
        if thread is not threading.current_thread() and thread.daemon:
            thread.join(timeout=1)
    assert states == [True, True, False]
    assert flushed.call_count == 2


def test_flush_uses_the_windows_tool(monkeypatch):
    monkeypatch.setenv("SystemRoot", "C:/Windows")
    runner = Mock(return_value=Mock(returncode=0))
    assert dns_guard.flush_dns_cache(runner)
    [[program, option]] = runner.call_args.args
    assert program.endswith("ipconfig.exe") and option == "/flushdns"
    assert not dns_guard.flush_dns_cache(Mock(side_effect=OSError))


# ---------- Server và dashboard ----------


def press(client, device, kind):
    form = {"type": kind, "csrf_token": client.headers["X-CSRF-Token"]}
    return client.post(f"/devices/{device['device_id']}/commands", data=form)


def test_dashboard_button_reaches_the_agent_and_is_logged(client, db, child, device):
    page = text_of(press(client, device, "suspend"))
    assert "Đã gửi lệnh tạm nghỉ 2 giờ" in page
    assert "Đang tạm nghỉ tới" in page and "Tiếp tục kiểm soát" in page
    assert "Tạm nghỉ 2 giờ</button>" not in page

    answer = beat(client, device).json()
    now = datetime.fromisoformat(answer["server_time"]).astimezone(service.VIETNAM)
    c = controller(day=now.date().isoformat(), locked_once=True)
    assert not c.step(False, 0, local=now, commands=answer["commands"])
    assert timedelta(minutes=119) < c.suspended_until - now <= timedelta(minutes=120)

    page = text_of(press(client, device, "resume"))
    assert "Đang tạm nghỉ tới" not in page and "Tạm nghỉ 2 giờ</button>" in page
    [_, resume] = beat(client, device).json()["commands"]
    assert c.step(False, 0, local=now, commands=[resume]) is False
    assert c.title == "Hết giờ"

    log = text_of(client.get(f"/children/{child.id}/audit"))
    assert "Tạm dừng toàn bộ kiểm soát" in log and "Trong 120 phút" in log
    assert "Tiếp tục kiểm soát" in log
    assert [e.type for e in db.query(Event)] == ["override_granted"]


@pytest.mark.parametrize("ends", ["lock_now", "time"])
def test_dashboard_stops_showing_a_finished_break(client, db, device, ends):
    press(client, device, "suspend")
    if ends == "lock_now":
        press(client, device, "lock_now")
    else:
        db.query(Command).one().created_at -= timedelta(hours=2)
        db.commit()
    page = text_of(client.get("/"))
    assert "Đang tạm nghỉ tới" not in page and "Tạm nghỉ 2 giờ</button>" in page


def test_length_is_set_by_the_server(client, db, device):
    url = f"/api/v1/devices/{device['device_id']}/commands"
    assert client.post(url, json={"type": "suspend", "value": 240}).status_code == 422
    assert client.post(url, json={"type": "suspend"}).json()["value"] == 120
    assert client.post(url, json={"type": "resume"}).json()["value"] is None
    assert db.query(AuditLog).filter_by(action="command.suspend").count() == 1


def test_only_the_parent_can_suspend(client, db, device):
    url = f"/devices/{device['device_id']}/commands"
    assert_private(client, writes=[url], form={"type": "suspend"})
    assert db.query(Command).count() == 0
