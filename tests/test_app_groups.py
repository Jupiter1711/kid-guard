"""Hạn mức theo nhóm ứng dụng (F1): mỗi nhóm một bộ đếm, hết giờ nhóm nào chỉ đóng nhóm đó."""

import hashlib
import html
import threading
from datetime import datetime, timedelta
from itertools import count
from unittest.mock import MagicMock, Mock

import pytest

from agent import app_groups, apps
from server.audit_view import policy_changes
from server.crud import latest_policy
from server.seed import default_policy
from tests.conftest import text_of
from tests.test_rules import post_rules
from tests.test_service import service

STUDY = {"name": "Học tập", "minutes": None, "apps": ["word.exe"]}
GAMES = {"name": "Trò chơi", "minutes": 2, "apps": ["game.exe", "roblox.exe"]}


def policy(*groups):
    body = default_policy()
    body["apps"]["groups"] = list(groups)
    return body


class Desktop:
    """Máy giả của trẻ: mỗi giây một nhịp, ứng dụng bị đóng thì biến mất."""

    def __init__(self, monkeypatch, tmp_path, body):
        self.open = set()
        self.closed = []
        self.idle = 0
        self.controller = service.Controller({"policy": body})
        self.controller.paused = threading.Event()
        self.controller.app_notice = (0, "")
        self.controller.idle_session = None
        self.folder = tmp_path
        ticks = count()
        monkeypatch.setattr(app_groups, "time", Mock(monotonic=lambda: next(ticks)))
        monkeypatch.setattr(service, "active_child", lambda: (8, self.idle))
        monkeypatch.setattr(apps, "session_id", lambda _: 8)
        monkeypatch.setattr(
            apps.psutil, "process_iter", lambda: [self.process(n) for n in self.open]
        )
        monkeypatch.setenv("COMPUTERNAME", "vm")
        monkeypatch.setenv("SystemRoot", str(tmp_path / "Windows"))

    def process(self, name):
        def terminate():
            self.open.discard(name)
            self.closed.append(name)

        proc = Mock(pid=7, terminate=terminate)
        proc.exe.return_value = str(self.folder / name)
        proc.username.return_value = r"VM\be"
        return proc

    def run(self, seconds):
        # Nhịp đầu chỉ lấy mốc thời gian
        waits = [False] * (seconds + 1) + [True]
        self.controller.stop = Mock(wait=Mock(side_effect=waits), is_set=lambda: False)
        self.writes = MagicMock()
        service.monitor_apps(self.controller, self.writes, None)

    def used(self):
        return {name: int(value) for name, value in self.controller.group_used.items()}


@pytest.fixture
def desktop(monkeypatch, tmp_path):
    return Desktop(monkeypatch, tmp_path, policy(STUDY, GAMES))


def test_two_groups_count_independently_and_only_the_used_up_one_closes(desktop):
    desktop.open = {"word.exe"}
    desktop.run(30)
    assert desktop.used() == {"Học tập": 30}

    desktop.open = {"word.exe", "game.exe", "roblox.exe"}
    desktop.run(119)  # hai trò chơi cùng mở vẫn chỉ tính một lần
    assert desktop.used() == {"Học tập": 149, "Trò chơi": 119}
    assert desktop.closed == []

    desktop.run(60)
    assert desktop.open == {"word.exe"}
    assert sorted(desktop.closed) == ["game.exe", "roblox.exe"]
    assert desktop.used() == {"Học tập": 209, "Trò chơi": 120}
    assert desktop.controller.app_notice[1] == "Hôm nay nhóm Trò chơi đã hết 2 phút bố mẹ cho."

    desktop.open.add("game.exe")  # mở lại thì đóng tiếp
    desktop.run(1)
    assert desktop.open == {"word.exe"}


def test_child_is_warned_one_minute_before_the_group_closes(desktop):
    desktop.open = {"game.exe"}
    desktop.run(59)
    assert desktop.controller.app_notice[1] == ""
    desktop.run(1)
    assert "Nhóm Trò chơi còn 1 phút" in desktop.controller.app_notice[1]


def test_idle_time_is_not_counted_but_paused_log_still_counts(desktop):
    desktop.open = {"game.exe"}
    desktop.idle = 300
    desktop.run(20)
    assert desktop.used() == {}

    desktop.idle = 0
    desktop.controller.paused.set()  # tắt biểu tượng không giúp chơi thêm
    desktop.run(20)
    assert desktop.used() == {"Trò chơi": 20}
    desktop.writes.event.assert_not_called()


def test_group_time_survives_restart_and_resets_next_day(desktop):
    desktop.controller.group_used = {"Trò chơi": 90.0}
    saved = desktop.controller.snapshot()
    restored = service.Controller(saved)
    assert restored.group_used == {"Trò chơi": 90.0}
    tomorrow = datetime.fromisoformat(restored.day).replace(tzinfo=service.VIETNAM)
    restored.step(False, 0, local=tomorrow + timedelta(days=1, hours=12))
    assert restored.group_used == {}
    assert saved["group_seconds"] == {"Trò chơi": 90.0}


def test_sleep_is_not_counted(monkeypatch):
    monkeypatch.setattr(app_groups, "time", Mock(monotonic=Mock(side_effect=[0, 1, 30000])))
    timer, used = app_groups.GroupTimer(), {}
    for _ in range(3):
        timer.count(app_groups.read_groups(policy(GAMES)), used, {"game.exe"}, (1,))
    assert used == {"Trò chơi": 1 + app_groups.MAX_TICK_SECONDS}


def test_out_of_time_app_closes_even_with_an_allow_rule(desktop, tmp_path):
    (tmp_path / "game.exe").write_bytes(b"game")
    allow = {"name": "game.exe", "action": "allow", "sha256": hashlib.sha256(b"game").hexdigest()}
    desktop.open = {"game.exe"}
    found = list(apps.enforce(8, [allow], lambda: True, None, {"game.exe": "Hết phút"}))
    assert found == [("game.exe", "Hết phút")]


@pytest.mark.parametrize("groups", [None, "x", [None, {"name": "A"}, dict(GAMES, minutes="45")]])
def test_missing_or_broken_groups_are_ignored(groups):
    body = default_policy()
    body["apps"]["groups"] = groups
    assert app_groups.read_groups(body) == []
    assert app_groups.read_groups({"quota_minutes": 90}) == []


def test_tray_gets_the_time_of_every_group():
    groups = app_groups.read_groups(policy(STUDY, GAMES))
    assert app_groups.summary(groups, {"Trò chơi": 61.5}) == [
        {"name": "Học tập", "used_seconds": 0, "limit_minutes": None},
        {"name": "Trò chơi", "used_seconds": 61, "limit_minutes": 2},
    ]


# ---------- Trang luật ----------


def save(client, child, names, minutes, files):
    return post_rules(client, child, group_name=names, group_minutes=minutes, group_apps=files)


def test_parent_saves_edits_and_removes_groups(client, db, child):
    old = latest_policy(db, child.id).body
    r = save(
        client,
        child,
        ["Học tập", "Trò chơi", ""],
        ["", "45", ""],
        ["Word", "Game.exe, roblox;", ""],
    )
    assert r.status_code == 303, r.text
    body = latest_policy(db, child.id).body
    assert body["apps"]["groups"] == [
        {"name": "Học tập", "minutes": None, "apps": ["word.exe"]},
        {"name": "Trò chơi", "minutes": 45, "apps": ["game.exe", "roblox.exe"]},
    ]
    assert policy_changes(old, body) == [
        "Nhóm ứng dụng Học tập: chưa có → không giới hạn (word.exe)",
        "Nhóm ứng dụng Trò chơi: chưa có → 45 phút mỗi ngày (game.exe, roblox.exe)",
    ]
    assert "không có gì thay đổi" in text_of(post_rules(client, child))

    assert save(client, child, ["Trò chơi"], ["30"], ["game.exe"]).status_code == 303
    page = text_of(client.get(f"/children/{child.id}/audit"))
    assert "45 phút mỗi ngày (game.exe, roblox.exe) → 30 phút mỗi ngày (game.exe)" in page
    assert "Học tập: không giới hạn (word.exe) → đã bỏ" in page

    assert save(client, child, [""], [""], [""]).status_code == 303
    assert latest_policy(db, child.id).body == old


@pytest.mark.parametrize(
    ("names", "minutes", "files", "message"),
    [
        (["Trò chơi"], ["0"], ["game.exe"], "Số phút của nhóm Trò chơi"),
        (["Trò chơi"], ["45"], [""], "chưa có ứng dụng nào"),
        ([""], ["45"], ["game.exe"], "Hãy đặt tên cho nhóm có game.exe"),
        (["Trò chơi"], ["45"], ["C:\\game.exe"], "Tên ứng dụng không hợp lệ"),
        (["A", "a"], ["1", "2"], ["x.exe", "y.exe"], "Có hai nhóm cùng tên"),
        (["A", "B"], ["1", "2"], ["x.exe", "X"], "cả hai nhóm A và B"),
    ],
)
def test_wrong_group_is_refused_and_input_is_kept(
    client, db, child, names, minutes, files, message
):
    r = save(client, child, names, minutes, files)
    assert r.status_code == 422
    assert message in html.unescape(r.text)
    for value in filter(None, names + minutes + files):
        assert f'value="{value}"' in r.text
    assert latest_policy(db, child.id).version == 1
