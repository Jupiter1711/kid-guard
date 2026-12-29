import hashlib
import sys
from unittest.mock import Mock

import pytest

from agent import apps


@pytest.mark.parametrize("name", ["game.exe", "python.exe", "pythonw.exe", "explorer.exe"])
def test_renamed_app_and_other_users(tmp_path, monkeypatch, name):
    path = tmp_path / name
    path.write_bytes(b"fixture")
    rule = {
        "name": "notepad.exe",
        "sha256": hashlib.sha256(b"fixture").hexdigest(),
        "action": "block",
        "label": "Game",
    }
    assert apps.match(path, [rule]) == "Game"
    assert apps.match(path, [dict(rule, action="allow")]) is None
    assert apps.match(path, [dict(rule, name=name.upper(), sha256=None)]) == "Game"
    monkeypatch.setenv("COMPUTERNAME", "vm")
    monkeypatch.setenv("SystemRoot", str(tmp_path / "Windows"))
    child, parent, other = [Mock(pid=n) for n in [21, 22, 23]]
    for proc in [child, parent, other]:
        proc.exe.return_value = str(path)
        proc.username.return_value = "VM\\be"
    parent.username.return_value = "VM\\phuhuynh"
    monkeypatch.setattr(apps, "session_id", lambda pid: 1 if pid == 23 else 2)
    monkeypatch.setattr(apps.psutil, "process_iter", lambda: [child, parent, other])
    assert not list(apps.enforce(2, [rule], lambda: False))
    assert len(list(apps.enforce(2, [rule], lambda: True))) == 1
    child.terminate.assert_called_once()
    parent.terminate.assert_not_called()
    other.terminate.assert_not_called()


@pytest.mark.parametrize(
    "relative", ["Windows/explorer.exe", "Python/pythonw.exe", "Python/python.exe"]
)
def test_protected_paths(tmp_path, monkeypatch, relative):
    path = tmp_path / relative
    monkeypatch.setenv("COMPUTERNAME", "vm")
    monkeypatch.setenv("SystemRoot", str(tmp_path / "Windows"))
    monkeypatch.setattr(apps.sys, "base_prefix", str(tmp_path / "alias" / ".." / "Python"))
    proc = Mock(pid=321)
    proc.exe.return_value = str(path)
    proc.username.return_value = r"VM\be"
    monkeypatch.setattr(apps, "session_id", lambda _: 2)
    monkeypatch.setattr(apps, "owned_by", lambda *_: False)
    monkeypatch.setattr(apps.psutil, "process_iter", lambda: [proc])
    assert not list(apps.enforce(2, [{"name": path.name, "action": "block"}], lambda: True))
    proc.terminate.assert_not_called()


def test_game_copied_into_windows_temp_is_still_blocked(tmp_path, monkeypatch):
    monkeypatch.setenv("COMPUTERNAME", "vm")
    monkeypatch.setenv("SystemRoot", str(tmp_path / "Windows"))
    copied = tmp_path / "Windows" / "Temp" / "game.exe"
    system = tmp_path / "Windows" / "System32" / "game.exe"
    processes = []
    for path in (copied, system):
        proc = Mock(pid=321)
        proc.exe.return_value = str(path)
        proc.username.return_value = r"VM\be"
        processes.append(proc)
    monkeypatch.setattr(apps, "session_id", lambda _: 2)
    monkeypatch.setattr(
        apps, "owned_by", lambda path, account: path == copied and account == r"vm\be"
    )
    monkeypatch.setattr(apps.psutil, "process_iter", lambda: processes)
    found = list(apps.enforce(2, [{"name": "game.exe", "action": "block"}], lambda: True))
    assert [name for name, _ in found] == ["game.exe"]
    processes[0].terminate.assert_called_once()
    processes[1].terminate.assert_not_called()


@pytest.mark.parametrize(("owner", "expected"), [("child", True), ("system", False)])
def test_owner_decides_who_put_the_file_there(monkeypatch, owner, expected):
    security = Mock(error=OSError)
    security.GetFileSecurity.return_value.GetSecurityDescriptorOwner.return_value = owner
    security.LookupAccountName.return_value = ("child", "VM", 1)
    monkeypatch.setitem(sys.modules, "win32security", security)
    assert apps.owned_by("C:/Windows/Temp/game.exe", r"vm\be") is expected
    security.GetFileSecurity.side_effect = OSError("access denied")
    assert apps.owned_by("C:/Windows/Temp/game.exe", r"vm\be")


def test_activity_ignores_blocked_and_other_sessions_with_empty_rules(tmp_path, monkeypatch):
    monkeypatch.setenv("COMPUTERNAME", "vm")
    monkeypatch.setenv("SystemRoot", str(tmp_path / "Windows"))
    processes = []
    for pid, name in enumerate(["Editor.exe", "EDITOR.exe", "other.exe", "game.exe"], 10):
        proc = Mock(pid=pid)
        proc.exe.return_value = str(tmp_path / name)
        proc.username.return_value = r"VM\be"
        processes.append(proc)
    monkeypatch.setattr(apps, "session_id", lambda pid: 3 if pid == 12 else 2)
    monkeypatch.setattr(apps.psutil, "process_iter", lambda: processes)
    running = set()
    list(apps.enforce(2, [], lambda: True, running))
    assert running == {"editor.exe", "game.exe"}
    running.clear()
    list(apps.enforce(2, [{"name": "game.exe", "action": "block"}], lambda: True, running))
    assert running == {"editor.exe"}


@pytest.mark.parametrize("reverse", [False, True])
def test_allow_overrides_block_regardless_of_order(tmp_path, reverse):
    path = tmp_path / "game.exe"
    path.write_bytes(b"school")
    rules = [
        {"action": "block", "name": "game.exe"},
        {"action": "allow", "name": "game.exe", "sha256": hashlib.sha256(b"school").hexdigest()},
    ]
    if reverse:
        rules.reverse()
    assert apps.match(path, rules) is None
    path.write_bytes(b"other")
    assert apps.match(path, rules) == "game.exe"


def test_renamed_file_cannot_bypass_hash_block_with_allow_name(tmp_path):
    path = tmp_path / "school.exe"
    path.write_bytes(b"game")
    block = {"action": "block", "name": "game.exe", "sha256": hashlib.sha256(b"game").hexdigest()}
    assert apps.match(path, [block, {"action": "allow", "name": "School.exe"}]) == "school.exe"
