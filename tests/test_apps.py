import hashlib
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
    monkeypatch.setattr(apps.psutil, "process_iter", lambda: [proc])
    assert not list(apps.enforce(2, [{"name": path.name, "action": "block"}], lambda: True))
    proc.terminate.assert_not_called()
