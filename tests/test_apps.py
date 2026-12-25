import hashlib
from unittest.mock import Mock

from agent import apps


def test_renamed_app_and_other_users(tmp_path, monkeypatch):
    path = tmp_path / "game.exe"
    path.write_bytes(b"fixture")
    rule = {
        "name": "notepad.exe",
        "sha256": hashlib.sha256(b"fixture").hexdigest(),
        "action": "block",
        "label": "Game",
    }
    assert apps.match(path, [rule]) == "Game"
    assert apps.match(path, [dict(rule, action="allow")]) is None
    assert apps.match(path, [dict(rule, name="GAME.EXE", sha256=None)]) == "Game"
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
