import pytest

from agent.recovery import TrayWatch


@pytest.mark.parametrize(("last", "paused"), [(139, True), (140, True), (141, False)])
def test_three_failures_in_rolling_window(last, paused):
    watch = TrayWatch()
    watch.check(0, 1, 0)
    for tick in (20, 60, last):
        assert watch.check(tick, 1, 0)
    assert watch.paused == paused


def test_no_restart_while_logged_out():
    watch = TrayWatch()
    assert not watch.check(0, None, 0)
    assert not watch.check(200, None, 0)
    assert not watch.check(201, 4, 0)
    assert not watch.paused


def test_pause_survives_session_change_until_healthy():
    watch = TrayWatch()
    for tick in (0, 20, 40, 60):
        watch.check(tick, 1, 0)
    assert watch.paused
    assert not watch.check(61, None, 0)
    assert not watch.check(62, 1, 62)
    assert watch.paused
    for tick in range(63, 183):
        watch.check(tick, 1, tick)
    assert not watch.paused


def test_task_replaces_unresponsive_instance(monkeypatch):
    import sys
    from unittest.mock import Mock, patch

    scheduler = Mock()
    win32 = Mock()
    win32.client.Dispatch.return_value = scheduler
    monkeypatch.setenv("COMPUTERNAME", "VM")
    with patch.dict(sys.modules, {"win32com": win32, "win32com.client": win32.client}):
        from agent import register_tray

        monkeypatch.setattr(register_tray, "tray_python", lambda: "pythonw.exe")
        register_tray.register()
    assert scheduler.NewTask.return_value.Settings.MultipleInstances == 3
    args = scheduler.GetFolder.return_value.RegisterTaskDefinition.call_args.args
    assert args[3:] == (r"VM\be", None, register_tray.TASK_LOGON_INTERACTIVE_TOKEN)


def test_child_cannot_request_resume(monkeypatch):
    import ctypes
    from unittest.mock import Mock

    from agent.recovery import request_resume

    win = Mock()
    win.shell32.IsUserAnAdmin.return_value = 0
    monkeypatch.setattr(ctypes, "windll", win, raising=False)
    with pytest.raises(PermissionError):
        request_resume()


@pytest.mark.parametrize("release", [True, False])
def test_admin_recovery_retries_locked_store(tmp_path, monkeypatch, release):
    import ctypes
    import time
    from unittest.mock import Mock

    from agent import device, recovery
    from agent.cache import Store

    path = tmp_path / "locked.db"
    store = Store(path)
    store.set_paused(True)
    monkeypatch.setattr(device, "DATABASE", path)
    win = Mock()
    win.shell32.IsUserAnAdmin.return_value = 1
    monkeypatch.setattr(ctypes, "windll", win, raising=False)
    with store.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        monkeypatch.setattr(time, "sleep", lambda _: db.rollback() if release else None)
        if release:
            assert recovery.request_resume()
        else:
            with pytest.raises(TimeoutError):
                recovery.request_resume()
    assert store.get("resume_requested", False) is release
    assert store.get("paused")


@pytest.mark.parametrize(
    "setup",
    [
        "install",
        "upgrade",
        "other_service",
        "venv",
        "missing",
        "stale",
        "missing_value",
        "arguments",
    ],
)
def test_tray_requires_machine_python(tmp_path, monkeypatch, setup):
    import sys
    from unittest.mock import MagicMock, Mock, patch

    win = Mock()
    registry = MagicMock()
    registry.QueryValue.return_value = str(tmp_path)
    if setup == "missing":
        registry.QueryValue.side_effect = FileNotFoundError
    if setup == "install":
        registry.OpenKey.side_effect = FileNotFoundError
    host = tmp_path / "pythonservice.exe"
    if setup == "other_service":
        host = tmp_path / "other" / host.name
        host.parent.mkdir()
    if setup != "stale":
        host.touch()
    registry.QueryValueEx.return_value = (f'"{host}"', 1)
    if setup == "arguments":
        registry.QueryValueEx.return_value = (f'"{host}" --flag', 1)
    if setup == "missing_value":
        registry.QueryValueEx.side_effect = FileNotFoundError
    for name in ("python.exe", "pythonw.exe"):
        (tmp_path / name).touch()
    with patch.dict(
        sys.modules, {"win32com": win, "win32com.client": win.client, "winreg": registry}
    ):
        from agent import register_tray

        monkeypatch.setattr(sys, "winver", "3.11", raising=False)
        monkeypatch.setattr(sys, "executable", str(tmp_path / "python.exe"))
        monkeypatch.setattr(
            sys, "prefix", str(tmp_path / "venv") if setup == "venv" else sys.base_prefix
        )
        if setup in ("install", "upgrade", "arguments"):
            assert register_tray.tray_python() == (tmp_path / "pythonw.exe").resolve()
        else:
            with pytest.raises(SystemExit):
                register_tray.register()
