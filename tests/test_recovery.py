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

        register_tray.register()
    assert scheduler.NewTask.return_value.Settings.MultipleInstances == 3


def test_child_cannot_request_resume(monkeypatch):
    import ctypes
    from unittest.mock import Mock

    from agent.recovery import request_resume

    win = Mock()
    win.shell32.IsUserAnAdmin.return_value = 0
    monkeypatch.setattr(ctypes, "windll", win, raising=False)
    with pytest.raises(PermissionError):
        request_resume()
