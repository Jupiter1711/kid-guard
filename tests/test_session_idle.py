import ctypes
from unittest.mock import Mock

import pytest

from agent import session_idle


def test_wts_zero_uses_console_until_input_resumes(monkeypatch):
    probe = Mock(side_effect=[1, 6, 0])
    monkeypatch.setattr(session_idle, "probe", probe)
    idle = session_idle.SessionIdle()
    child = (1, None)
    assert idle.read(child, 6, 0) < 6
    assert idle.read(child, 6, 4) < 6
    assert probe.call_count == 1
    assert idle.read(child, 6, 5) == 6
    assert idle.read(child, 6, 7) == 0


@pytest.mark.parametrize("change", [(None, 6), ((2, None), 6), ((1, None), 10), ((1, 0), 6)])
def test_changed_session_or_policy_discards_idle_sample(monkeypatch, change):
    monkeypatch.setattr(session_idle, "probe", Mock(side_effect=[20, 0, 0]))
    idle = session_idle.SessionIdle()
    assert idle.read((1, None), 6, 0) == 20
    assert idle.read(*change, 0.5) == 0
    assert idle.read((1, None), 6, 1) == 0


def test_probe_failure_counts_usage_until_retry(monkeypatch):
    probe = Mock(side_effect=[TimeoutError, 11])
    monkeypatch.setattr(session_idle, "probe", probe)
    idle = session_idle.SessionIdle()
    assert idle.read((1, None), 0, 0) == 0
    with pytest.raises(TimeoutError):
        idle.read((1, None), 6, 1)
    assert idle.read((1, None), 6, 10) == 0
    assert idle.read((1, None), 6, 11) == 11


@pytest.mark.parametrize(
    "tick,now,seconds",
    [
        (0xFFFFFFF0, 16, 0.032),
        (17, 16, 0),
        (500_000_000, 3_000_000_000, 2_500_000),
        (0, 2**31, 2147483.648),
    ],
)
def test_console_tick_wrap_and_future_input(monkeypatch, tick, now, seconds):
    api = Mock()
    api.user32.GetLastInputInfo.side_effect = lambda ptr: setattr(ptr._obj, "tick", tick) or 1
    api.kernel32.GetTickCount.return_value = now
    monkeypatch.setattr(ctypes, "windll", api, raising=False)
    assert session_idle.idle_seconds() == seconds


def test_recheck_on_next_tick_at_idle_boundary(monkeypatch):
    monkeypatch.setattr(session_idle, "probe", Mock(side_effect=[5, 6, 0]))
    idle = session_idle.SessionIdle()
    assert [idle.read((1, None), 6, t) for t in range(3)] == [5, 6, 0]


def test_probe_accepts_long_idle_exit_code(monkeypatch):
    import sys

    process = Mock()
    win = Mock()
    win.CreateProcessAsUser.return_value = process, Mock(), 1, 2
    win.GetExitCodeProcess.return_value = session_idle.SAMPLE + 2_500_000
    monkeypatch.setitem(sys.modules, "win32process", win)
    monkeypatch.setitem(sys.modules, "win32ts", Mock())
    monkeypatch.setitem(
        sys.modules, "win32event", Mock(WAIT_OBJECT_0=0, WaitForSingleObject=lambda *_: 0)
    )
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    monkeypatch.setattr(session_idle.subprocess, "CREATE_NO_WINDOW", 0, raising=False)
    assert session_idle.probe(1) == 2_500_000
    process.Close.assert_called_once()
