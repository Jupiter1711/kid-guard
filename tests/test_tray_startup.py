import importlib.util
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

from agent import ipc


@pytest.mark.parametrize("collecting", [False, True])
def test_tray_announces_first_service_status_once(monkeypatch, collecting):
    icon = Mock()
    icon.run.side_effect = lambda setup: setup(icon)
    monkeypatch.setitem(sys.modules, "pystray", Mock(Icon=Mock(return_value=icon)))
    monkeypatch.setitem(sys.modules, "ipc", ipc)
    monkeypatch.setitem(sys.modules, "PIL", Mock())
    spec = importlib.util.spec_from_file_location("tray", Path(ipc.__file__).with_name("tray.py"))
    tray = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tray)
    data = {"collecting": collecting, "notice": "Còn 5 phút"}
    tray.status = Mock(side_effect=[OSError(), {}, data, data])
    tray.tk = Mock()
    tray.threading = Mock()
    tray.threading.Event.return_value.is_set.side_effect = [False] * 4 + [True]
    tray.threading.Thread.side_effect = lambda target, daemon: Mock(start=target)

    tray.main()

    icon.notify.assert_called_once()
    message = icon.notify.call_args.args[0]
    assert "đang chạy" in message and "Còn 5 phút" in message
    assert ("tạm dừng" in message) == (not collecting)
