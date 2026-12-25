import ctypes
import sys
from unittest.mock import Mock, patch

with (
    patch.dict(
        sys.modules,
        {m: Mock() for m in ["servicemanager", "win32ts", "win32service"]}
        | {"win32serviceutil": Mock(ServiceFramework=object)},
    ),
    patch.object(ctypes, "windll", Mock(), create=True),
):
    from agent import service


def test_headless_stop_saves_quota(tmp_path, monkeypatch):
    path = tmp_path / "state.json"
    controller = service.Controller({"used_seconds": 35})
    monkeypatch.setattr(service, "active_child", lambda: None)
    monkeypatch.setattr(controller, "poll_loop", lambda: None)
    monkeypatch.setattr(service, "monitor_apps", lambda _: None)
    monkeypatch.setattr(controller.stop, "wait", lambda _: controller.stop.set())
    service.run(controller, path, Mock())
    assert service.load_state(path)["used_seconds"] == 35
    assert controller.stop.is_set()
