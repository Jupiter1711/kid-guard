import ctypes
import sys
from unittest.mock import Mock, patch

with (
    patch.dict(
        sys.modules,
        {m: Mock() for m in ["pywintypes", "servicemanager", "win32ts", "win32service"]}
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
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)
    monkeypatch.setattr(controller.stop, "wait", lambda _: controller.stop.set())
    store = service.Store(path)
    service.run(controller, store, Mock())
    assert store.get("usage")["used_seconds"] == 35
    assert controller.stop.is_set()


def test_disconnect_rechecks_child(monkeypatch):
    wts = Mock()
    monkeypatch.setattr(service, "win32ts", wts)
    monkeypatch.setattr(service, "active_child", Mock(side_effect=[None, (5, 0), (3, 0)]))
    service.disconnect_child(3)
    service.disconnect_child(3)
    wts.WTSDisconnectSession.assert_not_called()
    service.disconnect_child(3)
    wts.WTSDisconnectSession.assert_called_once_with(wts.WTS_CURRENT_SERVER_HANDLE, 3, False)


def test_relogin_after_service_restart_does_not_repeat_grace():
    controller = service.Controller(
        {"used_seconds": 180, "policy": {"quota_minutes": 3}, "locked_once": True}
    )
    assert controller.step(False, 0)
    assert service.Controller(controller.snapshot()).step(False, 0)


def test_paused_collection_still_enforces_without_activity_log(tmp_path, monkeypatch):
    store = service.Store(tmp_path / "agent.db")
    store.put("paused", True)
    controller = service.Controller(
        {"used_seconds": 180, "policy": {"quota_minutes": 3}, "locked_once": True}
    )
    disconnect = Mock()
    monkeypatch.setattr(service, "active_child", lambda: (4, 0))
    monkeypatch.setattr(service, "disconnect_child", disconnect)
    monkeypatch.setattr(controller, "poll_loop", lambda: None)
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)
    monkeypatch.setattr(controller.stop, "wait", lambda _: controller.stop.set())
    service.run(controller, store, Mock(pulse=0))
    disconnect.assert_called_once_with(4)
    assert store.pending() == []
    assert store.summary(controller.day) == {}
