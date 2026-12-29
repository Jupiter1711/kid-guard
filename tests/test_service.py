import ctypes
import sys
from unittest.mock import MagicMock, Mock, patch

import pytest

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
    service.run(controller, store, Mock(pulse=0), paused=store.get("paused"))
    disconnect.assert_called_once_with(4)
    assert store.pending() == []
    assert store.summary(controller.day) == {}


def test_locked_db_does_not_interrupt_enforcement(tmp_path, monkeypatch):
    store = service.Store(tmp_path / "test.db")
    controller = service.Controller(
        {"used_seconds": 180, "policy": {"quota_minutes": 3}, "locked_once": True}
    )
    monkeypatch.setattr(service, "active_child", lambda: (7, 0))
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)
    monkeypatch.setattr(controller, "poll_loop", lambda: None)
    disconnect = Mock()
    monkeypatch.setattr(service, "disconnect_child", disconnect)
    with store.transaction() as db:
        db.execute("BEGIN IMMEDIATE")

        def release(_):
            if db.in_transaction:
                db.rollback()
            else:
                controller.stop.set()

        monkeypatch.setattr(controller.stop, "wait", release)
        service.run(controller, store, Mock(pulse=0))
    assert disconnect.call_count == 2
    assert len(store.pending()) == 1
    assert sum(store.summary(controller.day).values()) == 1
    assert store.get("usage")["locked_once"]


def test_pending_session_never_uses_demo_quota(tmp_path, monkeypatch):
    store = service.Store(tmp_path / "agent.db")
    controller = service.Controller({})
    agent = Mock(cached=None)
    monkeypatch.setattr(service, "active_child", lambda: (4, 0))
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)
    disconnect = Mock()
    monkeypatch.setattr(service, "disconnect_child", disconnect)
    monkeypatch.setattr(controller.stop, "wait", lambda _: controller.stop.set())
    service.run(controller, store, Mock(pulse=0), agent)
    disconnect.assert_called_once_with(4)
    assert controller.used == 0


def test_admin_resume_needs_no_child_session_and_preserves_quota(tmp_path, monkeypatch):
    from importlib import import_module

    from agent import recovery

    device = import_module("agent.device")

    path = tmp_path / "agent.db"
    store = service.Store(path)
    store.set_paused(True)
    win = Mock()
    win.shell32.IsUserAnAdmin.return_value = 1
    monkeypatch.setattr(ctypes, "windll", win, raising=False)
    monkeypatch.setattr(device, "DATABASE", path)
    assert recovery.request_resume()
    controller = service.Controller(
        {"used_seconds": 180, "policy": {"quota_minutes": 3}, "locked_once": True}
    )
    monkeypatch.setattr(service, "active_child", lambda: None)
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)
    monkeypatch.setattr(controller, "poll_loop", lambda: None)
    monkeypatch.setattr(controller.stop, "wait", lambda _: controller.stop.set())
    service.run(controller, store, Mock(pulse=0), paused=store.get("paused"))
    assert not controller.paused.is_set()
    assert not store.get("paused")
    assert not store.get("resume_requested")
    assert store.get("usage")["used_seconds"] == 180
    store.set_paused(True)
    assert not store.get("resume_requested")


def test_recovery_after_midnight_waits_for_server_day(tmp_path, monkeypatch):
    from datetime import datetime, timedelta
    from queue import SimpleQueue

    clock = datetime(2026, 12, 7, 23, 59, 59, tzinfo=service.VIETNAM)
    store = service.Store(tmp_path / "agent.db")
    store.put("trusted_time", clock.isoformat())
    store.set_paused(True)
    assert store.request_resume()
    controller = service.Controller(
        {
            "day": "2026-12-07",
            "used_seconds": 180,
            "locked_once": True,
            "policy": {"quota_minutes": 3},
        }
    )
    agent = Mock(cached=True, inbox=SimpleQueue())
    monkeypatch.setattr(service, "active_child", lambda: None)
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)

    iterations = iter(range(2))

    def tick(_):
        if next(iterations) == 0:
            assert controller.day == "2026-12-07"
            assert not controller.paused.is_set()
            assert controller.used == 180
            agent.inbox.put((clock + timedelta(seconds=2), service.time.monotonic(), [], []))
        else:
            controller.stop.set()

    monkeypatch.setattr(controller.stop, "wait", tick)
    service.run(
        controller,
        store,
        Mock(pulse=0),
        agent,
        paused=store.get("paused"),
        saved_time=store.get("trusted_time"),
    )
    assert controller.day == "2026-12-08"
    assert controller.used == 0


def test_old_data_is_purged_at_startup_and_on_a_new_day(tmp_path, monkeypatch):
    from datetime import datetime, timedelta
    from queue import SimpleQueue

    evening = datetime(2026, 12, 7, 23, 59, 59, tzinfo=service.VIETNAM)
    store = service.Store(tmp_path / "agent.db")
    monkeypatch.setattr(store, "purge", Mock())
    controller = service.Controller({"day": "2026-12-07", "policy": {"quota_minutes": 3}})
    agent = Mock(cached=True, inbox=SimpleQueue())
    monkeypatch.setattr(service, "active_child", lambda: None)
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)
    ticks = iter(range(4))

    def tick(_):
        number = next(ticks)
        if number == 1:
            synced = (evening + timedelta(seconds=2), service.time.monotonic(), [], [])
            agent.inbox.put(synced)
        if number == 3:
            controller.stop.set()

    monkeypatch.setattr(controller.stop, "wait", tick)
    service.run(controller, store, Mock(pulse=0), agent, saved_time=evening.isoformat())
    assert [call.args[0] for call in store.purge.call_args_list] == ["2026-12-07", "2026-12-08"]


def test_startup_waits_for_db_and_disconnects_only_child(tmp_path, monkeypatch):
    path = tmp_path / "startup.db"
    store = service.Store(path)
    store.put("usage", {"used_seconds": 42})
    store.set_paused(True)
    monkeypatch.setattr(service, "DATABASE", path)
    monkeypatch.setattr(service, "load_state", lambda _: {})
    monkeypatch.setattr(service, "active_child", lambda: (8, 0))
    disconnect = Mock()
    monkeypatch.setattr(service, "disconnect_child", disconnect)
    monkeypatch.setattr(service, "TOKEN_PATH", Mock())
    worker = service.KidsService.__new__(service.KidsService)
    worker.stop = service.threading.Event()
    with (
        store.transaction() as db,
        patch.object(service, "serve") as serve,
        patch.object(service, "run") as run,
        patch.object(service.threading, "Thread") as thread,
    ):
        db.execute("BEGIN EXCLUSIVE")

        def release(_):
            serve.assert_not_called()
            db.rollback()

        monkeypatch.setattr(worker.stop, "wait", release)
        worker.SvcDoRun()
        disconnect.assert_called_once_with(8)
        serve.assert_called_once()
        run.assert_called_once()
        thread.return_value.start.assert_called_once()
        assert run.call_args.kwargs["paused"] is True
        assert worker.controller.used == 42
        assert worker.controller.stop is worker.stop


def test_stop_interrupts_startup_wait(tmp_path, monkeypatch):
    path = tmp_path / "busy.db"
    monkeypatch.setattr(service, "DATABASE", path)
    monkeypatch.setattr(service, "active_child", lambda: None)
    worker = service.KidsService.__new__(service.KidsService)
    worker.stop = service.threading.Event()
    monkeypatch.setattr(worker.stop, "wait", lambda _: worker.stop.set())
    with (
        service.Store(path).transaction() as db,
        patch.object(service, "serve") as serve,
        patch.object(service, "disconnect_child") as disconnect,
    ):
        db.execute("BEGIN EXCLUSIVE")
        worker.SvcDoRun()
        serve.assert_not_called()
        disconnect.assert_not_called()


def test_first_policy_arrival_waits_until_next_clock_tick(tmp_path, monkeypatch):
    from queue import SimpleQueue
    from unittest.mock import PropertyMock

    controller = service.Controller({"used_seconds": 42, "day": "2020-01-01"})
    device = Mock(inbox=SimpleQueue())
    type(device).cached = PropertyMock(side_effect=[None, True])
    monkeypatch.setattr(service, "active_child", lambda: (8, 0))
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)
    disconnect = Mock()
    monkeypatch.setattr(service, "disconnect_child", disconnect)
    ticks = iter([False, True])

    def tick(_):
        if next(ticks):
            controller.stop.set()
        else:
            disconnect.assert_called_once_with(8)

    monkeypatch.setattr(controller.stop, "wait", tick)
    service.run(
        controller,
        service.Store(tmp_path / "agent.db"),
        Mock(pulse=0),
        device,
        saved_time="2020-01-01T12:00:00+07:00",
    )
    assert controller.day == "2020-01-01"
    assert int(controller.used) == 42
    disconnect.assert_called_once_with(8)


def test_app_duration_and_pause_do_not_count_hidden_time(tmp_path, monkeypatch):
    store = service.Store(tmp_path / "events.db")
    writes = service.PendingWrites(store)
    controller = Mock(time_policy=Mock(idle_limit_seconds=300), policy={"apps": {"rules": []}})
    controller.stop.is_set.return_value = False
    controller.paused.is_set.side_effect = lambda: paused[0]
    paused = [False]

    def child():
        return (8, 0)

    monkeypatch.setattr(service, "active_child", child)
    scans = iter([True, True, True, False, False])

    def scan(session, rules, current, running, closed):
        if next(scans) and running is not None:
            running.add("editor.exe")
        return ()

    monkeypatch.setattr(service, "enforce", scan)

    def wait(_):
        paused[0], done = next(ticks)
        return done

    ticks = iter(
        [
            (False, False),
            (True, False),
            (False, False),
            (False, False),
            (False, False),
            (False, True),
        ]
    )
    controller.stop.wait.side_effect = wait
    monkeypatch.setattr(service, "time", Mock(monotonic=Mock(side_effect=[1, 100, 105, 106])))
    service.monitor_apps(controller, writes, Mock(cached=True, tokens={}))
    assert writes.flush()
    events = store.pending()
    assert [e["kind"] for e in events] == ["app_start", "app_start", "app_stop"]
    assert events[-1]["detail"] == {"name": "editor.exe", "duration_sec": 5}


def test_missing_app_rules_and_policy_refresh_preserve_open_app(monkeypatch):
    controller = Mock(time_policy=Mock(idle_limit_seconds=300), policy={"version": 1})
    controller.stop.wait.side_effect = [False, False, False, True]
    controller.stop.is_set.return_value = False
    controller.paused.is_set.return_value = False
    monkeypatch.setattr(service, "active_child", lambda: (8, 0))

    def scan(session, rules, current, running, closed):
        running.add("editor.exe")
        if controller.policy["version"] == 2:
            controller.policy = {"version": 3}
        return ()

    writes = MagicMock()

    def first_start(kind, detail, **kwargs):
        if kind == "app_start":
            controller.policy = {"version": 2}

    writes.event.side_effect = first_start
    monkeypatch.setattr(service, "enforce", scan)
    service.monitor_apps(controller, writes, Mock(cached=True, tokens={}))
    assert [c.args[0] for c in writes.event.call_args_list] == ["app_start", "app_stop"]


def test_adapter_disable_is_distinct_from_link_loss(monkeypatch):
    from agent.network import adapters_disabled

    enabled = Mock(
        PhysicalAdapter=True,
        AdapterTypeID=0,
        PNPDeviceID="PCI",
        ConfigManagerErrorCode=0,
        NetConnectionStatus=7,
    )
    disabled = Mock(
        PhysicalAdapter=True, AdapterTypeID=9, PNPDeviceID="PCI", ConfigManagerErrorCode=22
    )
    virtual = Mock(
        PhysicalAdapter=False, AdapterTypeID=0, PNPDeviceID="ROOT", ConfigManagerErrorCode=0
    )
    assert not adapters_disabled([])
    assert not adapters_disabled([enabled, disabled])
    controller = service.Controller({"policy": {"quota_minutes": 90}})
    controller.adapters_disabled = adapters_disabled([disabled, virtual])
    assert controller.step(False, 0)
    assert not controller.step(True, 0)
    controller.adapters_disabled = adapters_disabled([enabled])
    assert not controller.step(False, 0)


def test_seven_days_offline_warns_but_preserves_cached_limits(monkeypatch):

    now = 1000
    monkeypatch.setattr(service.time, "monotonic", lambda: now)
    monkeypatch.setattr(service.time, "time", lambda: now)
    controller = service.Controller({"policy": {"quota_minutes": 5}})
    controller.connected()
    controller.online = False
    now += 7 * 86400 - 1
    assert not controller.offline_warning()
    now += 1
    restored = service.Controller(controller.snapshot())
    restored.online = False
    assert restored.offline_warning()
    assert not restored.step(False, 0)
    restored.used = 300
    restored.locked_once = True
    assert restored.step(False, 0)
    restored.connected()
    assert not restored.offline_warning()


def test_disabled_physical_pci_adapter_with_missing_type():
    from agent.network import adapters_disabled

    card = Mock(
        PhysicalAdapter=True,
        AdapterTypeID=None,
        PNPDeviceID=r"PCI\VEN_8086",
        ConfigManagerErrorCode=22,
    )
    assert adapters_disabled([card])
    card.PNPDeviceID = r"BTH\MS_BTHPAN"
    assert not adapters_disabled([card])


def test_app_duration_excludes_idle_and_reports_blocked_filename(monkeypatch, tmp_path):
    controller = Mock(policy={}, day="2026-12-28", time_policy=Mock(idle_limit_seconds=60))
    controller.stop.wait.side_effect = [False, False, False, True]
    controller.stop.is_set.return_value = False
    controller.paused.is_set.return_value = False
    idle = iter([0, 0, 60, 60, 0, 0])
    monkeypatch.setattr(service, "active_child", lambda: (8, next(idle)))
    monkeypatch.setattr(service, "time", Mock(monotonic=Mock(side_effect=[0, 1, 61, 161, 165])))

    def scan(session, rules, current, running, closed):
        running.add("editor.exe")
        if not controller.app_notice:
            yield "game.exe", "Đã chặn trò chơi"

    controller.app_notice = None
    monkeypatch.setattr(service, "enforce", scan)
    writes = service.PendingWrites(service.Store(tmp_path / "db"))
    service.monitor_apps(controller, writes, Mock(cached=True, tokens={}))
    assert writes.events[0]["detail"] == {"name": "game.exe"}
    assert [e["detail"]["duration_sec"] for e in writes.events if e["kind"] == "app_stop"] == [
        60,
        4,
    ]


def test_unpaired_idle_session_keeps_app_enforcement_active(monkeypatch):
    controller = Mock(policy={}, time_policy=Mock(idle_limit_seconds=60))
    controller.stop.wait.side_effect = [False, False, True]
    controller.stop.is_set.return_value = False
    controller.paused.is_set.return_value = False
    monkeypatch.setattr(service, "active_child", lambda: (8, 60))
    scan = Mock(return_value=())
    monkeypatch.setattr(service, "enforce", scan)
    writes = MagicMock()
    service.monitor_apps(controller, writes, None)
    assert scan.call_count == 2
    writes.event.assert_not_called()


def test_sleep_across_midnight_keeps_usage_on_its_original_day(tmp_path, monkeypatch):
    from datetime import datetime, timedelta

    controller = Mock(policy={}, time_policy=Mock(idle_limit_seconds=0))
    controller.stop.is_set.return_value = False
    controller.paused.is_set.return_value = False
    writes = service.PendingWrites(service.Store(tmp_path / "db"))
    start = datetime(2026, 12, 28, 23, 59, 55, tzinfo=service.VIETNAM)
    ticks = iter([0, 3, 90000, 90001, None])

    def wait(_):
        tick = next(ticks)
        if tick is None:
            return True
        writes.event_time = start + timedelta(seconds=tick)
        return False

    def scan(session, rules, current, running, closed):
        running.add("editor.exe")
        return ()

    controller.stop.wait.side_effect = wait
    monkeypatch.setattr(service, "active_child", lambda: (8, 0))
    monkeypatch.setattr(service, "enforce", scan)
    monkeypatch.setattr(
        service, "time", Mock(monotonic=Mock(side_effect=[0, 3, 90000, 90001, 90002]))
    )
    service.monitor_apps(controller, writes, Mock(cached=True, tokens={}))
    first, second = [e for e in writes.events if e["kind"] == "app_stop"]
    assert first["occurred_at"] == (start + timedelta(seconds=3)).isoformat()
    assert [first["detail"]["duration_sec"], second["detail"]["duration_sec"]] == [3, 2]


# 0: never disconnected. 1: frozen at an old disconnect, long before "current".
@pytest.mark.parametrize("last_input", [0, 1])
def test_active_child_never_trusts_wts_last_input(monkeypatch, last_input):
    info = service.SessionInfo(
        level=1,
        session=1,
        state=0,
        flags=1,
        user="be",
        domain="PC",
        logon=1,
        last_input=last_input,
        current=10**12,
    )

    def query(_, session, kind, buf, size):
        buf._obj.value = ctypes.addressof(info)
        size._obj.value = ctypes.sizeof(info)
        return True

    api = Mock(WTSQuerySessionInformationW=query)
    monkeypatch.setattr(ctypes, "windll", Mock(wtsapi32=api), raising=False)
    monkeypatch.setattr(
        service, "win32ts", Mock(WTSActive=0, WTSGetActiveConsoleSessionId=lambda: 1)
    )
    monkeypatch.setenv("COMPUTERNAME", "PC")
    assert service.active_child() == (1, None)
    api.WTSFreeMemory.assert_called_once()


def test_urgent_lock_disconnects_before_ack_and_survives_busy_database(tmp_path, monkeypatch):
    from datetime import datetime
    from queue import SimpleQueue

    store = service.Store(tmp_path / "agent.db")
    controller = service.Controller({})
    agent = Mock(cached=True, inbox=SimpleQueue())
    command = {"id": "cmd_1", "type": "lock_now"}
    agent.inbox.put((datetime.now(service.VIETNAM), service.time.monotonic(), [command], []))
    monkeypatch.setattr(service, "active_child", lambda: (4, 0))
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)
    disconnect = Mock()
    monkeypatch.setattr(service, "disconnect_child", disconnect)
    with store.transaction() as db:
        db.execute("BEGIN IMMEDIATE")

        def tick(_):
            if db.in_transaction:
                disconnect.assert_called_once_with(4)
                agent.ack_due.set.assert_not_called()
                db.rollback()
            else:
                assert store.get("usage")["commands"]["acks"] == ["cmd_1"]
                agent.ack_due.set.assert_called_once()
                controller.stop.set()

        monkeypatch.setattr(controller.stop, "wait", tick)
        service.run(controller, store, Mock(pulse=service.time.monotonic()), agent)


def test_wipe_commits_before_ack_and_replay_keeps_new_requests(tmp_path, monkeypatch):
    from datetime import datetime
    from queue import SimpleQueue
    from uuid import uuid4

    store = service.Store(tmp_path / "agent.db")
    store.put("signed", {"version": 3})
    store.event("app_start", {"name": "old.exe"})
    store.submit({"id": str(uuid4()), "kind": "false_block", "reason": "old"})
    controller = service.Controller({"used_seconds": 42, "commands": {"seen": ["prior"]}})
    store.record_block(controller.day, "old")
    agent = Mock(cached=True, inbox=SimpleQueue())
    command = {"id": "cmd_2", "type": "wipe_data"}

    def receive():
        agent.inbox.put((datetime.now(service.VIETNAM), service.time.monotonic(), [command], []))

    receive()
    monkeypatch.setattr(service, "active_child", lambda: None)
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)
    with store.transaction() as db:
        db.execute("BEGIN IMMEDIATE")

        def tick(_):
            if db.in_transaction:
                agent.ack_due.set.assert_not_called()
                assert store.pending()
                db.rollback()
            elif agent.ack_due.set.call_count == 1:
                assert not store.pending() and not store.requests()
                assert not store.summary(controller.day)
                assert store.get("signed") == {"version": 3}
                usage = store.get("usage")
                assert usage["used_seconds"] == 42
                assert usage["commands"]["seen"] == ["cmd_2", "prior"]
                assert usage["commands"]["acks"] == ["cmd_2"]
                store.submit({"id": str(uuid4()), "kind": "false_block", "reason": "new"})
                receive()
            else:
                controller.stop.set()

        monkeypatch.setattr(controller.stop, "wait", tick)
        service.run(controller, store, Mock(pulse=0), agent)
    assert [item["reason"] for item in store.requests()] == ["new"]


def test_wipe_drops_buffered_history_and_open_app_duration(tmp_path, monkeypatch):
    store = service.Store(tmp_path / "db")
    writes = service.PendingWrites(store)
    writes.blocks.append(("2026-12-28", "old"))
    controller = Mock(policy={}, time_policy=Mock(idle_limit_seconds=0))
    controller.stop.is_set.return_value = False
    controller.paused.is_set.return_value = False
    controller.stop.wait.side_effect = [False, False, False, True]
    monkeypatch.setattr(service, "active_child", lambda: (8, 0))
    scans = iter([1, 2, 3])

    def scan(session, rules, current, running, closed):
        if next(scans) == 2:
            writes.discard_activity()
            writes.settings["usage"] = {"used_seconds": 42}
        running.add("editor.exe")
        return ()

    monkeypatch.setattr(service, "enforce", scan)
    monkeypatch.setattr(service, "time", Mock(monotonic=Mock(side_effect=[1, 100, 105])))
    service.monitor_apps(controller, writes, Mock(cached=True, tokens={}))
    assert writes.flush()
    assert not store.summary("2026-12-28")
    assert [event["kind"] for event in store.pending()] == ["app_start", "app_stop"]
    assert store.pending()[-1]["detail"]["duration_sec"] == 5
