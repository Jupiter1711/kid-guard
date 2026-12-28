"""Windows SCM entry point. The service never opens a desktop window."""

import ctypes
import os
import sqlite3
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from queue import Empty

import pywintypes
import servicemanager
import win32service
import win32serviceutil
import win32ts

if __package__:
    from . import device as device_mod
    from . import dns_proxy
    from .agent import Controller, load_state
    from .apps import enforce
    from .cache import Store, is_busy
    from .device import DATABASE, Device
    from .dns_service import DNSProxyRuntime
    from .heartbeat import VIETNAM, Clock
    from .ipc import TOKEN_PATH, serve
    from .recovery import TrayWatch
else:
    import device as device_mod
    import dns_proxy
    from apps import enforce
    from cache import Store, is_busy
    from device import DATABASE, Device
    from dns_service import DNSProxyRuntime
    from heartbeat import VIETNAM, Clock
    from ipc import TOKEN_PATH, serve
    from recovery import TrayWatch

    from agent import Controller, load_state


# WTSINFOEXW level 1, through CurrentTime. Windows 10/11.
class SessionInfo(ctypes.Structure):
    _fields_ = [
        ("level", ctypes.c_ulong),
        ("padding", ctypes.c_ulong),
        ("session", ctypes.c_ulong),
        ("state", ctypes.c_int),
        ("flags", ctypes.c_long),
        ("station", ctypes.c_wchar * 33),
        ("user", ctypes.c_wchar * 21),
        ("domain", ctypes.c_wchar * 18),
        ("logon", ctypes.c_longlong),
        ("connect", ctypes.c_longlong),
        ("disconnect", ctypes.c_longlong),
        ("last_input", ctypes.c_longlong),
        ("current", ctypes.c_longlong),
    ]


def active_child():
    session = win32ts.WTSGetActiveConsoleSessionId()
    if session in (0, -1, 0xFFFFFFFF):
        return None
    api = ctypes.windll.wtsapi32
    buf = ctypes.c_void_p()
    size = ctypes.c_ulong()
    if not api.WTSQuerySessionInformationW(
        None, session, 25, ctypes.byref(buf), ctypes.byref(size)
    ):
        return None
    try:
        if size.value < ctypes.sizeof(SessionInfo):
            return None
        info = SessionInfo.from_address(buf.value)
        if (
            info.level != 1
            or info.session != session
            or info.state != win32ts.WTSActive
            or info.flags != 1
            or info.user.casefold() != "be"
            or info.domain.casefold() != os.environ["COMPUTERNAME"].casefold()
        ):
            return None
        idle = max(0, info.current - (info.last_input or info.logon)) / 10_000_000
        return session, idle
    finally:
        api.WTSFreeMemory(buf)


def disconnect_child(session):
    current = active_child()
    if current is None or current[0] != session:
        return
    try:
        win32ts.WTSDisconnectSession(win32ts.WTS_CURRENT_SERVER_HANDLE, session, False)
    except pywintypes.error as exc:
        servicemanager.LogErrorMsg(f"Không ngắt được phiên {session}: {exc.winerror}")


def monitor_apps(controller, writes):
    while not controller.stop.wait(1):
        child = active_child()
        policy = controller.policy
        apps = policy.get("apps")
        if child and isinstance(apps, dict):

            def current(child=child, policy=policy):
                session = active_child()
                return (
                    session
                    and session[0] == child[0]
                    and controller.policy is policy
                    and not controller.stop.is_set()
                )

            for message in enforce(child[0], apps.get("rules"), current):
                if not controller.paused.is_set():
                    writes.blocks.append((controller.day, message))
                controller.app_notice = (time.monotonic() + 6, message)


def restart_tray():
    import pythoncom
    import win32com.client

    pythoncom.CoInitialize()
    try:
        scheduler = win32com.client.Dispatch("Schedule.Service")
        scheduler.Connect()
        scheduler.GetFolder("\\").GetTask("OpenGuardKidsTray").Run("")
    except pywintypes.com_error as exc:
        servicemanager.LogErrorMsg(f"Tray startup failed: {exc.hresult}")
    finally:
        pythoncom.CoUninitialize()


class PendingWrites:
    """Retry local writes on later ticks without blocking session enforcement."""

    def __init__(self, store):
        self.store = store
        self.events = deque()
        self.blocks = deque()
        self.settings = {}
        self.pause_change = None

    def event(self, kind, detail):
        self.events.append(self.store.make_event(kind, detail))

    def flush(self):
        try:
            if self.pause_change is not None:
                self.store.set_paused(self.pause_change)
                self.pause_change = None
            while self.settings:
                key = next(iter(self.settings))
                self.store.put(key, self.settings[key])
                del self.settings[key]
            while self.events:
                self.store.insert_event(self.events[0])
                self.events.popleft()
            for _ in range(min(50, len(self.blocks))):
                self.store.record_block(*self.blocks[0])
                self.blocks.popleft()
        except sqlite3.Error as exc:
            reason = "busy" if is_busy(exc) else "write failed"
            servicemanager.LogErrorMsg(f"Agent SQLite {reason}: {exc}")
            return False
        return True


def create_dns_runtime():
    return DNSProxyRuntime(sync_mode="external", manage_os_protection=True)


def resolve_public_key_pem(device):
    inline_pem = getattr(device, "public_key_pem", None)
    if isinstance(inline_pem, str) and inline_pem:
        return inline_pem
    try:
        if device_mod.KEY.exists():
            return device_mod.KEY.read_text(encoding="utf-8")
    except OSError:
        return None
    return None


def sync_dns_policy(dns_runtime, controller, store, device, last_applied, pubkey_pem):
    if dns_runtime is None:
        return last_applied
    if device is not None:
        tokens = getattr(device, "tokens", None)
        if not pubkey_pem or not isinstance(tokens, dict):
            return last_applied
        child_id = tokens.get("child_id")
        if type(child_id) is not int:
            return last_applied
        envelope = getattr(device, "signed_envelope", None)
        if not isinstance(envelope, dict) and getattr(device, "cached", None) is not None:
            try:
                envelope = store.get("signed")
            except sqlite3.Error:
                return last_applied
        if not isinstance(envelope, dict) or envelope == last_applied:
            return last_applied
        verdict, _ = dns_runtime.apply_signed_envelope(
            envelope,
            public_key_pem=pubkey_pem,
            expected_child_id=child_id,
        )
        if verdict in ("accept", "unchanged"):
            return envelope
        servicemanager.LogErrorMsg(f"OpenGuard Kids: rejected DNS policy envelope ({verdict})")
        return last_applied

    policy = controller.policy
    if isinstance(policy, dict) and policy != last_applied:
        dns_proxy.apply_policy(policy, persist=True, cache_path=dns_runtime.cache_path)
        return policy
    return last_applied


def run(controller, store, ipc, device=None, *, saved_time=None, paused=False, dns_runtime=None):
    watch = TrayWatch(paused)
    controller.paused = threading.Event()
    if watch.paused:
        controller.paused.set()
    poller = threading.Thread(
        target=device.sync if device else controller.poll_loop,
        args=(controller,) if device else (),
        daemon=True,
    )
    writes = PendingWrites(store)
    controller.app_notice = (0, "")

    def on_dns_block(event):
        controller.app_notice = (time.monotonic() + 6, str(event["message_vi"]))
        if not controller.paused.is_set():
            writes.blocks.append((controller.day, f"Web: {event['domain']}"))
            writes.event(
                "blocked_domain",
                {"subject": event["domain"], "reason": event["reason"]},
            )

    dns_started = False
    applied_dns_policy = None
    pubkey_pem = resolve_public_key_pem(device) if dns_runtime is not None and device else None
    if dns_runtime is not None:
        dns_proxy.register_block_listener(on_dns_block)
        try:
            dns_runtime.start()
            dns_started = True
        except OSError as exc:
            servicemanager.LogErrorMsg(f"OpenGuard Kids: DNS proxy startup failed: {exc}")
        applied_dns_policy = sync_dns_policy(
            dns_runtime, controller, store, device, applied_dns_policy, pubkey_pem
        )

    monitor = threading.Thread(target=monitor_apps, args=(controller, writes), daemon=True)
    monitor.start()
    poller.start()
    start = datetime.fromisoformat(saved_time) if saved_time else datetime.now(VIETNAM)
    if not saved_time and start.date().isoformat() > controller.day:
        start = datetime.fromisoformat(controller.day).replace(
            tzinfo=VIETNAM, hour=23, minute=59, second=59
        )
    clock = Clock(start, time.monotonic())
    previously_blocked = False
    try:
        while not controller.stop.is_set():
            if dns_runtime is not None:
                if device and not pubkey_pem:
                    pubkey_pem = resolve_public_key_pem(device)
                applied_dns_policy = sync_dns_policy(
                    dns_runtime, controller, store, device, applied_dns_policy, pubkey_pem
                )
            child = active_child()
            restart = watch.check(time.monotonic(), child[0] if child else None, ipc.pulse)
            if watch.paused and controller.paused.is_set() and writes.pause_change is None:
                try:
                    if store.get("resume_requested", False):
                        watch = TrayWatch()
                        restart = child is not None
                except sqlite3.Error as exc:
                    servicemanager.LogErrorMsg(f"Cannot check resume request: {exc}")
            if watch.paused != controller.paused.is_set():
                if watch.paused:
                    controller.paused.set()
                    writes.event("tray_failure", {"collection": "paused"})
                    servicemanager.LogErrorMsg("OpenGuard Kids: tray failed 3 times in 120 seconds")
                else:
                    controller.paused.clear()
                writes.pause_change = watch.paused
            if restart:
                threading.Thread(target=restart_tray, daemon=True).start()
            idle = child[1] if child else 0
            commands, confirmed = (), ()
            local = None
            waiting = device is not None and device.cached is None
            if device and not waiting:
                try:
                    when, tick, commands, confirmed = device.inbox.get_nowait()
                except Empty:
                    commands, confirmed = (), ()
                else:
                    clock.sync(when, tick)
                    writes.settings["trusted_time"] = clock.anchor.isoformat()
                now = time.monotonic()
                local = clock.now(now)
                if not watch.paused and clock.detect_change(datetime.now(VIETNAM), now):
                    writes.event("clock_changed", {"expected": local.isoformat()})
                limit = controller.time_policy.idle_limit_seconds
                device.state = (
                    "locked" if not child else "idle" if limit and idle >= limit else "active"
                )
            if waiting:
                controller.title = "Chờ luật"
                controller.notice = "Chờ xác minh luật của phụ huynh."
                controller.last_tick = time.monotonic()
                blocked = child is not None
            else:
                blocked = controller.step(child is None, idle, local, commands, confirmed)
            if commands or confirmed:
                writes.settings["usage"] = controller.snapshot()
            if blocked and child:
                if not previously_blocked:
                    writes.settings["usage"] = controller.snapshot()
                disconnect_child(child[0])
            if blocked and not previously_blocked and not watch.paused:
                writes.blocks.append((controller.day, controller.title))
                writes.event("session_blocked", {})
                servicemanager.LogInfoMsg("OpenGuard Kids: " + controller.notice)
            previously_blocked = blocked
            expires, message = controller.app_notice
            ipc.status = {
                "title": controller.title,
                "day": controller.day,
                "used_seconds": int(controller.used),
                "paired": bool(device and not device.tokens.get("revoked")),
                "collecting": not watch.paused,
                "notice": message if time.monotonic() < expires else controller.notice,
                "online": controller.online,
            }
            if controller.last_tick - controller.last_save >= 5:
                writes.settings["usage"] = controller.snapshot()
                controller.last_save = controller.last_tick
                if local:
                    writes.settings["trusted_time"] = local.isoformat()
            writes.flush()
            controller.stop.wait(1)
    finally:
        controller.stop.set()
        if dns_runtime is not None:
            dns_proxy.unregister_block_listener(on_dns_block)
            if dns_started:
                dns_runtime.stop()
        writes.settings["usage"] = controller.snapshot()
        if not writes.flush():
            servicemanager.LogErrorMsg("Agent stopped with unsaved data")
        monitor.join(timeout=1)
        poller.join(timeout=6)


class KidsService(win32serviceutil.ServiceFramework):
    _svc_name_ = "OpenGuardKids"
    _svc_display_name_ = "OpenGuard Kids"

    def __init__(self, args):
        super().__init__(args)
        self.stop = threading.Event()

    def load_startup_state(self):
        self.store = Store(DATABASE)
        previous = Path(__file__).with_name("service-state.json")
        self.store.migrate(
            load_state(previous if previous.exists() else previous.with_name("state.json"))
        )
        saved = self.store.get("usage")
        self.device = Device(self.store) if self.store.get("device") else None
        if self.device:
            saved["policy"] = self.device.cached[0] if self.device.cached else None
        self.controller = Controller(saved)
        self.saved_time = self.store.get("trusted_time")
        self.paused = self.store.get("paused", False)
        self.controller.stop = self.stop

    def SvcDoRun(self):
        warned = False
        while not self.stop.is_set():
            try:
                self.load_startup_state()
                break
            except sqlite3.Error as exc:
                if not is_busy(exc):
                    raise
                if not warned:
                    servicemanager.LogErrorMsg(f"Waiting for Agent SQLite: {exc}")
                    warned = True
                child = active_child()
                if child:
                    disconnect_child(child[0])
                self.stop.wait(1)
        if self.stop.is_set():
            return
        with serve(TOKEN_PATH.read_text(encoding="ascii"), store=self.store) as ipc:
            run(
                self.controller,
                self.store,
                ipc,
                self.device,
                saved_time=self.saved_time,
                paused=self.paused,
                dns_runtime=create_dns_runtime(),
            )

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self.stop.set()

    SvcShutdown = SvcStop


if __name__ == "__main__":
    win32serviceutil.HandleCommandLine(KidsService)
