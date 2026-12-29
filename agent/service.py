"""Windows SCM entry point. The service never opens a desktop window."""

import ctypes
import os
import sqlite3
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor, wait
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
    from .app_groups import GroupTimer, closed_apps, read_groups, summary
    from .apps import enforce
    from .cache import Store, is_busy
    from .device import DATABASE, Device
    from .dns_guard import flush_dns_cache
    from .dns_service import DNSProxyRuntime
    from .heartbeat import VIETNAM, Clock
    from .ipc import TOKEN_PATH, serve
    from .recovery import TrayWatch
    from .session_idle import SessionIdle
else:
    import device as device_mod
    import dns_proxy
    from app_groups import GroupTimer, closed_apps, read_groups, summary
    from apps import enforce
    from cache import Store, is_busy
    from device import DATABASE, Device
    from dns_guard import flush_dns_cache
    from dns_service import DNSProxyRuntime
    from heartbeat import VIETNAM, Clock
    from ipc import TOKEN_PATH, serve
    from recovery import TrayWatch
    from session_idle import SessionIdle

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
        # WTS last_input stays at the disconnect time after the child signs in again,
        # so the idle time always comes from SessionIdle's probe inside the session.
        return session, None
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


def update_apps(started, running, now, writes, *, ended_at=None):
    # A multi-process app counts once until its last process exits.
    for name in sorted(started.keys() - running):
        duration = int(now - started.pop(name))
        detail = {"name": name, "duration_sec": duration}
        writes.event("app_stop", detail, when=ended_at)
    for name in sorted(running - started.keys()):
        started[name] = now
        writes.event("app_start", {"name": name})


def monitor_apps(controller, writes, device):
    started = {}
    generation = writes.generation
    last_tick = last_time = None
    group_timer = GroupTimer()
    while not controller.stop.wait(1):
        if generation != writes.generation:
            generation = writes.generation
            started.clear()
        child = active_child()
        policy = controller.policy
        apps = policy.get("apps")
        collecting = device and device.cached and not device.tokens.get("revoked")
        running = set() if collecting and not controller.paused.is_set() else None
        if child:
            rules = apps.get("rules") if isinstance(apps, dict) else None
            # Group time still counts while the activity log is paused, like the daily quota.
            groups = read_groups(policy)
            if controller.suspended_until:
                rules, groups = None, []
            seen = set() if groups or running is not None else None
            closed = closed_apps(groups, controller.group_used) if groups else None

            def current(child=child, policy=policy):
                session = active_child()
                return (
                    session
                    and session[0] == child[0]
                    and controller.policy is policy
                    and not controller.stop.is_set()
                )

            for name, message in enforce(child[0], rules, current, seen, closed):
                with writes.activity_lock:
                    if generation != writes.generation:
                        continue
                    if not controller.paused.is_set():
                        writes.blocks.append((controller.day, message))
                        if collecting:
                            writes.event("blocked_app", {"name": name})
                    controller.app_notice = (time.monotonic() + 6, message)
            if controller.policy is not policy and not controller.paused.is_set():
                continue
            idle_limit = controller.time_policy.idle_limit_seconds
            idle = (
                child[1] >= idle_limit
                if child[1] is not None
                else controller.idle_session == child[0]
            )
            if seen is not None and (not current() or (idle_limit and idle)):
                seen = set()
            if running is not None:
                running = seen
            if groups:
                warning = group_timer.count(
                    groups, controller.group_used, seen, controller.time_policy.warn_before_minutes
                )
                if warning:
                    controller.app_notice = (time.monotonic() + 6, warning)
        with writes.activity_lock:
            if generation != writes.generation:
                continue
            if running is None or controller.paused.is_set() or device.tokens.get("revoked"):
                started.clear()
            else:
                tick = time.monotonic()
                now = writes.event_time
                # End the previous interval before sleep or midnight, on its own report day.
                if (
                    started
                    and last_time
                    and now
                    and (tick - last_tick > 5 or last_time.date() != now.date())
                ):
                    update_apps(started, set(), last_tick, writes, ended_at=last_time)
                last_tick, last_time = tick, now
                update_apps(started, running, tick, writes)
    with writes.activity_lock:
        if (
            generation == writes.generation
            and started
            and not controller.paused.is_set()
            and not device.tokens.get("revoked")
        ):
            update_apps(started, set(), time.monotonic(), writes)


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

    def __init__(self, store, controller=None):
        self.store = store
        self.controller = controller
        self.activity_lock = threading.Lock()
        self.generation = 0
        self.wiping = False
        self.events = deque()
        self.event_time = None
        self.blocks = deque()
        self.settings = {}
        self.pause_change = None
        self.purge_day = None

    def event(self, kind, detail, *, when=None):
        if self.controller:  # Tells the server which policy was in force.
            detail = {"policy_version": self.controller.policy.get("version"), **detail}
        self.events.append(self.store.make_event(kind, detail, when or self.event_time))

    def discard_activity(self):
        with self.activity_lock:
            self.generation += 1
            self.events.clear()
            self.blocks.clear()
            self.wiping = True

    def flush(self):
        try:
            if self.wiping:
                self.store.wipe_activity(self.settings["usage"])
                del self.settings["usage"]
                self.wiping = False
            if self.pause_change is not None:
                self.store.set_paused(self.pause_change)
                self.pause_change = None
            if self.purge_day:
                self.store.purge(self.purge_day)
                self.purge_day = None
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


DNS_RETRY_SECONDS = 10
DNS_WAIT_SECONDS = 1


class DnsStarter:
    """Start DNS in its own thread. Its PowerShell and netsh calls can take over a minute,
    and the service must count time and lock from the first second."""

    def __init__(self, runtime):
        self.runtime = runtime
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.job = None
        self.retry_at = 0.0
        self.started = False

    def poll(self):
        if self.started:
            return True
        if self.job is None:
            if time.monotonic() < self.retry_at:
                return False
            self.job = self.pool.submit(self.runtime.start)
            wait([self.job], timeout=DNS_WAIT_SECONDS)
        if self.job.done():
            job, self.job = self.job, None
            try:
                job.result()
                self.started = True
            except OSError as exc:
                self.retry_at = time.monotonic() + DNS_RETRY_SECONDS
                servicemanager.LogErrorMsg(f"OpenGuard Kids: DNS proxy startup failed: {exc}")
        return self.started

    def stop(self):
        # Wait for a start in progress, or Windows would keep using a DNS proxy that is gone.
        self.pool.shutdown()
        self.runtime.stop()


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


def sync_dns_policy(
    dns_runtime, controller, store, device, last_applied, last_rejected, pubkey_pem
):
    if dns_runtime is None:
        return last_applied, last_rejected
    if device is not None:
        tokens = getattr(device, "tokens", None)
        if not pubkey_pem or not isinstance(tokens, dict):
            return last_applied, last_rejected
        child_id = tokens.get("child_id")
        if type(child_id) is not int:
            return last_applied, last_rejected
        envelope = getattr(device, "signed_envelope", None)
        if not isinstance(envelope, dict) and getattr(device, "cached", None) is not None:
            try:
                envelope = store.get("signed")
            except sqlite3.Error:
                return last_applied, last_rejected
        if not isinstance(envelope, dict) or envelope == last_applied or envelope == last_rejected:
            return last_applied, last_rejected
        verdict, _ = dns_runtime.apply_signed_envelope(
            envelope,
            public_key_pem=pubkey_pem,
            expected_child_id=child_id,
        )
        if verdict in ("accept", "unchanged"):
            return envelope, None
        servicemanager.LogErrorMsg(f"OpenGuard Kids: rejected DNS policy envelope ({verdict})")
        return last_applied, envelope

    policy = controller.policy
    if isinstance(policy, dict) and policy != last_applied:
        dns_proxy.apply_policy(policy, persist=True, cache_path=dns_runtime.cache_path)
        return policy, None
    return last_applied, last_rejected


def run(controller, store, ipc, device=None, *, saved_time=None, paused=False, dns_runtime=None):
    watch = TrayWatch(paused)
    controller.paused = threading.Event()
    if watch.paused:
        controller.paused.set()
    poller = threading.Thread(
        target=device.run if device else controller.poll_loop,
        args=(controller,) if device else (),
        daemon=True,
    )
    writes = PendingWrites(store, controller)
    controller.app_notice = (0, "")

    def on_dns_block(event):
        # DNS lọc cho cả máy, nhưng chỉ ghi nhận khi trẻ đang dùng và máy đã ghép (như monitor_apps)
        if not active_child():
            return
        controller.app_notice = (time.monotonic() + 6, str(event["message_vi"]))
        if controller.paused.is_set():
            return
        detail = {"subject": event["domain"], "reason": event["reason"]}
        if isinstance(event.get("policy_version"), int) and not isinstance(
            event.get("policy_version"), bool
        ):
            detail["policy_version"] = event["policy_version"]
        with writes.activity_lock:
            writes.blocks.append((controller.day, f"Web: {event['domain']}"))
            if device and device.cached and not device.tokens.get("revoked"):
                writes.event("blocked_domain", detail)

    def on_dns_query(event):
        # Chỉ gửi domain_query (tên miền cấp 2) khi trẻ đang dùng, khay hoạt động (NT1) và máy đã ghép
        if not active_child() or controller.paused.is_set():
            return
        detail = {"subject": event["domain"]}
        if isinstance(event.get("policy_version"), int) and not isinstance(
            event.get("policy_version"), bool
        ):
            detail["policy_version"] = event["policy_version"]
        with writes.activity_lock:
            if (
                not controller.paused.is_set()
                and device
                and device.cached
                and not device.tokens.get("revoked")
            ):
                writes.event("domain_query", detail)

    dns = DnsStarter(dns_runtime) if dns_runtime is not None else None
    applied_dns_policy = None
    rejected_dns_policy = None
    pubkey_pem = resolve_public_key_pem(device) if dns_runtime is not None and device else None
    if dns_runtime is not None:
        dns_proxy.register_block_listener(on_dns_block)
        dns_proxy.register_query_listener(on_dns_query)

    session_idle = SessionIdle()
    controller.idle_session = None
    monitor = threading.Thread(target=monitor_apps, args=(controller, writes, device), daemon=True)
    monitor.start()
    poller.start()
    start = datetime.fromisoformat(saved_time) if saved_time else datetime.now(VIETNAM)
    if not saved_time and start.date().isoformat() > controller.day:
        start = datetime.fromisoformat(controller.day).replace(
            tzinfo=VIETNAM, hour=23, minute=59, second=59
        )
    clock = Clock(start, time.monotonic())
    ack_pending = False
    previously_blocked = False
    purged = None
    try:
        while not controller.stop.is_set():
            if dns and dns.poll():
                if device and not pubkey_pem:
                    pubkey_pem = resolve_public_key_pem(device)
                applied_dns_policy, rejected_dns_policy = sync_dns_policy(
                    dns_runtime,
                    controller,
                    store,
                    device,
                    applied_dns_policy,
                    rejected_dns_policy,
                    pubkey_pem,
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
            limit = controller.time_policy.idle_limit_seconds
            try:
                idle = session_idle.read(child, limit, time.monotonic())
            except (OSError, pywintypes.error) as exc:
                servicemanager.LogErrorMsg(f"Cannot measure session idle: {exc}")
                idle = 0
            controller.idle_session = child[0] if child and limit and idle >= limit else None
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
                writes.event_time = local
                wall = datetime.now(VIETNAM)
                if not watch.paused and clock.detect_change(wall, now):
                    writes.event("clock_changed", {"value": int((wall - local).total_seconds())})
                device.state = (
                    "locked" if not child else "idle" if limit and idle >= limit else "active"
                )
            if waiting:
                controller.title = "Chờ luật"
                controller.notice = "Chờ xác minh luật của phụ huynh."
                controller.last_tick = time.monotonic()
                blocked = child is not None
            else:
                warned = controller.warned.copy()
                blocked = controller.step(child is None, idle, local, commands, confirmed)
                if device and not watch.paused:
                    for _ in controller.warned - warned:
                        writes.event("quota_warning", {})
            if controller.day != purged:
                purged = writes.purge_day = controller.day
            if controller.commands.pop("wipe_pending", False):
                writes.discard_activity()
                dns_proxy.clear_block_notifications()
                dns_proxy.clear_query_notifications()
                controller.app_notice = (0, "")
            suspended = controller.suspended_until is not None
            if dns_runtime is not None and suspended != dns_proxy.suspended:
                dns_proxy.suspended = suspended
                threading.Thread(target=flush_dns_cache, daemon=True).start()
            if commands or confirmed:
                writes.settings["usage"] = controller.snapshot()
                ack_pending = bool(controller.commands.get("acks"))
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
                "groups": summary(read_groups(controller.policy), controller.group_used),
                "paired": bool(device and not device.tokens.get("revoked")),
                "collecting": not watch.paused,
                "notice": message if time.monotonic() < expires else controller.notice,
                "online": controller.online,
                "offline_warning": controller.offline_warning(),
            }
            if controller.last_tick - controller.last_save >= 5:
                writes.settings["usage"] = controller.snapshot()
                controller.last_save = controller.last_tick
                if local:
                    writes.settings["trusted_time"] = local.isoformat()
            writes.flush()
            if device and ack_pending and "usage" not in writes.settings:
                ack_pending = False
                device.ack_due.set()
                device.wake.set()
            controller.stop.wait(1)
    finally:
        controller.stop.set()
        if dns_runtime is not None:
            dns_proxy.unregister_block_listener(on_dns_block)
            dns_proxy.unregister_query_listener(on_dns_query)
            dns.stop()
        monitor.join(timeout=1)
        writes.settings["usage"] = controller.snapshot()
        if not writes.flush():
            servicemanager.LogErrorMsg("Agent stopped with unsaved data")
        if device:
            device.wake.set()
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
        if __package__:
            from .network import watch_adapters
        else:
            from network import watch_adapters

        with serve(
            TOKEN_PATH.read_text(encoding="ascii"), store=self.store, device=self.device
        ) as ipc:
            network = threading.Thread(target=watch_adapters, args=(self.controller,), daemon=True)
            network.start()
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
