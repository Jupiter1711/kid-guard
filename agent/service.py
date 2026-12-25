"""Windows SCM entry point. The service never opens a desktop window."""

import ctypes
import os
import threading
from pathlib import Path

import pywintypes
import servicemanager
import win32service
import win32serviceutil
import win32ts

if __package__:
    from .agent import Controller, load_state, save_state
    from .ipc import TOKEN_PATH, serve
else:
    from ipc import TOKEN_PATH, serve

    from agent import Controller, load_state, save_state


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


def run(controller, path, ipc):
    poller = threading.Thread(target=controller.poll_loop, daemon=True)
    poller.start()
    previously_blocked = False
    try:
        while not controller.stop.is_set():
            child = active_child()
            blocked = controller.step(child is None, child[1] if child else 0)
            if blocked and child:
                if not previously_blocked:
                    save_state(controller.snapshot(), path)
                disconnect_child(child[0])
            if blocked and not previously_blocked:
                servicemanager.LogInfoMsg("OpenGuard Kids: " + controller.notice)
            previously_blocked = blocked
            ipc.status = {
                "title": controller.title,
                "notice": controller.notice,
                "online": controller.online,
            }
            if controller.last_tick - controller.last_save >= 5:
                save_state(controller.snapshot(), path)
                controller.last_save = controller.last_tick
            controller.stop.wait(1)
    finally:
        controller.stop.set()
        save_state(controller.snapshot(), path)
        poller.join(timeout=6)


class KidsService(win32serviceutil.ServiceFramework):
    _svc_name_ = "OpenGuardKids"
    _svc_display_name_ = "OpenGuard Kids"

    def __init__(self, args):
        super().__init__(args)
        self.state_path = Path(__file__).with_name("service-state.json")
        self.controller = Controller(load_state(self.state_path))

    def SvcDoRun(self):
        with serve(TOKEN_PATH.read_text(encoding="ascii")) as ipc:
            run(self.controller, self.state_path, ipc)

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self.controller.stop.set()

    SvcShutdown = SvcStop


if __name__ == "__main__":
    win32serviceutil.HandleCommandLine(KidsService)
