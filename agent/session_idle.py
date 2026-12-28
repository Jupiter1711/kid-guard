"""Measure input in the console session, never on the service desktop."""

import ctypes
import os
import subprocess
import sys
from pathlib import Path

# Distinguish a measurement from Python startup errors and NT status codes.
SAMPLE = 0x10000000
TICK_MASK = 0xFFFFFFFF


def idle_seconds():
    class LastInput(ctypes.Structure):
        _fields_ = [("size", ctypes.c_uint), ("tick", ctypes.c_uint)]

    info = LastInput(ctypes.sizeof(LastInput))
    if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info)):
        return 0
    elapsed = (ctypes.windll.kernel32.GetTickCount() - info.tick) & TICK_MASK
    # A last-input tick up to one second ahead looks like almost a full wrap.
    return 0 if elapsed > TICK_MASK - 1000 else elapsed / 1000


if __name__ == "__main__":
    sys.exit(SAMPLE + int(idle_seconds()))


def probe(session):
    import win32event
    import win32process
    import win32ts

    python = str(Path(sys.base_prefix) / "python.exe")
    command = subprocess.list2cmdline([python, "-I", "-S", str(Path(__file__).resolve())])
    startup = win32process.STARTUPINFO()
    startup.lpDesktop = r"winsta0\default"
    token = win32ts.WTSQueryUserToken(session)
    try:
        process, thread, _, _ = win32process.CreateProcessAsUser(
            token,
            python,
            command,
            None,
            None,
            False,
            subprocess.CREATE_NO_WINDOW,
            {"SystemRoot": os.environ["SystemRoot"]},
            sys.base_prefix,
            startup,
        )
    finally:
        token.Close()
    try:
        thread.Close()
        if win32event.WaitForSingleObject(process, 1000) != win32event.WAIT_OBJECT_0:
            win32process.TerminateProcess(process, 1)
            raise TimeoutError("Idle probe timed out")
        code = win32process.GetExitCodeProcess(process)
        if not SAMPLE <= code <= SAMPLE + TICK_MASK // 1000:
            raise OSError(f"Idle probe failed: {code}")
        return code - SAMPLE
    finally:
        process.Close()


class SessionIdle:
    def __init__(self):
        self.session = None
        self.check_at = 0
        self.seconds = 0

    def read(self, child, limit, now):
        if not child or not limit or child[1] is not None:
            self.session = None
            return child[1] if child and child[1] is not None else 0
        key = (child[0], limit)
        if self.session != key or now >= self.check_at:
            self.session = key
            self.seconds = 0
            self.check_at = now + 10
            self.seconds = probe(child[0])
            # Before the threshold, further input can only postpone idle.
            self.check_at = now + max(1, limit - self.seconds)
        return self.seconds
