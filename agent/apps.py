"""Match executable names and hashes within the managed Windows session."""

import ctypes
import hashlib
import os
import sys
from functools import lru_cache
from pathlib import Path

import psutil


@lru_cache(maxsize=256)
def digest(path, identity):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def match(path, rules):
    name = path.name.casefold()
    fingerprint = None
    blocked = None
    for rule in rules:
        if not isinstance(rule, dict) or rule.get("action") not in ("block", "allow"):
            continue
        allow = rule["action"] == "allow"
        if blocked and not allow:
            continue
        matched = not allow and str(rule.get("name", "")).casefold() == name
        expected = rule.get("sha256")
        if not matched and isinstance(expected, str) and len(expected) == 64:
            if fingerprint is None:
                try:
                    stat = path.stat()
                    fingerprint = digest(path, (stat.st_ino, stat.st_size, stat.st_mtime_ns))
                except OSError:
                    fingerprint = ""
            matched = expected.lower() == fingerprint
        if matched:
            if allow:
                return None
            blocked = str(rule.get("label") or name)[:100]
    return blocked


def session_id(pid):
    value = ctypes.c_ulong()
    if ctypes.windll.kernel32.ProcessIdToSessionId(pid, ctypes.byref(value)):
        return value.value
    return None


def owned_by(path, account):
    """True for a file the child put there. Programs that came with Windows belong to the system."""
    import win32security as security

    try:
        found = security.GetFileSecurity(str(path), security.OWNER_SECURITY_INFORMATION)
        return found.GetSecurityDescriptorOwner() == security.LookupAccountName(None, account)[0]
    except security.error:
        return True  # The child can deny access to their own files, so an error is no excuse.


def enforce(session, rules, still_active, running=None, closed=None):
    """Stop blocked apps, and apps in `closed` (name -> reason): their group is out of time."""
    if not isinstance(rules, list):
        rules = []
    closed = closed or {}
    if not rules and not closed and running is None:
        return
    owner = os.environ["COMPUTERNAME"].casefold() + "\\be"
    windows = Path(os.environ["SystemRoot"])
    python_root = Path(sys.base_prefix).resolve()
    for proc in psutil.process_iter():
        try:
            if (
                proc.pid == os.getpid()
                or session_id(proc.pid) != session
                or proc.username().casefold() != owner
            ):
                continue
            path = Path(proc.exe())
            if not path.is_absolute() or path.drive.startswith("\\\\"):
                continue
            if (
                path.is_relative_to(windows)
                and path.name.casefold() != "notepad.exe"
                and not owned_by(path, owner)
            ):
                continue
            if path.name.casefold() in ("python.exe", "pythonw.exe") and path.resolve() in (
                python_root / "python.exe",
                python_root / "pythonw.exe",
            ):
                continue
            name = path.name.casefold()
            label = match(path, rules)
            if label:
                message = f"Đã chặn {label} theo quy định của phụ huynh."
            else:
                message = closed.get(name)
            if not message and running is not None:
                running.add(name)
            if message and still_active() and proc.is_running() and proc.exe() == str(path):
                proc.terminate()
                yield name, message
        except (psutil.Error, OSError, ValueError):
            continue
