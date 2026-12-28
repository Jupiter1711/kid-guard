"""Register a visible interactive task with the standard child's token."""

import os
import re
import sys
from pathlib import Path

import win32com.client

TASK_TRIGGER_LOGON = 9
TASK_ACTION_EXEC = 0
TASK_LOGON_INTERACTIVE_TOKEN = 3
TASK_CREATE_OR_UPDATE = 6
TASK_RUNLEVEL_LUA = 0
TASK_INSTANCES_STOP_EXISTING = 3


def tray_python():
    import winreg

    key = rf"SOFTWARE\Python\PythonCore\{sys.winver}\InstallPath"
    try:
        root = Path(winreg.QueryValue(winreg.HKEY_LOCAL_MACHINE, key)).resolve(strict=True)
        interpreter = (root / "pythonw.exe").resolve(strict=True)
    except OSError:
        raise SystemExit("Không tìm thấy Python cài cho mọi người dùng.") from None
    if (
        sys.prefix != sys.base_prefix
        or Path(sys.executable).resolve(strict=True) != root / "python.exe"
        or interpreter != root / "pythonw.exe"
    ):
        raise SystemExit("Hãy dùng Python cài cho mọi người dùng để đăng ký khay.")
    try:
        service = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\OpenGuardKids"
        )
    except FileNotFoundError:
        # install-service.cmd registers the tray before installing the service.
        return interpreter
    try:
        with service:
            image = winreg.QueryValueEx(service, "ImagePath")[0]
        # SCM stores a command line, possibly with a quoted path and arguments.
        match = re.fullmatch(
            r'(?i)("?)([^"]+?\.exe)\1(?:\s+.*)?', os.path.expandvars(image).strip()
        )
        if not match:
            raise SystemExit("Đường dẫn service không hợp lệ.")
        host = Path(match[2]).resolve(strict=True)
    except OSError:
        raise SystemExit(
            "Không tìm thấy đường dẫn service. Kiểm tra cài đặt OpenGuardKids."
        ) from None
    if host != root / "pythonservice.exe":
        raise SystemExit("Python không khớp với bản đang chạy service.")
    return interpreter


def register():
    interpreter = tray_python()
    scheduler = win32com.client.Dispatch("Schedule.Service")
    scheduler.Connect()
    task = scheduler.NewTask(0)
    user = os.environ["COMPUTERNAME"] + "\\be"
    task.Principal.UserId = user
    task.Principal.LogonType = TASK_LOGON_INTERACTIVE_TOKEN
    task.Principal.RunLevel = TASK_RUNLEVEL_LUA
    task.Settings.DisallowStartIfOnBatteries = False
    task.Settings.StopIfGoingOnBatteries = False
    task.Settings.ExecutionTimeLimit = "PT0S"
    task.Settings.MultipleInstances = TASK_INSTANCES_STOP_EXISTING
    task.Triggers.Create(TASK_TRIGGER_LOGON).UserId = user
    action = task.Actions.Create(TASK_ACTION_EXEC)
    action.Path = str(interpreter)
    action.Arguments = f'"{Path(__file__).with_name("tray.py").resolve()}"'
    scheduler.GetFolder("\\").RegisterTaskDefinition(
        "OpenGuardKidsTray", task, TASK_CREATE_OR_UPDATE, user, None, TASK_LOGON_INTERACTIVE_TOKEN
    )


if __name__ == "__main__":
    register()
