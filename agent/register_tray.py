"""Register a visible interactive task with the standard child's token."""

import os
import sys
from pathlib import Path

import win32com.client

TASK_TRIGGER_LOGON = 9
TASK_ACTION_EXEC = 0
TASK_LOGON_INTERACTIVE_TOKEN = 3
TASK_CREATE_OR_UPDATE = 6
TASK_RUNLEVEL_LUA = 0
TASK_INSTANCES_STOP_EXISTING = 3


def register():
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
    action.Path = str(Path(sys.executable).with_name("pythonw.exe"))
    action.Arguments = f'"{Path(__file__).with_name("tray.py").resolve()}"'
    scheduler.GetFolder("\\").RegisterTaskDefinition(
        "OpenGuardKidsTray", task, TASK_CREATE_OR_UPDATE, user, "", TASK_LOGON_INTERACTIVE_TOKEN
    )


if __name__ == "__main__":
    register()
