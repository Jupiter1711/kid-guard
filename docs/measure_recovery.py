"""Run in the Windows test VM as administrator, with the demo agent online."""

import http.client
import json
import os
import time
from pathlib import Path

PORT = 18741
TOKEN = Path(os.environ.get("ProgramFiles", ".")) / "OpenGuardKids" / "tray.token"


def sample(token):
    connection = http.client.HTTPConnection("127.0.0.1", PORT, timeout=1)
    try:
        # /status would send a tray pulse and change the D7 test conditions.
        connection.request("GET", "/today", headers={"Authorization": "Bearer " + token})
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError(f"IPC HTTP {response.status}")
        status = json.loads(response.read())
        return status.get("online"), status.get("used_seconds"), status.get("day")
    except (OSError, http.client.HTTPException):
        return None, None, None
    finally:
        connection.close()


def wait_for(token, expected, timeout=90):
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        online, used, day = sample(token)
        if online is expected:
            return round(time.monotonic() - start, 2), used, day
        time.sleep(0.25)
    raise TimeoutError(f"Agent did not reach online={expected} in {timeout}s")


def main():
    import psutil

    token = TOKEN.read_text(encoding="ascii")
    for case in ("network", "server", "agent"):
        _, before, day = wait_for(token, True)
        if case == "agent":
            input("Test VM only. Press Enter to terminate the OpenGuardKids service process. ")
            service = psutil.win_service_get("OpenGuardKids")
            process = psutil.Process(service.pid())
            if process.name().lower() != "pythonservice.exe" or service.pid() != process.pid:
                raise RuntimeError("Unexpected service process")
            start = time.monotonic()
            process.kill()
            process.wait(timeout=10)
            wait_for(token, True)
            recovery = round(time.monotonic() - start, 2)
        else:
            input(f"Disconnect {case}, then press Enter. ")
            wait_for(token, False)
            input(f"Restore {case} and press Enter immediately. ")
            recovery, _, _ = wait_for(token, True)
        online, after, current_day = sample(token)
        print(
            json.dumps(
                dict(
                    case=case,
                    recovery_sec=recovery,
                    day=current_day,
                    before_sec=before,
                    after_sec=after,
                    online=online,
                )
            ),
            flush=True,
        )
        if not online or (day == current_day and after < before - 5):
            raise RuntimeError("Check connectivity and persisted quota")


if __name__ == "__main__":
    main()
