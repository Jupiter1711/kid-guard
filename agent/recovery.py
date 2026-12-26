"""Tray health uses monotonic time. Session changes are not process failures."""

WINDOW_SECONDS = 120
PULSE_TIMEOUT = 10
START_TIMEOUT = 20
MAX_FAILURES = 3


class TrayWatch:
    def __init__(self, paused=False):
        self.session = None
        self.failures = []
        self.healthy_since = None
        self.deadline = 0
        self.paused = paused

    def check(self, now, session, pulse):
        if session != self.session:
            self.session = session
            self.healthy_since = None
            self.deadline = now + START_TIMEOUT
        if session is None:
            return False
        if pulse and now - pulse < PULSE_TIMEOUT:
            self.deadline = pulse + PULSE_TIMEOUT
            if self.healthy_since is None:
                self.healthy_since = now
            if now - self.healthy_since >= WINDOW_SECONDS:
                self.paused = False
                self.failures.clear()
            return False
        self.healthy_since = None
        if now < self.deadline:
            return False
        self.failures = [t for t in self.failures if now - t <= WINDOW_SECONDS]
        self.failures.append(now)
        if len(self.failures) >= MAX_FAILURES:
            self.paused = True
        self.deadline = now + (WINDOW_SECONDS if self.paused else START_TIMEOUT)
        return True


def request_resume():
    import ctypes
    import sqlite3
    import time

    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise PermissionError("Cần quyền quản trị viên")
    if __package__:
        from .cache import Store, is_busy
        from .device import DATABASE
    else:
        from cache import Store, is_busy
        from device import DATABASE
    if not DATABASE.is_file():
        raise FileNotFoundError("Chưa có cơ sở dữ liệu Agent")
    attempts = 4
    for attempt in range(1, attempts + 1):
        try:
            return Store(DATABASE).request_resume()
        except sqlite3.Error as exc:
            if not is_busy(exc):
                raise
            if attempt == attempts:
                raise TimeoutError("SQLite đang bận. Vui lòng chạy lại lệnh khôi phục.") from exc
            time.sleep(0.25)


if __name__ == "__main__":
    try:
        requested = request_resume()
    except TimeoutError as exc:
        raise SystemExit(str(exc)) from None
    if requested:
        print("Đã yêu cầu service bật lại giám sát và đồng bộ.")
    else:
        print("Giám sát không ở trạng thái tạm dừng.")
