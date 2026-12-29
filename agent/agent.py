import ctypes
import http.client
import json
import os
import threading
import time
from datetime import datetime
from pathlib import Path

if __package__:
    from .heartbeat import apply_commands
    from .session_idle import idle_seconds
    from .time_policy import VIETNAM, TimePolicy
    from .transport import connection
else:
    from heartbeat import apply_commands
    from session_idle import idle_seconds
    from time_policy import VIETNAM, TimePolicy
    from transport import connection

SERVER = os.environ.get("OGK_SERVER", "http://10.0.2.2:8000")
STATE_FILE = Path(__file__).resolve().with_name("state.json")
POLL_SECONDS = 10
SUSPEND_WARNING_SECONDS = 300
WARNING_SHOWN_SECONDS = 15
OFFLINE_WARNING_SECONDS = 7 * 86400
LOCK_COUNTDOWN_MARKS = (10, 30, 60)

GREEN = "#2f6f4f"
ORANGE = "#b26a00"
RED = "#b3261e"

user32 = ctypes.windll.user32
user32.OpenInputDesktop.restype = ctypes.c_void_p
user32.CloseDesktop.argtypes = [ctypes.c_void_p]


def is_locked():
    desktop = user32.OpenInputDesktop(0, False, 0x0100)
    if not desktop:
        return True
    user32.CloseDesktop(desktop)
    return False


def lock_screen():
    user32.LockWorkStation()


def load_state(path=STATE_FILE):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_state(state, path=STATE_FILE):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def fetch_policy():
    conn = connection(SERVER)
    try:
        conn.request("GET", "/policy")
        response = conn.getresponse()
        if response.status != 200:
            raise OSError(response.status)
        return json.loads(response.read(1048576))
    finally:
        conn.close()


def format_time(seconds):
    minutes, secs = divmod(max(0, int(seconds)), 60)
    return f"{minutes}:{secs:02d}"


class Controller:
    def __init__(self, saved):
        self.stop = threading.Event()
        self.notice = ""
        self.alert_pending = False
        self.policy = saved.get("policy")
        try:
            self.time_policy = TimePolicy.from_policy(self.policy)
        except ValueError:
            self.policy = {"version": 0, "quota_minutes": 90, "blocked_domains": []}
            self.time_policy = TimePolicy.from_policy(self.policy)
        self.day = saved.get("day", datetime.now(VIETNAM).date().isoformat())
        self.latest_policy = None
        self.commands = saved.get("commands", {})
        self.used = float(saved.get("used_seconds", 0))
        self.group_used = dict(saved.get("group_seconds") or {})
        self.online = None
        self.warned = set()
        self.warn_text = ""
        self.warn_until = 0.0
        self.over_since = None
        self.locked_once = bool(saved.get("locked_once"))
        self.suspended_until = None
        self.last_tick = time.monotonic()
        self.last_save = 0.0
        self.adapters_disabled = False
        self.last_contact = saved.get("last_contact", time.time())
        self.contact_tick = self.last_tick - max(0, time.time() - self.last_contact)

    def connected(self):
        self.last_contact = time.time()
        self.contact_tick = time.monotonic()
        self.online = True

    def offline_warning(self):
        return (
            self.online is False and time.monotonic() - self.contact_tick >= OFFLINE_WARNING_SECONDS
        )

    def poll_loop(self):
        while not self.stop.is_set():
            try:
                policy = fetch_policy()
                time_policy = TimePolicy.from_policy(policy)
                self.latest_policy = policy, time_policy
                self.connected()
            except (OSError, ValueError, http.client.HTTPException):
                self.online = False
            self.stop.wait(POLL_SECONDS)

    def step(self, locked, idle, local=None, commands=(), confirmed=()):
        now = time.monotonic()
        delta = now - self.last_tick
        self.last_tick = now
        latest = self.latest_policy
        if latest and latest[0] != self.policy:
            self.policy, self.time_policy = latest
            self.warned.clear()
            self.warn_until = 0.0
        local = local or datetime.now(VIETNAM)
        today = local.date().isoformat()
        if today > self.day:
            self.commands["bonus"] = 0
            self.day, self.used, self.group_used = today, 0.0, {}
            midnight = local.replace(hour=0, minute=0, second=0, microsecond=0)
            delta = min(delta, (local - midnight).total_seconds())
            self.warned.clear()
            self.warn_until = 0.0
            self.over_since = None
            self.locked_once = False
        if commands or confirmed:
            apply_commands(self.commands, commands, confirmed)
        self.suspended_until = self.read_suspension(local)
        if self.suspended_until:
            self.show_suspension(local)
            return False
        if self.adapters_disabled:
            self.title, self.color = "Card mạng bị tắt", RED
            self.notice = "Hãy nhờ phụ huynh bật lại card mạng."
            return not locked
        idle_limit = self.time_policy.idle_limit_seconds
        if not locked and delta < 5 and (idle_limit == 0 or idle < idle_limit):
            self.used += delta
        minutes, remaining, reason = self.time_policy.evaluate(
            local, self.used, self.commands.get("bonus", 0)
        )
        disconnect = False
        if self.commands.get("remote_lock"):
            self.title, self.color = "Tạm khóa", RED
            self.notice = "Phụ huynh đã tạm khóa máy."
            return not locked
        if reason == "outside_schedule":
            self.title, self.color = "Ngoài lịch", RED
            self.notice = "Bố mẹ đặt lịch nghỉ máy vào giờ này."
            disconnect = not locked
            self.locked_once = remaining == 0
            self.over_since = now if self.locked_once else None
        elif reason == "allowed":
            self.over_since = None
            self.locked_once = False
            self.show_remaining(remaining, minutes * 60)
        else:
            disconnect = self.enforce(now, locked)
        return disconnect

    def read_suspension(self, local):
        saved = self.commands.get("suspended_until")
        until = datetime.fromisoformat(saved).astimezone(VIETNAM) if saved else None
        if until and local >= until:
            self.commands["suspended_until"] = until = None
        return until

    def show_suspension(self, local):
        """Parent break (F4): no lock and no counting. The child gets the grace time again after."""
        self.over_since = None
        self.locked_once = False
        end = f"{self.suspended_until:%H:%M}"
        self.title, self.color = f"Tạm nghỉ tới {end}", GREEN
        left = (self.suspended_until - local).total_seconds()
        if left > SUSPEND_WARNING_SECONDS:
            self.notice = f"Bố mẹ cho tạm nghỉ tới {end}, không tính giờ và không chặn."
        else:
            self.notice = f"Sắp hết tạm nghỉ. Từ {end} luật của bố mẹ áp dụng lại."

    def snapshot(self):
        return {
            "commands": self.commands,
            "last_contact": self.last_contact,
            "day": self.day,
            "used_seconds": self.used,
            "group_seconds": dict(self.group_used),
            "policy": self.policy,
            "locked_once": self.locked_once,
        }

    def show_remaining(self, remaining, quota):
        color = ORANGE if remaining <= 60 else GREEN
        self.title, self.color = f"Còn {format_time(remaining)}", color
        for minutes in self.time_policy.warn_before_minutes:
            mark = minutes * 60
            if remaining > mark and mark in self.warned:
                self.warned.remove(mark)  # The parent added time, so warn at this mark again.
                self.warn_until = 0.0
            elif remaining <= mark < quota and mark not in self.warned:
                self.warned.add(mark)
                left = max(1, round(remaining / 60))
                self.warn_text = f"Còn {left} phút nữa là hết giờ hôm nay."
                self.warn_until = self.last_tick + WARNING_SHOWN_SECONDS
                self.alert_pending = True
        # The tray shows every new text, so an old warning must not come back later.
        self.notice = self.warn_text if self.last_tick < self.warn_until else ""

    def enforce(self, now, locked):
        grace = self.time_policy.grace_seconds
        self.title, self.color = "Hết giờ", RED
        if locked:
            if self.locked_once:
                self.over_since = now
            self.notice = "Em đã dùng hết giờ bố mẹ cho hôm nay."
            return False
        if self.over_since is None:
            self.over_since = now
            self.alert_pending = True
        timeout = 0 if self.locked_once else grace
        left = timeout - (now - self.over_since)
        if left > 0:
            # The tray sends a notification for every new text, so only change it at a few marks.
            mark = next((mark for mark in LOCK_COUNTDOWN_MARKS if left <= mark), grace)
            self.notice = (
                "Hết giờ bố mẹ cho hôm nay rồi. "
                f"Máy sẽ khóa sau {min(mark, grace)} giây, em lưu bài nhé."
            )
        else:
            self.locked_once = True
            return True
        return False


class Agent(Controller):
    def __init__(self, root):
        super().__init__(load_state())
        self.root = root
        self.build_ui()
        threading.Thread(target=self.poll_loop, daemon=True).start()
        self.tick()

    def tick(self):
        if self.step(is_locked(), idle_seconds()):
            lock_screen()
        self.big.config(text=self.title, fg=self.color)
        self.message.config(text=self.notice)
        if self.alert_pending:
            self.alert()
            self.alert_pending = False
        self.show_footer(self.time_policy.evaluate(datetime.now(VIETNAM), self.used)[0])
        if self.last_tick - self.last_save >= 5:
            try:
                save_state(self.snapshot())
            except OSError:
                self.net.config(text="Không lưu được thời gian sử dụng.")
            self.last_save = self.last_tick
        self.root.after(1000, self.tick)

    def build_ui(self):
        import tkinter as tk

        root = self.root
        root.title("OpenGuard Kids")
        root.attributes("-topmost", True)
        root.resizable(False, False)
        root.protocol("WM_DELETE_WINDOW", lambda: None)
        root.geometry(f"+{root.winfo_screenwidth() - 340}+20")
        frame = tk.Frame(root, padx=16, pady=12)
        frame.pack()
        tk.Label(
            frame,
            text="Ứng dụng đang giúp bố mẹ quản lý giờ dùng máy",
            font=("Segoe UI", 9),
            fg="#555",
        ).pack(anchor="w")
        self.big = tk.Label(frame, font=("Segoe UI", 26, "bold"), fg=GREEN)
        self.big.pack(anchor="w", pady=(6, 0))
        self.message = tk.Label(frame, font=("Segoe UI", 10), wraplength=300, justify="left")
        self.message.pack(anchor="w")
        self.rule = tk.Label(frame, font=("Segoe UI", 9), fg="#555", wraplength=300, justify="left")
        self.rule.pack(anchor="w", pady=(6, 0))
        self.net = tk.Label(frame, font=("Segoe UI", 9), fg="#555")
        self.net.pack(anchor="w")

    def show_footer(self, minutes):
        web = self.policy.get("web", self.policy)
        domains = web.get("blocked_domains", []) if isinstance(web, dict) else None
        if isinstance(domains, list) and all(isinstance(name, str) for name in domains):
            blocked = ", ".join(domains) or "chưa có"
        else:
            blocked = "danh sách không hợp lệ"
        self.rule.config(
            text=f"Bố mẹ cho phép {minutes} phút hôm nay · Miền chặn theo luật: {blocked} · luật v{self.policy.get('version', 0)}"
        )
        if self.online is None:
            self.net.config(text="Đang kết nối tới server...")
        elif self.online:
            self.net.config(text="Đã kết nối với server của bố mẹ")
        else:
            self.net.config(text="Mất kết nối, đang dùng luật đã lưu")

    def alert(self):
        self.root.deiconify()
        self.root.lift()
        self.root.attributes("-topmost", True)
        self.root.bell()


def main():
    import tkinter as tk

    root = tk.Tk()
    Agent(root)
    root.mainloop()


if __name__ == "__main__":
    main()
