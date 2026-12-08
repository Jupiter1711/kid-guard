import ctypes
import json
import os
import threading
import time
import tkinter as tk
import urllib.request
from datetime import datetime
from pathlib import Path

if __package__:
    from .time_policy import VIETNAM, TimePolicy
else:
    from time_policy import VIETNAM, TimePolicy

SERVER = os.environ.get("OGK_SERVER", "http://10.0.2.2:8000")
STATE_FILE = Path(__file__).resolve().with_name("state.json")
POLL_SECONDS = 10
RELOCK_SECONDS = 5

GREEN = "#2f6f4f"
ORANGE = "#b26a00"
RED = "#b3261e"

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32
kernel32.GetTickCount.restype = ctypes.c_uint
user32.OpenInputDesktop.restype = ctypes.c_void_p
user32.CloseDesktop.argtypes = [ctypes.c_void_p]


class LASTINPUTINFO(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]


def idle_seconds():
    info = LASTINPUTINFO()
    info.cbSize = ctypes.sizeof(info)
    user32.GetLastInputInfo(ctypes.byref(info))
    return ((kernel32.GetTickCount() - info.dwTime) & 0xFFFFFFFF) / 1000


def is_locked():
    desktop = user32.OpenInputDesktop(0, False, 0x0100)
    if not desktop:
        return True
    user32.CloseDesktop(desktop)
    return False


def lock_screen():
    user32.LockWorkStation()


def load_state():
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_state(state):
    try:
        STATE_FILE.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass


def fetch_policy():
    # SERVER comes from our own config (http/https only); replaced by the pinned TLS client in G2
    with urllib.request.urlopen(f"{SERVER}/policy", timeout=5) as response:  # noqa: S310
        return json.loads(response.read().decode("utf-8"))


def format_time(seconds):
    minutes, secs = divmod(max(0, int(seconds)), 60)
    return f"{minutes}:{secs:02d}"


class Agent:
    def __init__(self, root):
        self.root = root
        saved = load_state()
        self.policy = saved.get("policy")
        try:
            self.time_policy = TimePolicy.from_policy(self.policy)
        except ValueError:
            self.policy = {"version": 0, "quota_minutes": 90, "blocked_domains": []}
            self.time_policy = TimePolicy.from_policy(self.policy)
        self.day = saved.get("day", datetime.now(VIETNAM).date().isoformat())
        self.latest_policy = None
        self.used = float(saved.get("used_seconds", 0))
        self.online = None
        self.warned = set()
        self.warn_text = ""
        self.over_since = None
        self.locked_once = False
        self.last_tick = time.monotonic()
        self.last_save = 0.0
        self.build_ui()
        threading.Thread(target=self.poll_loop, daemon=True).start()
        self.tick()

    def build_ui(self):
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

    def poll_loop(self):
        while True:
            try:
                policy = fetch_policy()
                time_policy = TimePolicy.from_policy(policy)
                self.latest_policy = policy, time_policy
                self.online = True
            except (OSError, ValueError):
                self.online = False
            time.sleep(POLL_SECONDS)

    def tick(self):
        now = time.monotonic()
        delta = now - self.last_tick
        self.last_tick = now
        latest = self.latest_policy
        if latest and latest[0].get("version") != self.policy.get("version"):
            self.policy, self.time_policy = latest
            self.warned.clear()
            self.warn_text = ""
        local = datetime.now(VIETNAM)
        today = local.date().isoformat()
        if today != self.day:
            self.day, self.used = today, 0.0
            midnight = local.replace(hour=0, minute=0, second=0, microsecond=0)
            delta = min(delta, (local - midnight).total_seconds())
            self.warned.clear()
            self.warn_text = ""
            self.over_since = None
            self.locked_once = False
        locked = is_locked()
        idle_limit = self.time_policy.idle_limit_seconds
        if not locked and delta < 5 and (idle_limit == 0 or idle_seconds() < idle_limit):
            self.used += delta
        minutes, remaining, reason = self.time_policy.evaluate(local, self.used)
        if reason == "outside_schedule":
            self.big.config(text="Ngoài lịch", fg=RED)
            self.message.config(text="Khung nửa giờ này chưa được phép dùng máy.")
            if not locked:
                lock_screen()
            self.locked_once = remaining == 0
            self.over_since = now if self.locked_once else None
        elif reason == "allowed":
            self.over_since = None
            self.locked_once = False
            self.show_remaining(remaining, minutes * 60)
        else:
            self.enforce(now, locked)
        self.show_footer(minutes)
        if now - self.last_save >= 5:
            save_state({"day": self.day, "used_seconds": self.used, "policy": self.policy})
            self.last_save = now
        self.root.after(1000, self.tick)

    def show_remaining(self, remaining, quota):
        color = ORANGE if remaining <= 60 else GREEN
        self.big.config(text=f"Còn {format_time(remaining)}", fg=color)
        for minutes in self.time_policy.warn_before_minutes:
            mark = minutes * 60
            if quota > mark and remaining <= mark and mark not in self.warned:
                self.warned.add(mark)
                self.warn_text = f"Còn {minutes} phút nữa là hết giờ hôm nay."
                self.alert()
        self.message.config(text=self.warn_text)

    def enforce(self, now, locked):
        grace = self.time_policy.grace_seconds
        self.big.config(text="Hết giờ", fg=RED)
        if locked:
            if self.locked_once:
                self.over_since = now
            self.message.config(text="Đã hết giờ dùng máy hôm nay.")
            return
        if self.over_since is None:
            self.over_since = now
            self.alert()
        timeout = RELOCK_SECONDS if self.locked_once else grace
        left = timeout - (now - self.over_since)
        if left > 0:
            if self.locked_once:
                self.message.config(
                    text=f"Hôm nay đã hết giờ. Máy sẽ khóa lại sau {int(left) + 1} giây."
                )
            else:
                self.message.config(
                    text=f"Hết giờ rồi. Máy sẽ khóa sau {int(left) + 1} giây, em lưu bài nhé."
                )
        else:
            self.locked_once = True
            lock_screen()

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
    root = tk.Tk()
    Agent(root)
    root.mainloop()


if __name__ == "__main__":
    main()
