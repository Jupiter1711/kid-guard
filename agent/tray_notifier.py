"""Trình hiển thị thông báo khay màn hình cho trẻ khi DNS Proxy chặn tên miền (D2 / NT4).

Chạy trong phiên người dùng của trẻ (`be`), đọc sự kiện chặn đã rút gọn tên miền cấp hai (NT2)
qua kênh HTTP Loopback IPC (`http://127.0.0.2:80/__ogk__/blocked-events`) của DNS Proxy Service
và bật hộp thông báo góc phải dưới màn hình giải thích rõ lý do chặn.
"""

import json
import os
import tkinter as tk
import urllib.request
from collections.abc import Callable

DEFAULT_IPC_BASE = (
    f"http://{os.environ.get('OGK_SINKHOLE', '127.0.0.2')}:"
    f"{os.environ.get('OGK_BLOCK_PAGE_PORT', '80')}"
)
POLL_INTERVAL_MS = 2000
TOAST_DURATION_MS = 6000


def fetch_blocked_events(
    after_seq: int = 0,
    *,
    ipc_base: str = DEFAULT_IPC_BASE,
    local_token: str | None = None,
) -> tuple[list[dict[str, object]], int]:
    """Lấy danh sách sự kiện chặn mới có seq > after_seq từ DNS Proxy qua Loopback."""
    if not ipc_base.startswith(("http://127.", "http://[::1]", "http://localhost")):
        raise ValueError("IPC endpoint must use local loopback address")
    url = f"{ipc_base.rstrip('/')}/__ogk__/blocked-events?after={max(0, int(after_seq))}"
    req = urllib.request.Request(url)  # noqa: S310
    token = os.environ.get("OGK_LOCAL_TOKEN", "") if local_token is None else local_token
    if token:
        req.add_header("X-OGK-Local-Token", token)
    with urllib.request.urlopen(req, timeout=2) as resp:  # noqa: S310
        data = json.loads(resp.read().decode("utf-8"))
    events = data.get("events")
    latest = int(data.get("latest_seq", after_seq))
    if not isinstance(events, list):
        return [], latest
    return events, latest


class BlockEventPoller:
    """Bộ theo dõi trạng thái con trỏ sự kiện `last_seq` để không hiển thị trùng thông báo."""

    def __init__(
        self,
        on_event: Callable[[dict[str, object]], None],
        *,
        ipc_base: str = DEFAULT_IPC_BASE,
        local_token: str | None = None,
    ) -> None:
        self.on_event = on_event
        self.ipc_base = ipc_base
        self.local_token = local_token
        self.last_seq: int = 0
        self._initialized: bool = False

    def poll_once(self, *, skip_history_on_first_poll: bool = False) -> int:
        try:
            events, latest = fetch_blocked_events(
                self.last_seq,
                ipc_base=self.ipc_base,
                local_token=self.local_token,
            )
        except (OSError, ValueError):
            return 0

        if not self._initialized:
            self._initialized = True
            if skip_history_on_first_poll:
                self.last_seq = latest
                return 0

        delivered = 0
        for event in events:
            seq = int(event.get("seq", 0))  # type: ignore[arg-type]
            if seq > self.last_seq:
                self.last_seq = seq
                self.on_event(event)
                delivered += 1
        if latest > self.last_seq:
            self.last_seq = latest
        return delivered


class TrayBlockNotifier:
    """Hiển thị popup góc phải dưới màn hình của trẻ (gắn vào Tk root của Tray UI hoặc chạy độc lập)."""

    def __init__(self, root: tk.Misc, *, ipc_base: str = DEFAULT_IPC_BASE) -> None:
        self.root = root
        self._active_toast: tk.Toplevel | None = None
        self.poller = BlockEventPoller(self.show_toast, ipc_base=ipc_base)
        self._first_poll = True

    def start(self) -> None:
        self._tick()

    def _tick(self) -> None:
        self.poller.poll_once(skip_history_on_first_poll=self._first_poll)
        self._first_poll = False
        self.root.after(POLL_INTERVAL_MS, self._tick)

    def show_toast(self, event: dict[str, object]) -> None:
        if self._active_toast is not None:
            try:
                self._active_toast.destroy()
            except tk.TclError:
                pass
            self._active_toast = None

        domain = str(event.get("domain", "trang web"))
        reason_vi = str(event.get("reason_vi", "Bố mẹ đã đặt luật tạm chặn trang này"))

        toast = tk.Toplevel(self.root)
        toast.title("OpenGuard Kids")
        toast.attributes("-topmost", True)
        toast.resizable(False, False)
        toast.configure(bg="#fff8f6", highlightthickness=1, highlightbackground="#b3261e")

        frame = tk.Frame(toast, bg="#fff8f6", padx=14, pady=10)
        frame.pack()
        tk.Label(
            frame,
            text=f"Trang {domain} đang tạm chặn",
            font=("Segoe UI", 10, "bold"),
            fg="#b3261e",
            bg="#fff8f6",
        ).pack(anchor="w")
        tk.Label(
            frame,
            text=reason_vi,
            font=("Segoe UI", 9),
            fg="#222",
            bg="#fff8f6",
            wraplength=300,
            justify="left",
        ).pack(anchor="w", pady=(3, 0))
        tk.Label(
            frame,
            text="Nếu em nghĩ trang này bị chặn nhầm, hãy nói với bố mẹ nhé.",
            font=("Segoe UI", 8),
            fg="#555",
            bg="#fff8f6",
            wraplength=300,
            justify="left",
        ).pack(anchor="w", pady=(4, 0))

        toast.update_idletasks()
        width = toast.winfo_reqwidth()
        height = toast.winfo_reqheight()
        x = max(10, toast.winfo_screenwidth() - width - 20)
        y = max(10, toast.winfo_screenheight() - height - 60)
        toast.geometry(f"+{x}+{y}")
        self._active_toast = toast
        toast.after(TOAST_DURATION_MS, toast.destroy)


def main() -> None:
    root = tk.Tk()
    root.withdraw()
    TrayBlockNotifier(root).start()
    root.mainloop()


if __name__ == "__main__":
    main()
