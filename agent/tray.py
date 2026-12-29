"""Run in the child's interactive desktop."""

import http.client
import json
import os
import queue
import threading
import tkinter as tk
from contextlib import suppress
from tkinter import messagebox, simpledialog
from uuid import uuid4

import pystray
from ipc import PORT, TOKEN_PATH, report_url
from PIL import Image, ImageDraw


def status(path="/status", body=None, *, timeout=2):
    connection = http.client.HTTPConnection("127.0.0.1", PORT, timeout=timeout)
    try:
        connection.request(
            "GET" if body is None else "POST",
            path,
            None if body is None else json.dumps(body).encode(),
            headers={"Authorization": "Bearer " + TOKEN_PATH.read_text(encoding="ascii")},
        )
        response = connection.getresponse()
        if response.status != 200:
            raise OSError(response.status)
        return json.loads(response.read(262144))
    finally:
        connection.close()


def open_report(icon):
    try:
        data = status("/child-view", {}, timeout=12)
        url = report_url(data.get("server"), data.get("path"))
        os.startfile(url)  # noqa: S606 - validated HTTP(S) URL in the child's session
    except (OSError, ValueError, http.client.HTTPException):
        icon.notify(
            "Chưa mở được báo cáo. Em có thể xem mục “Hôm nay em đã dùng gì?” và thử lại sau.",
            "OpenGuard Kids",
        )


def dialog(kind):
    try:
        if kind == "today":
            today = status("/today")
            minutes, seconds = divmod(today.get("used_seconds", 0), 60)
            rows = [
                f"Đã dùng {minutes} phút {seconds} giây",
                today.get("title", "Đang tải"),
            ]
            for group in today.get("groups", ()):
                limit = group["limit_minutes"]
                rows.append(
                    f"Nhóm {group['name']}: {group['used_seconds'] // 60} phút, "
                    + ("không giới hạn" if limit is None else f"được dùng {limit} phút")
                )
            rows += ["", "Các lần bị chặn"]
            rows.extend(f"{label} · {count} lần" for label, count in today["blocks"].items())
            if not today["blocks"]:
                rows.append("Chưa có lần chặn nào được ghi nhận.")
            messagebox.showinfo("Hôm nay em đã dùng gì?", "\n".join(rows))
            return
        if kind == "privacy":
            current = status()
            text = "Máy tính giờ sử dụng để áp dụng lịch và lưu số lần bị chặn trên máy. Máy kiểm tra tên và mã băm ứng dụng để áp dụng luật. "
            if current.get("paired"):
                text += "Máy ghi tên tệp ứng dụng, thời gian mở và tên trang web em vào khi em dùng máy. Khi có mạng, máy gửi thông tin này, giờ đã dùng, trạng thái phiên, phiên bản luật, giờ máy, sự kiện khóa và đổi giờ, cùng yêu cầu em gửi cho phụ huynh."
            else:
                text += "Máy chưa ghép hoặc đã bị gỡ. Yêu cầu chưa được gửi."
            if not current.get("collecting"):
                text += " Đang tạm dừng ghi hoạt động. Luật vẫn áp dụng."
            messagebox.showinfo("Ứng dụng này ghi nhận gì về em?", text)
            return
        if kind == "responses":
            labels = {"pending": "Đang chờ", "approved": "Đồng ý", "rejected": "Từ chối"}
            rows = [
                f"{item['reason']} — {labels[item['state']]} {item['message']}"
                for item in status("/requests")
            ]
            messagebox.showinfo("Phản hồi", "\n".join(rows) or "Chưa có yêu cầu.")
            return
        minutes = None
        if kind == "extra_time":
            minutes = simpledialog.askinteger(
                "Xin thêm giờ", "Em cần thêm bao nhiêu phút?", minvalue=1, maxvalue=240
            )
            if minutes is None:
                return
        prompt = (
            "Vì sao em cần thêm giờ?"
            if minutes
            else "Tên ứng dụng hoặc tên miền bị chặn nhầm và lý do?"
        )
        reason = simpledialog.askstring("Gửi phụ huynh", prompt + " (tối đa 300 ký tự)")
        if not reason:
            return
        status(
            "/requests", {"kind": kind, "id": str(uuid4()), "minutes": minutes, "reason": reason}
        )
        messagebox.showinfo("OpenGuard Kids", "Đã lưu yêu cầu để gửi khi kết nối được với máy chủ.")
    except (OSError, ValueError, http.client.HTTPException):
        messagebox.showerror(
            "OpenGuard Kids", "Chưa thực hiện được. Kiểm tra kết nối, độ dài lý do và hàng đợi."
        )


def main():
    root = tk.Tk()
    root.withdraw()
    asked = queue.Queue(maxsize=1)

    def ask(kind):
        def choose():
            with suppress(queue.Full):
                asked.put_nowait(kind)

        return choose

    image = Image.new("RGBA", (64, 64))
    draw = ImageDraw.Draw(image)
    draw.ellipse((2, 2, 62, 62), fill="#21674e")
    draw.line([(32, 12), (32, 32), (46, 40)], fill="white", width=5)
    icon = pystray.Icon("OpenGuardKids", image, "OpenGuard Kids")
    icon.menu = pystray.Menu(
        pystray.MenuItem("Hôm nay em đã dùng gì?", ask("today")),
        pystray.MenuItem(
            "Xem báo cáo của em",
            lambda: threading.Thread(target=open_report, args=(icon,), daemon=True).start(),
        ),
        pystray.MenuItem("Ứng dụng này ghi nhận gì về em?", ask("privacy")),
        pystray.MenuItem("Xin thêm giờ", ask("extra_time")),
        pystray.MenuItem("Báo chặn nhầm", ask("false_block")),
        pystray.MenuItem("Phản hồi", ask("responses")),
    )
    stopped = threading.Event()

    def update():
        previous = ""
        announced = False
        while not stopped.is_set():
            startup = ""
            try:
                data = status()
                title = data.get("title", "Đang kết nối")
                if data.get("collecting") is False:
                    title += " · Tạm dừng ghi hoạt động"
                if data.get("online") is False:
                    title += " · Ngoại tuyến"
                if data.get("offline_warning"):
                    title = "Mất kết nối 7 ngày · " + title
                notice = data.get("notice", "")
                if not announced and "collecting" in data:
                    startup = "OpenGuard Kids đang chạy. "
                    startup += (
                        "Máy tính thời gian sử dụng. Bấm chuột phải vào khay để xem chi tiết."
                        if data["collecting"]
                        else "Máy đang tạm dừng ghi hoạt động. Luật vẫn áp dụng."
                    )
            except (OSError, ValueError, http.client.HTTPException):
                title, notice = "Mất kết nối service", ""
            icon.title = ("OpenGuard Kids · " + title)[:100]
            if startup or (notice and notice != previous):
                message = "\n".join(filter(None, (startup, notice)))
                try:
                    icon.notify(message[:255], "OpenGuard Kids")
                except (OSError, ValueError):
                    stopped.wait(2)
                    continue
                announced = True
            previous = notice
            stopped.wait(2)

    def setup(icon):
        icon.visible = True
        threading.Thread(target=update, daemon=True).start()

    tray = threading.Thread(target=lambda: icon.run(setup), daemon=True)

    def show_next():
        # A Tk dialog opened inside a pystray menu action ignores the mouse and keyboard
        # on Windows 11, so open dialogs from Tk's own loop.
        if not tray.is_alive():
            root.destroy()
            return
        try:
            with suppress(queue.Empty):
                dialog(asked.get_nowait())
        finally:
            root.after(100, show_next)

    try:
        tray.start()
        root.after(100, show_next)
        root.mainloop()
    finally:
        stopped.set()


if __name__ == "__main__":
    main()
