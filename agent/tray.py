"""Run in the child's interactive desktop."""

import http.client
import json
import threading

import pystray
from ipc import PORT, TOKEN_PATH
from PIL import Image, ImageDraw


def status():
    connection = http.client.HTTPConnection("127.0.0.1", PORT, timeout=2)
    try:
        connection.request(
            "GET",
            "/status",
            headers={"Authorization": "Bearer " + TOKEN_PATH.read_text(encoding="ascii")},
        )
        response = connection.getresponse()
        if response.status != 200:
            raise OSError(response.status)
        return json.loads(response.read(65536))
    finally:
        connection.close()


def main():
    image = Image.new("RGBA", (64, 64))
    draw = ImageDraw.Draw(image)
    draw.ellipse((2, 2, 62, 62), fill="#21674e")
    draw.line([(32, 12), (32, 32), (46, 40)], fill="white", width=5)
    icon = pystray.Icon("OpenGuardKids", image, "OpenGuard Kids")
    stopped = threading.Event()

    def update():
        previous = ""
        while not stopped.is_set():
            try:
                data = status()
                title = data.get("title", "Đang kết nối")
                if data.get("online") is False:
                    title += " · Ngoại tuyến"
                notice = data.get("notice", "")
            except (OSError, ValueError, http.client.HTTPException):
                title, notice = "Mất kết nối service", ""
            icon.title = ("OpenGuard Kids · " + title)[:100]
            if notice and notice != previous:
                icon.notify(notice, "OpenGuard Kids")
            previous = notice
            stopped.wait(2)

    def setup(icon):
        icon.visible = True
        threading.Thread(target=update, daemon=True).start()

    try:
        icon.run(setup)
    finally:
        stopped.set()


if __name__ == "__main__":
    main()
