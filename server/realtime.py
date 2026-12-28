"""Kết nối WebSocket đang mở của từng thiết bị (docs/API.md mục 4d).

Các route ghi chạy trong thread riêng nên chỉ báo cho vòng lặp của kết nối biết là có việc.
Nội dung gửi đi luôn đọc lại từ database, vì vậy mất kết nối cũng không mất lệnh.
Danh sách nằm trong bộ nhớ: server phải chạy đúng 1 tiến trình.
"""

import asyncio
import threading
from dataclasses import dataclass, field

CLOSE_AUTH = 4401
CLOSE_REPLACED = 4409


@dataclass(frozen=True)
class Close:
    code: int
    reason: str


@dataclass(eq=False)
class Connection:
    device_id: str
    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue = field(default_factory=asyncio.Queue)

    def post(self, item: Close | None) -> None:
        try:
            self.loop.call_soon_threadsafe(self.queue.put_nowait, item)
        except RuntimeError:
            hub.disconnect(self)


class Hub:
    def __init__(self):
        self._connections: dict[str, Connection] = {}
        self._lock = threading.Lock()

    def connect(self, device_id: str) -> Connection:
        connection = Connection(device_id, asyncio.get_running_loop())
        with self._lock:
            old = self._connections.get(device_id)
            self._connections[device_id] = connection
        if old is not None:
            old.post(Close(CLOSE_REPLACED, "replaced"))
        return connection

    def disconnect(self, connection: Connection) -> None:
        with self._lock:
            if self._connections.get(connection.device_id) is connection:
                del self._connections[connection.device_id]

    def is_connected(self, device_id: str) -> bool:
        with self._lock:
            return device_id in self._connections

    def _post(self, device_id: str, item: Close | None) -> None:
        with self._lock:
            connection = self._connections.get(device_id)
        if connection is not None:
            connection.post(item)

    def notify(self, *device_ids: str) -> None:
        for device_id in device_ids:
            self._post(device_id, None)

    def kick(self, device_id: str, reason: str) -> None:
        self._post(device_id, Close(CLOSE_AUTH, reason))


hub = Hub()
