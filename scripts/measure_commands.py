"""Đo độ trễ lệnh khẩn cho phụ lục M4: từ lúc phụ huynh bấm nút tới lúc máy trẻ xác nhận.

Chạy trên máy đang chạy server, sau khi bấm ít nhất 30 lệnh trên dashboard:
    python scripts/measure_commands.py
    python scripts/measure_commands.py --since "2026-12-29 14:00"

Script chỉ đọc database. Hai mốc created_at và acked_at đều do server ghi nên đồng hồ của máy
trẻ lệch cũng không ảnh hưởng. Lệnh đi đường dự phòng (heartbeat) vẫn được tính, không bỏ số xấu.
"""

import argparse
import sqlite3
import statistics
import sys
from contextlib import closing
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server.clock import VN_TZ, day_start_utc, to_naive_utc  # noqa: E402
from server.db import DB_URL  # noqa: E402

LABELS = {"lock_now": "Khóa ngay", "unlock": "Mở khóa", "add_minutes": "Cộng giờ"}
MIN_SAMPLES = 30  # đề yêu cầu cho mỗi phép đo
LIMIT_SEC = 5  # F4: lệnh khẩn trong vòng 5 giây

QUERY = """
SELECT d.id, d.name, c.type, c.created_at, c.acked_at
FROM commands c JOIN devices d ON d.id = c.device_id
WHERE c.type IN ('lock_now', 'unlock', 'add_minutes') AND c.created_at >= ?
ORDER BY c.id
"""


def read_commands(db_file, since):
    """Trả về {(id máy, tên máy): [(loại lệnh, số giây hoặc None nếu chưa xác nhận)]}."""
    uri = Path(db_file).resolve().as_uri() + "?mode=ro"
    devices = {}
    with closing(sqlite3.connect(uri, uri=True)) as db:
        for device_id, name, kind, created, acked in db.execute(QUERY, (since.isoformat(" "),)):
            delay = None
            if acked:
                delay = datetime.fromisoformat(acked) - datetime.fromisoformat(created)
                delay = delay.total_seconds()
            devices.setdefault((device_id, name), []).append((kind, delay))
    return devices


def percentile_95(values):
    if len(values) == 1:
        return values[0]
    return statistics.quantiles(values, n=20, method="inclusive")[-1]


def table_row(label, delays):
    numbers = (min(delays), statistics.median(delays), percentile_95(delays), max(delays))
    cells = [f"{n:.2f}".replace(".", ",") for n in numbers]
    in_time = sum(d <= LIMIT_SEC for d in delays)
    return f"| {label} | {len(delays)} | {' | '.join(cells)} | {in_time}/{len(delays)} |"


def report(name, commands):
    delays = [d for _, d in commands if d is not None]
    lines = [f"Máy: {name}"]
    if delays:
        lines += [
            f"| Lệnh | Số lần | Nhỏ nhất (giây) | Trung vị | p95 | Lớn nhất | Trong {LIMIT_SEC} giây |",
            "| :--- | :-: | :-: | :-: | :-: | :-: | :-: |",
        ]
        for kind, label in LABELS.items():
            if group := [d for k, d in commands if k == kind and d is not None]:
                lines.append(table_row(label, group))
        lines.append(table_row("**Tất cả**", delays))
    if missing := len(commands) - len(delays):
        lines.append(f"Chưa được máy trẻ xác nhận, không tính vào bảng: {missing} lệnh.")
    if len(delays) < MIN_SAMPLES:
        lines.append(f"Mới có {len(delays)} mẫu, M4 cần ít nhất {MIN_SAMPLES}.")
    return "\n".join(lines)


def vietnam_time(text):
    return to_naive_utc(datetime.fromisoformat(text).replace(tzinfo=VN_TZ))


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Đo độ trễ lệnh khẩn cho phụ lục M4")
    parser.add_argument(
        "--since",
        type=vietnam_time,
        default=day_start_utc(datetime.now(VN_TZ).date()),
        metavar='"2026-12-29 14:00"',
        help="chỉ tính lệnh từ giờ này (giờ Việt Nam), mặc định từ 0 giờ hôm nay",
    )
    parser.add_argument("--db", default=DB_URL.removeprefix("sqlite:///"), help="tệp database")
    args = parser.parse_args(argv)

    if not Path(args.db).is_file():
        print(f"Không thấy database: {args.db}")
        return 1
    devices = read_commands(args.db, args.since)
    if not devices:
        print("Chưa có lệnh khẩn nào trong khoảng thời gian này.")
        return 1
    print("\n\n".join(report(name, commands) for (_, name), commands in devices.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
