"""Xuất báo cáo tuần ra CSV (F3). Lấy từ reports.build nên luôn khớp với trang báo cáo.

Phân cách bằng Tab và mã hóa UTF-16: Excel chọn dấu , hay ; theo cài đặt của từng máy, nên tệp
dùng dấu phẩy có máy mở ra bị dồn vào một cột.
"""

import csv
import io
from datetime import date, timedelta

from server.clock import to_vn

HEADER = ("Mục", "Tên", "Giá trị", "Đơn vị")
FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def safe_text(value: str) -> str:
    """Tên ứng dụng, tên máy do máy của trẻ gửi lên. Thêm dấu ' để Excel không chạy như công thức."""
    return "'" + value if value.startswith(FORMULA_START) else value


def _minutes(seconds: int) -> int:
    return round(seconds / 60)


def _rows(child_name: str, report: dict, today: date):
    yield "Con", child_name, "", ""
    yield "Kỳ báo cáo", f"{today - timedelta(days=6):%d/%m/%Y} đến {today:%d/%m/%Y}", "", ""
    for day in report["columns"]:
        yield "Thời gian dùng máy", day["title"], _minutes(day["seconds"]), "phút"
    yield "Thời gian dùng máy", "Tổng 7 ngày", _minutes(report["total"]), "phút"
    for app in report["top_apps"]:
        yield "Ứng dụng dùng nhiều nhất", app["name"], _minutes(app["value"]), "phút"
    for title, key in (
        ("Trang web mở nhiều nhất", "top_domains"),
        ("Ứng dụng bị chặn nhiều nhất", "blocked_apps"),
        ("Trang web bị chặn nhiều nhất", "blocked_domains"),
    ):
        for item in report[key]:
            yield title, item["name"], item["value"], "lần"
    yield "Tổng số lần", "Ứng dụng bị chặn", report["blocked_app_count"], "lần"
    yield "Tổng số lần", "Trang web bị chặn", report["blocked_domain_count"], "lần"
    yield "Tổng số lần", "Máy tự khóa", report["locked_count"], "lần"
    for name, state in (
        ("Đồng ý", "approved"),
        ("Từ chối", "rejected"),
        ("Đang chờ", "pending"),
    ):
        yield "Yêu cầu của con", name, report["requests"].get(state, 0), "yêu cầu"
    for alert in report["security"]:
        when = f"{to_vn(alert['ts']):%H:%M %d/%m/%Y}"
        yield "Cảnh báo từ máy", f"{alert['text']} ({alert['device']})", when, ""


def weekly(child_name: str, report: dict, today: date) -> bytes:
    """report là kết quả reports.build(..., "7d")."""
    out = io.StringIO(newline="")
    writer = csv.writer(out, delimiter="\t")
    writer.writerow(HEADER)
    for group, name, value, unit in _rows(child_name, report, today):
        writer.writerow((group, safe_text(name), value, unit))
    return out.getvalue().encode("utf-16")
