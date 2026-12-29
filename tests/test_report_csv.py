import codecs
import csv
import io
from datetime import timedelta

from server import reports
from server.clock import vn_day
from server.models import utcnow
from tests.conftest import assert_private, text_of
from tests.test_events import event, send
from tests.test_heartbeat import beat


def download(client, child):
    r = client.get(f"/children/{child.id}/report.csv")
    assert r.status_code == 200, r.text
    text = io.StringIO(r.content.decode("utf-16"), newline="")
    return r, list(csv.reader(text, delimiter="\t"))


def test_csv_matches_the_report_page(client, db, child, device):
    send(
        client,
        device,
        event("app_stop", subject="scratch.exe", duration_sec=1500),
        event("domain_query", subject="example.com"),
        *(event("blocked_domain", subject="x.example.net") for _ in range(3)),
        event("clock_changed", value=-10800),
    )
    beat(client, device, used_sec_today=2700)
    r, rows = download(client, child)
    today = vn_day(utcnow())
    assert r.headers["content-type"] == "text/csv; charset=utf-16"
    assert r.headers["content-disposition"] == (
        f'attachment; filename="bao-cao-tuan-{child.id}-{today}.csv"'
    )
    assert r.content.startswith(codecs.BOM_UTF16)
    assert rows[0] == ["Mục", "Tên", "Giá trị", "Đơn vị"]
    assert ["Con", child.name, "", ""] in rows
    start = today - timedelta(days=6)
    assert ["Kỳ báo cáo", f"{start:%d/%m/%Y} đến {today:%d/%m/%Y}", "", ""] in rows
    days = [row for row in rows if row[0] == "Thời gian dùng máy"]
    columns = reports.build(db, child.id, "7d")["columns"]
    assert [row[1] for row in days] == [c["title"] for c in columns] + ["Tổng 7 ngày"]
    assert days[-2][2:] == days[-1][2:] == ["45", "phút"]
    assert ["Ứng dụng dùng nhiều nhất", "scratch.exe", "25", "phút"] in rows
    assert ["Trang web mở nhiều nhất", "example.com", "1", "lần"] in rows
    assert ["Trang web bị chặn nhiều nhất", "example.net", "3", "lần"] in rows
    assert ["Tổng số lần", "Trang web bị chặn", "3", "lần"] in rows
    assert any(row[0] == "Cảnh báo từ máy" and "lùi 180 phút" in row[1] for row in rows)
    assert all(len(row) == 4 for row in rows)


def test_names_from_the_device_cannot_become_excel_formulas(client, child, device):
    child_made = ["=1+1.exe", "+cmd.exe", "-2.exe", "@sum.exe"]
    send(client, device, *(event("app_stop", subject=n, duration_sec=60) for n in child_made))
    _, rows = download(client, child)
    names = {row[1] for row in rows if row[0] == "Ứng dụng dùng nhiều nhất"}
    assert names == {"'" + name for name in child_made}


def test_csv_skips_windows_background_programs(client, child, device):
    names = ("MSEdgeWebView2.exe", "Widgets.exe", "msedge.exe")
    send(client, device, *(event("app_stop", subject=n, duration_sec=600) for n in names))
    _, rows = download(client, child)
    apps = [row[1] for row in rows if row[0] == "Ứng dụng dùng nhiều nhất"]
    assert apps == ["msedge.exe"]


def test_empty_week_still_downloads(client, child):
    _, rows = download(client, child)
    assert ["Thời gian dùng máy", "Tổng 7 ngày", "0", "phút"] in rows


def test_report_page_links_to_csv_and_only_the_parent_can_download(client, child):
    path = f"/children/{child.id}/report.csv"
    assert path in text_of(client.get(f"/children/{child.id}/report"))
    assert path not in text_of(client.get(f"/children/{child.id}/preview"))
    assert_private(client, reads=[path])
