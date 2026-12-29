from server import audit_view, child_view, reports, sample_data
from server.models import AuditLog, ChildViewToken, Event, utcnow
from tests.conftest import assert_private, bearer, text_of
from tests.test_events import event, send
from tests.test_heartbeat import beat
from tests.test_rules import post_rules


def test_report_numbers(client, db, child, device):
    send(
        client,
        device,
        event("app_stop", subject="a.exe", duration_sec=600),
        event("app_stop", subject="a.exe", duration_sec=300),
        event("app_stop", subject="b.exe", duration_sec=1200),
        event("domain_query", subject="example.com"),
        *(event("blocked_domain", subject="x.example.net") for _ in range(3)),
        event("clock_changed", value=-10800),
    )
    beat(client, device, used_sec_today=2700)
    beat(client, device, used_sec_today=3000)
    for key in ("today", "7d", "8w"):
        report = reports.build(db, child.id, key)
        assert [(a["name"], a["value"]) for a in report["top_apps"]] == [
            ("b.exe", 1200),
            ("a.exe", 900),
        ]
        assert report["blocked_domains"] == [{"name": "example.net", "value": 3, "percent": 100}]
        assert report["today"]["used"] == 3000
    assert reports.build(db, child.id, "7d")["columns"][-1]["seconds"] == 3000
    assert reports.build(db, child.id, "8w")["columns"][-1]["seconds"] == 3000
    assert "lùi 180 phút" in text_of(client.get(f"/children/{child.id}/report"))


def test_top_apps_skip_windows_background_programs(client, db, child, device):
    """Trẻ dùng 12 ứng dụng, chương trình nền chạy lâu hơn: vẫn phải đủ 10 ứng dụng của trẻ."""
    used = [event("app_stop", subject=f"app{i:02}.exe", duration_sec=60 * i) for i in range(1, 13)]
    send(client, device, *used, event("blocked_app", subject="OneDrive.exe"))
    db.add_all(
        Event(
            ts=utcnow(),
            device_id=device["device_id"],
            child_id=child.id,
            type="app_stop",
            subject=name,
            duration_sec=9000,
        )
        for app in reports.BACKGROUND_APPS
        for name in (app, app.upper())
    )
    db.commit()
    for key in reports.RANGES:
        report = reports.build(db, child.id, key)
        assert [a["name"] for a in report["top_apps"]] == [
            f"app{i:02}.exe" for i in range(12, 2, -1)
        ]
        assert report["top_apps"][0]["percent"] == 100
        assert [a["name"] for a in report["blocked_apps"]] == ["onedrive.exe"]
    for page in ("report", "preview"):
        text = text_of(client.get(f"/children/{child.id}/{page}")).lower()
        assert "app12.exe" in text and "msedgewebview2.exe" not in text
    assert db.query(Event).filter_by(type="app_stop").count() == 12 + 2 * len(
        reports.BACKGROUND_APPS
    )


def test_child_opens_same_report_with_one_time_code(client, db, child, device):
    send(client, device, event("app_stop", subject="scratch.exe", duration_sec=600))
    body = client.post("/api/v1/child-view", headers=bearer(device)).json()
    client.cookies.clear()
    r = client.get(body["path"], follow_redirects=False)
    assert (r.status_code, r.headers["location"]) == (303, "/child")
    cookie = r.headers["set-cookie"]
    assert "HttpOnly" in cookie and "Path=/child" in cookie and "Secure" in cookie
    assert "scratch.exe" in text_of(client.get("/child"))
    log = text_of(client.get("/child/audit"))
    assert "Tạo luật đầu tiên" in log
    assert "a@example.test" not in log and "IP" not in log
    assert client.get("/", follow_redirects=False).headers["location"] == "/login"
    client.cookies.clear()
    assert client.get(body["path"], follow_redirects=False).status_code == 400
    assert client.get("/child").status_code == 401


def test_child_page_reminds_to_rest_eyes(client, child, device):
    preview = f"/children/{child.id}/preview"
    beat(client, device, used_sec_today=20 * 60 - 1)
    page = text_of(client.get(preview))
    assert "nhìn ra xa khoảng 6 mét" in page and "mắt cần được nghỉ" not in page
    beat(client, device, used_sec_today=65 * 60)
    assert "mắt cần được nghỉ ít nhất 3 lần" in text_of(client.get(preview))
    assert "Cho mắt nghỉ" not in text_of(client.get(f"/children/{child.id}/report"))


def test_child_session_expires(client, db, child, device):
    code = client.post("/api/v1/child-view", headers=bearer(device)).json()["path"]
    client.get(code)
    for row in db.query(ChildViewToken):
        row.expires_at -= child_view.SESSION_TTL
    db.commit()
    assert client.get("/child").status_code == 401


def test_audit_page_explains_changes(client, db, child):
    post_rules(client, child, quota_weekday_min="45", day0=["16"], blocked_domains="example.com")
    page = text_of(client.get(f"/children/{child.id}/audit"))
    assert "Hạn mức ngày thường: 90 → 45 phút" in page
    assert "Lịch Thứ Hai: 08:00–21:00 → 08:00–08:30" in page
    assert "Trang web bị chặn: thêm example.com" in page
    assert "a@example.test" in page


def test_audit_is_paginated(client, db, child):
    db.add_all(AuditLog(child_id=child.id, action="command.lock_now") for _ in range(45))
    db.commit()
    assert len(audit_view.page(db, child.id, 1)["entries"]) == 20
    assert audit_view.page(db, child.id, 99)["number"] == 3
    assert "Trang 2/3" in text_of(client.get(f"/children/{child.id}/audit?page=2"))


def test_sample_data_fills_every_report(client, db, child):
    sample_data.add_sample(db, child)
    for key in reports.RANGES:
        text_of(client.get(f"/children/{child.id}/report?range={key}"))
        text_of(client.get(f"/children/{child.id}/preview?range={key}"))
    report = reports.build(db, child.id, "8w")
    assert all(c["seconds"] for c in report["columns"])
    assert report["top_apps"] and report["top_domains"] and report["blocked_apps"]


def test_report_pages_are_private(client, child):
    assert_private(
        client, reads=[f"/children/{child.id}/{p}" for p in ("report", "audit", "preview")]
    )
