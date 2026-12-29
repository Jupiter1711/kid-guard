"""Đổi audit_log thành câu dễ đọc. Phụ huynh và trẻ xem cùng nội dung (NT5)."""

import json

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from server.models import AuditLog, Parent
from server.policy_form import CATEGORIES, DAYS, day_ranges

PAGE_SIZE = 20

TITLES = {
    "policy.update": "Đổi luật",
    "command.lock_now": "Khóa máy ngay",
    "command.unlock": "Mở khóa máy",
    "command.add_minutes": "Cho thêm giờ",
    "command.suspend": "Tạm dừng toàn bộ kiểm soát",
    "command.resume": "Tiếp tục kiểm soát",
    "request.approve": "Đồng ý yêu cầu của con",
    "request.reject": "Từ chối yêu cầu của con",
    "chore.create": "Giao việc có thưởng",
    "chore.done": "Con làm xong việc được giao",
    "chore.delete": "Bỏ việc có thưởng",
    "pairing_code.create": "Tạo mã ghép máy",
    "device.enroll": "Ghép máy mới",
    "device.revoke": "Gỡ máy",
    "device.uninstall": "Gỡ OpenGuard khỏi máy của con bằng mật khẩu phụ huynh",
    "data.wipe": "Xóa toàn bộ dữ liệu hoạt động của con",
}
TIME_FIELDS = {
    "quota_weekday_min": ("Hạn mức ngày thường", "phút"),
    "quota_weekend_min": ("Hạn mức cuối tuần", "phút"),
    "grace_sec": ("Thời gian lưu bài trước khi khóa", "giây"),
    "idle_limit_sec": ("Ngừng đếm khi không thao tác", "giây"),
}


def _list_change(label: str, old: list[str], new: list[str]) -> list[str]:
    lines = []
    added = [x for x in new if x not in old]
    removed = [x for x in old if x not in new]
    if added:
        lines.append(f"{label}: thêm {', '.join(added)}")
    if removed:
        lines.append(f"{label}: bỏ {', '.join(removed)}")
    return lines


def _app_names(body: dict, action: str) -> list[str]:
    return [
        rule["label"] if rule["label"] == rule["name"] else f"{rule['label']} ({rule['name']})"
        for rule in body["apps"]["rules"]
        if rule.get("action", "block") == action
    ]


def _groups(body: dict) -> dict[str, str]:
    return {
        g["name"]: ("không giới hạn" if g["minutes"] is None else f"{g['minutes']} phút mỗi ngày")
        + f" ({', '.join(g['apps'])})"
        for g in body["apps"].get("groups", [])
    }


def policy_changes(old: dict | None, new: dict) -> list[str]:
    if old is None:
        return ["Tạo luật đầu tiên"]
    lines = []
    for field, (label, unit) in TIME_FIELDS.items():
        before, after = old["time"][field], new["time"][field]
        if before != after:
            lines.append(f"{label}: {before} → {after} {unit}")
    for day, before, after in zip(
        DAYS, old["time"]["schedule"], new["time"]["schedule"], strict=True
    ):
        if before != after:
            lines.append(f"Lịch {day}: {day_ranges(before)} → {day_ranges(after)}")
    for action, label in (("block", "Ứng dụng bị chặn"), ("allow", "Ứng dụng được phép")):
        lines += _list_change(label, _app_names(old, action), _app_names(new, action))
    old_groups, new_groups = _groups(old), _groups(new)
    for name in {**old_groups, **new_groups}:
        before, after = old_groups.get(name, "chưa có"), new_groups.get(name, "đã bỏ")
        if before != after:
            lines.append(f"Nhóm ứng dụng {name}: {before} → {after}")
    old_web, new_web = old["web"], new["web"]
    lines += _list_change(
        "Nhóm trang web bị chặn",
        [CATEGORIES.get(c, c) for c in old_web["blocked_categories"]],
        [CATEGORIES.get(c, c) for c in new_web["blocked_categories"]],
    )
    lines += _list_change(
        "Trang web bị chặn", old_web["blocked_domains"], new_web["blocked_domains"]
    )
    lines += _list_change(
        "Trang web luôn cho phép", old_web["allowed_domains"], new_web["allowed_domains"]
    )
    if old_web["safesearch"] != new_web["safesearch"]:
        lines.append(f"Tìm kiếm an toàn: {'bật' if new_web['safesearch'] else 'tắt'}")
    return lines or ["Cập nhật chi tiết khác"]


def _details(row: AuditLog) -> list[str]:
    if row.action == "command.suspend":
        return [f"Trong {row.new_value.rpartition('=')[2]} phút"]
    if row.action == "policy.update":
        old = json.loads(row.old_value) if row.old_value else None
        return policy_changes(old, json.loads(row.new_value))
    _, found, minutes = (row.new_value or "").partition("value=")
    verb = "Thưởng" if row.action.startswith("chore.") else "Thêm"
    return [f"{verb} {minutes} phút"] if found and minutes.isdigit() else []


def page(db: Session, child_id: int, number: int) -> dict:
    total = db.scalar(select(func.count()).where(AuditLog.child_id == child_id))
    pages = max(1, -(-total // PAGE_SIZE))
    number = min(max(1, number), pages)
    rows = db.execute(
        select(AuditLog, Parent.email)
        .outerjoin(Parent, Parent.id == AuditLog.parent_id)
        .where(AuditLog.child_id == child_id)
        .order_by(AuditLog.id.desc())
        .limit(PAGE_SIZE)
        .offset((number - 1) * PAGE_SIZE)
    )
    entries = [
        {
            "ts": row.ts,
            "title": TITLES.get(row.action, row.action),
            "details": _details(row),
            "by_parent": row.parent_id is not None,
            "email": email,
            "ip": row.ip,
        }
        for row, email in rows
    ]
    return {"entries": entries, "number": number, "pages": pages}
