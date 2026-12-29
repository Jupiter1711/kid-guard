"""Đổi qua lại giữa form cấu hình trên dashboard và phần thân policy (docs/API.md mục 1)."""

import copy
import re
from urllib.parse import urlsplit

from starlette.datastructures import FormData

from server.events import app_name, domain_name

DAYS = ("Thứ Hai", "Thứ Ba", "Thứ Tư", "Thứ Năm", "Thứ Sáu", "Thứ Bảy", "Chủ nhật")
SLOTS = 48
CATEGORIES = {
    "education": "Giáo dục",
    "entertainment": "Giải trí",
    "social": "Mạng xã hội",
    "game": "Trò chơi",
    "adult": "Không phù hợp lứa tuổi",
    "unknown": "Chưa phân loại",
}
APPS_MAX = 100
DOMAINS_MAX = 500
LABEL_MAX = 100
GRACE_MAX_SEC = 600
IDLE_MAX_MIN = 60

_SHA256_RE = re.compile(r"[0-9a-f]{64}")


class PolicyFormError(ValueError):
    pass


def slot_time(slot: int) -> str:
    return f"{slot // 2:02d}:{slot % 2 * 30:02d}"


def day_ranges(row: str) -> str:
    """'0011…' → '01:00–…'. Dùng cho nhật ký và cho phần tóm tắt lịch."""
    ranges, start = [], None
    for slot, value in enumerate(row + "0"):
        if value == "1" and start is None:
            start = slot
        elif value == "0" and start is not None:
            ranges.append(f"{slot_time(start)}–{slot_time(slot)}")
            start = None
    return ", ".join(ranges) or "khóa cả ngày"


def view_from_policy(body: dict) -> dict:
    time, web = body["time"], body["web"]
    return {
        "quota_weekday_min": time["quota_weekday_min"],
        "quota_weekend_min": time["quota_weekend_min"],
        "grace_sec": time["grace_sec"],
        "idle_min": time["idle_limit_sec"] // 60,
        "schedule": time["schedule"],
        "apps": [
            {
                "name": r["name"],
                "label": r["label"],
                "sha256": r["sha256"] or "",
                "action": r.get("action", "block"),
            }
            for r in body["apps"]["rules"]
        ],
        "blocked_categories": web["blocked_categories"],
        "blocked_domains": "\n".join(web["blocked_domains"]),
        "allowed_domains": "\n".join(web["allowed_domains"]),
        "safesearch": web["safesearch"],
    }


def view_from_form(form: FormData) -> dict:
    """Giữ nguyên thứ phụ huynh vừa gõ để hiện lại khi form có lỗi."""
    actions = form.getlist("app_action")
    rows = zip(
        form.getlist("app_name"),
        form.getlist("app_label"),
        form.getlist("app_sha256"),
        strict=False,
    )
    return {
        "quota_weekday_min": form.get("quota_weekday_min", ""),
        "quota_weekend_min": form.get("quota_weekend_min", ""),
        "grace_sec": form.get("grace_sec", ""),
        "idle_min": form.get("idle_min", ""),
        "schedule": _schedule(form),
        "apps": [
            {
                "name": name,
                "label": label,
                "sha256": sha256,
                "action": actions[i] if i < len(actions) else "block",
            }
            for i, (name, label, sha256) in enumerate(rows)
            if name.strip() or sha256.strip()
        ],
        "blocked_categories": form.getlist("blocked_categories"),
        "blocked_domains": form.get("blocked_domains", ""),
        "allowed_domains": form.get("allowed_domains", ""),
        "safesearch": "safesearch" in form,
    }


def _schedule(form: FormData) -> list[str]:
    rows = []
    for day in range(len(DAYS)):
        open_slots = set(form.getlist(f"day{day}"))
        rows.append("".join("1" if str(slot) in open_slots else "0" for slot in range(SLOTS)))
    return rows


def _integer(raw: object, label: str, low: int, high: int) -> int:
    text = str(raw).strip()
    if not text.isascii() or not text.isdigit() or len(text) > 6 or not low <= int(text) <= high:
        raise PolicyFormError(f"{label} phải là số từ {low} đến {high}")
    return int(text)


def _apps(rows: list[dict]) -> list[dict]:
    rules, seen = [], set()
    for row in rows:
        name = app_name(row["name"])
        if name is None:
            raise PolicyFormError(
                f"Tên ứng dụng không hợp lệ: “{row['name']}”. Chỉ ghi tên tệp, ví dụ game.exe"
            )
        if "." not in name:
            name += ".exe"
        sha256 = row["sha256"].strip().lower() or None
        if sha256 and not _SHA256_RE.fullmatch(sha256):
            raise PolicyFormError(f"Mã SHA-256 của {name} phải gồm 64 ký tự 0–9, a–f")
        action = row["action"]
        if action == "allow" and not sha256:
            raise PolicyFormError(f"Cần mã SHA-256 để cho phép {name}")
        if action not in ("allow", "block"):
            raise PolicyFormError("Chọn chặn hoặc cho phép ứng dụng")
        if (name, sha256, action) in seen:
            continue
        seen.add((name, sha256, action))
        label = row["label"].strip()[:LABEL_MAX] or name
        rules.append({"name": name, "sha256": sha256, "action": action, "label": label})
    if len(rules) > APPS_MAX:
        raise PolicyFormError(f"Tối đa {APPS_MAX} ứng dụng")
    return rules


def _domain(raw: str) -> str:
    """Phụ huynh hay dán cả địa chỉ: 'https://www.example.com/abc' → 'example.com'."""
    try:
        host = urlsplit(raw if "//" in raw else f"//{raw}").hostname or ""
        name = domain_name(host.encode("idna").decode("ascii"))
    except (ValueError, UnicodeError):
        name = None
    if name is None:
        raise PolicyFormError(f"Tên miền không hợp lệ: “{raw[:80]}”. Ví dụ đúng: example.com")
    return name.removeprefix("www.") if name.count(".") > 1 else name


def _domains(raw: str) -> list[str]:
    names = [_domain(part) for part in raw.replace(",", "\n").split()]
    if len(names) > DOMAINS_MAX:
        raise PolicyFormError(f"Tối đa {DOMAINS_MAX} tên miền mỗi danh sách")
    return list(dict.fromkeys(names))


def apply_form(view: dict, current: dict) -> dict:
    """Trả thân policy mới; trường mà form không có thì giữ nguyên từ bản hiện tại."""
    body = copy.deepcopy(current)
    body["time"].update(
        quota_weekday_min=_integer(view["quota_weekday_min"], "Hạn mức ngày thường", 0, 1440),
        quota_weekend_min=_integer(view["quota_weekend_min"], "Hạn mức cuối tuần", 0, 1440),
        grace_sec=_integer(view["grace_sec"], "Thời gian lưu bài", 0, GRACE_MAX_SEC),
        idle_limit_sec=_integer(view["idle_min"], "Thời gian ngừng đếm", 0, IDLE_MAX_MIN) * 60,
        schedule=view["schedule"],
    )
    body["apps"]["rules"] = _apps(view["apps"])
    blocked, allowed = _domains(view["blocked_domains"]), _domains(view["allowed_domains"])
    both = sorted(set(blocked) & set(allowed))
    if both:
        raise PolicyFormError(f"Vừa chặn vừa cho phép: {', '.join(both[:5])}. Hãy bỏ ở một bên")
    body["web"].update(
        blocked_categories=[c for c in CATEGORIES if c in view["blocked_categories"]],
        blocked_domains=blocked,
        allowed_domains=allowed,
        safesearch=view["safesearch"],
    )
    return body
