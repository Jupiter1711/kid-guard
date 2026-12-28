"""Nhận sự kiện theo lô từ agent (F3, D8 — docs/API.md mục 4b).

Mỗi sự kiện được kiểm riêng: một sự kiện sai không làm hỏng cả lô. Server chỉ lưu đúng các
trường trong đặc tả, trường lạ bị bỏ, và tên miền luôn được rút về tên miền cấp hai (NT2).
"""

import re
from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.orm import Session

from server.clock import to_naive_utc
from server.crud import latest_policy
from server.models import (
    AuditLog,
    Device,
    DeviceSecurityLog,
    Event,
    EventReceipt,
    Policy,
    utcnow,
)

BATCH_MAX = 100
RETENTION = timedelta(days=90)
FUTURE_TOLERANCE = timedelta(minutes=5)
SUBJECT_MAX = 253
INT_MAX = 2**31 - 1

APP_TYPES = {"app_start", "app_stop", "blocked_app"}
DOMAIN_TYPES = {"domain_query", "blocked_domain"}
PLAIN_TYPES = {"quota_warning", "locked"}
SECURITY_TYPES = {"clock_changed", "tray_failure", "uninstalled"}

WIPE_ACTION = "data.wipe"

MULTI_PART_SUFFIXES = frozenset(
    "com.vn net.vn org.vn edu.vn gov.vn int.vn ac.vn pro.vn info.vn health.vn name.vn biz.vn "
    "co.uk org.uk ac.uk gov.uk co.jp ne.jp or.jp ac.jp com.sg edu.sg gov.sg "
    "com.au edu.au gov.au org.au".split()
)
_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_DOMAIN_RE = re.compile(rf"{_LABEL}(?:\.{_LABEL})+")
_APP_RE = re.compile(r'[^\\/:*?"<>|\x00-\x1f]{1,253}')


class Rejected(ValueError):
    pass


def app_name(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    name = raw.strip().lower()
    return name if _APP_RE.fullmatch(name) else None


def domain_name(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    name = raw.strip().lower().rstrip(".")
    if len(name) > SUBJECT_MAX or not _DOMAIN_RE.fullmatch(name):
        return None
    return name


def registrable_domain(raw: object) -> str | None:
    name = domain_name(raw)
    if name is None:
        return None
    labels = name.split(".")
    keep = 3 if ".".join(labels[-2:]) in MULTI_PART_SUFFIXES else 2
    return ".".join(labels[-keep:])


def _parse_ts(raw: object, now: datetime) -> datetime:
    if not isinstance(raw, str):
        raise Rejected("bad_ts")
    try:
        parsed = datetime.fromisoformat(raw)
        if parsed.tzinfo is None:
            raise Rejected("bad_ts")
        ts = to_naive_utc(parsed)
    except (ValueError, OverflowError):
        raise Rejected("bad_ts") from None
    if ts > now + FUTURE_TOLERANCE:
        raise Rejected("bad_ts")
    if ts < now - RETENTION:
        raise Rejected("too_old")
    return ts


def _subject(kind: str, raw: object) -> str | None:
    if kind in PLAIN_TYPES:
        if raw is not None:
            raise Rejected("bad_subject")
        return None
    subject = app_name(raw) if kind in APP_TYPES else registrable_domain(raw)
    if subject is None:
        raise Rejected("bad_subject")
    return subject


def _duration(kind: str, raw: object) -> int | None:
    if kind != "app_stop":
        if raw is not None:
            raise Rejected("bad_duration")
        return None
    if type(raw) is not int or not 0 <= raw <= 86400:
        raise Rejected("bad_duration")
    return raw


def _security_value(kind: str, raw: object) -> int | None:
    if raw is None:
        return None
    if kind != "clock_changed" or type(raw) is not int or abs(raw) > INT_MAX:
        raise Rejected("bad_value")
    return raw


def _policy_version(raw: object) -> int | None:
    return raw if type(raw) is int and 0 < raw <= INT_MAX else None


def last_wipe(db: Session, child_id: int) -> datetime | None:
    return db.scalar(
        select(func.max(AuditLog.ts)).where(
            AuditLog.child_id == child_id, AuditLog.action == WIPE_ACTION
        )
    )


def claim(db: Session, device_id: str, event_id: str, now: datetime) -> bool:
    """Ghi nhận id nếu chưa có. Trả False khi máy này đã gửi id đó rồi."""
    result = db.execute(
        insert(EventReceipt)
        .values(device_id=device_id, event_id=event_id, received_at=now)
        .on_conflict_do_nothing()
    )
    return result.rowcount == 1


def ingest(db: Session, device: Device, events: list[dict]) -> dict:
    """events đã được route kiểm: tối đa BATCH_MAX phần tử, event_id là UUID hợp lệ."""
    now = utcnow()
    wiped_at = last_wipe(db, device.child_id)
    versions = {_policy_version(e.get("policy_version")) for e in events} - {None}
    policy_ids = dict(
        db.execute(
            select(Policy.version, Policy.id).where(
                Policy.child_id == device.child_id, Policy.version.in_(versions)
            )
        ).all()
    )

    accepted, rejected = [], []
    for item in events:
        raw_id, kind = item["event_id"], item.get("type")
        try:
            if not isinstance(kind, str):
                raise Rejected("bad_type")
            owner = {"device_id": device.id, "child_id": device.child_id, "type": kind}
            if kind in SECURITY_TYPES:
                ts = _parse_ts(item.get("ts"), now)
                row = DeviceSecurityLog(
                    ts=ts, value=_security_value(kind, item.get("value")), **owner
                )
            elif kind in APP_TYPES | DOMAIN_TYPES | PLAIN_TYPES:
                ts = _parse_ts(item.get("ts"), now)
                row = Event(
                    ts=ts,
                    subject=_subject(kind, item.get("subject")),
                    duration_sec=_duration(kind, item.get("duration_sec")),
                    policy_id=policy_ids.get(_policy_version(item.get("policy_version"))),
                    **owner,
                )
            else:
                raise Rejected("bad_type")
            if wiped_at is not None and ts <= wiped_at:
                raise Rejected("wiped")
        except Rejected as e:
            rejected.append({"event_id": raw_id, "reason": str(e)})
            continue
        if claim(db, device.id, str(UUID(raw_id)), now):
            db.add(row)
        accepted.append(raw_id)
    db.commit()
    return {"accepted_ids": accepted, "rejected": rejected}


def record(db: Session, device: Device, kind: str, subject: str | None = None) -> None:
    """Sự kiện do chính server ghi: unlock_request, override_granted."""
    policy = latest_policy(db, device.child_id)
    db.add(
        Event(
            ts=utcnow(),
            device_id=device.id,
            child_id=device.child_id,
            type=kind,
            subject=subject,
            policy_id=policy.id if policy else None,
        )
    )
