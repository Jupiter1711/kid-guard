"""Các API dưới /api/v1 (docs/API.md). Lỗi luôn trả {"error": ..., "detail": ...}."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from pydantic import AfterValidator, BaseModel, Field, StringConstraints, model_validator
from sqlalchemy.orm import Session

from server import (
    auth,
    child_requests,
    child_view,
    devices,
    events,
    heartbeat,
    signing,
    uninstall,
)
from server.clock import iso_utc
from server.crud import get_child_of_parent, get_device_of_parent, policy_for_device
from server.db import get_db
from server.models import Device, Parent
from server.ratelimit import RateLimiter

router = APIRouter(prefix="/api/v1")

# Đoán mã ghép: tối đa 10 lần / 10 phút cho mỗi IP (kèm 32^8 ≈ 10^12 tổ hợp)
enroll_limiter = RateLimiter(max_hits=10, window_sec=600)
refresh_limiter = RateLimiter(max_hits=30, window_sec=600)
# Đồng bộ của agent, tính theo thiết bị: bình thường khoảng 60 lần / 10 phút
events_limiter = RateLimiter(max_hits=120, window_sec=600)
requests_limiter = RateLimiter(max_hits=120, window_sec=600)
child_view_limiter = RateLimiter(max_hits=20, window_sec=600)
# Đường này kiểm mật khẩu phụ huynh nên giới hạn như trang đăng nhập
uninstall_limiter = RateLimiter(max_hits=20, window_sec=900)


class ApiError(Exception):
    def __init__(self, status: int, code: str, detail: str):
        self.status, self.code, self.detail = status, code, detail


async def api_error_handler(_request: Request, exc: ApiError):
    return JSONResponse({"error": exc.code, "detail": exc.detail}, status_code=exc.status)


async def validation_error_handler(_request: Request, exc: RequestValidationError):
    fields = ", ".join(".".join(str(p) for p in err["loc"][1:]) for err in exc.errors())
    return JSONResponse(
        {"error": "invalid_request", "detail": f"Dữ liệu gửi lên không hợp lệ: {fields}"},
        status_code=422,
    )


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


DB = Annotated[Session, Depends(get_db)]

# ---------- Ai đang gọi ----------


csrf_header = APIKeyHeader(name="X-CSRF-Token", auto_error=False)  # ô CSRF trên /docs
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def current_parent(
    request: Request,
    db: DB,
    csrf: Annotated[str | None, Depends(csrf_header)],
) -> Parent:
    """Phụ huynh đang đăng nhập, đọc từ cookie phiên (F5).

    Mọi request GHI (POST/PUT/PATCH/DELETE) còn phải gửi header X-CSRF-Token đúng
    với phiên, nếu không trả 403. Lấy token bằng GET /api/v1/me.
    """
    session = auth.get_session(db, request.cookies.get(auth.SESSION_COOKIE))
    if session is None:
        raise ApiError(401, "not_authenticated", "Phụ huynh chưa đăng nhập")
    if request.method not in SAFE_METHODS and not auth.csrf_ok(session, csrf):
        raise ApiError(403, "csrf_failed", "Thiếu hoặc sai X-CSRF-Token")
    request.state.web_session = session
    return db.get(Parent, session.parent_id)


bearer_scheme = HTTPBearer(auto_error=False)  # hiện nút "Authorize" trên trang /docs


def current_device(
    db: DB,
    creds: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
) -> Device:
    """Dùng cho API của agent (heartbeat, policy): header Authorization: Bearer <access>."""
    if creds is None or not creds.credentials:
        raise ApiError(401, "invalid_token", "Thiếu header Authorization: Bearer")
    try:
        return devices.device_from_access_token(db, creds.credentials)
    except devices.DeviceAuthError as e:
        raise ApiError(401, e.code, e.detail) from None


CurrentParent = Annotated[Parent, Depends(current_parent)]
CurrentDevice = Annotated[Device, Depends(current_device)]


@router.get("/me")
def me(request: Request, parent: CurrentParent):
    """Thông tin phụ huynh đang đăng nhập + csrf_token để gọi các API ghi."""
    return {
        "parent_id": parent.id,
        "email": parent.email,
        "csrf_token": request.state.web_session.csrf_token,
    }


# ---------- Ghép đôi (phía phụ huynh) ----------


class PairingCodeIn(BaseModel):
    child_id: int


@router.post("/pairing-codes", status_code=201)
def create_pairing_code(
    body: PairingCodeIn,
    request: Request,
    db: DB,
    parent: CurrentParent,
):
    child = get_child_of_parent(db, parent.id, body.child_id)  # chống IDOR
    if child is None:
        raise ApiError(404, "not_found", "Không tìm thấy trẻ")
    code, expires_at = devices.create_pairing_code(db, child, parent.id, client_ip(request))
    return {"code": code, "expires_at": iso_utc(expires_at)}


@router.delete("/devices/{device_id}", status_code=204)
def revoke_device(
    device_id: str,
    request: Request,
    db: DB,
    parent: CurrentParent,
):
    device = get_device_of_parent(db, parent.id, device_id)  # chống IDOR
    if device is None or device.revoked_at is not None:
        raise ApiError(404, "not_found", "Không tìm thấy thiết bị")
    devices.revoke_device(db, device, parent.id, client_ip(request))
    return Response(status_code=204)


# ---------- Ghép đôi + token (phía agent) ----------


class EnrollIn(BaseModel):
    code: str = Field(min_length=8, max_length=16)
    device_name: str = Field(min_length=1, max_length=64)
    fingerprint: str = Field(min_length=16, max_length=128)


class RefreshIn(BaseModel):
    device_id: str = Field(max_length=40)
    refresh_token: str = Field(max_length=128)


def _token_response(t: devices.TokenPair) -> dict:
    return {
        "device_id": t.device_id,
        "child_id": t.child_id,
        "access_token": t.access_token,
        "access_expires_in": t.access_expires_in,
        "refresh_token": t.refresh_token,
        "heartbeat_sec": devices.HEARTBEAT_SEC,
    }


@router.post("/enroll", status_code=201)
def enroll(body: EnrollIn, request: Request, db: DB):
    ip = client_ip(request)
    if not enroll_limiter.hit(ip or "unknown"):
        raise ApiError(429, "rate_limited", "Thử quá nhiều lần, đợi 10 phút")
    try:
        tokens = devices.enroll_device(db, body.code, body.device_name, body.fingerprint, ip)
    except devices.DeviceAuthError as e:
        raise ApiError(400, e.code, e.detail) from None
    return _token_response(tokens)


@router.post("/token/refresh")
def refresh(body: RefreshIn, request: Request, db: DB):
    if not refresh_limiter.hit(client_ip(request) or "unknown"):
        raise ApiError(429, "rate_limited", "Thử quá nhiều lần, đợi 10 phút")
    try:
        tokens = devices.refresh_tokens(db, body.device_id, body.refresh_token)
    except devices.DeviceAuthError as e:
        raise ApiError(401, e.code, e.detail) from None
    return _token_response(tokens)


class UninstallIn(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=auth.PASSWORD_MAX_LEN)
    code: str = Field(default="", max_length=20)
    fingerprint: str = Field(min_length=16, max_length=128)


@router.post("/uninstall")
def approve_uninstall(body: UninstallIn, request: Request, db: DB):
    ip = client_ip(request)
    if not uninstall_limiter.hit(ip or "unknown"):
        raise ApiError(429, "rate_limited", "Thử quá nhiều lần, đợi 15 phút")
    try:
        uninstall.approve(db, **body.model_dump(), ip=ip)
    except auth.AuthError as e:
        raise ApiError(423 if e.code == "locked" else 401, e.code, e.message) from None
    except devices.DeviceAuthError as e:
        raise ApiError(404, e.code, e.detail) from None
    return {"approved": True}


# ---------- Policy đã ký (phía agent) ----------


@router.get("/policy")
def get_signed_policy(db: DB, device: CurrentDevice):
    row = policy_for_device(db, device.id)
    if row is None:
        raise ApiError(404, "not_found", "Trẻ chưa có policy")
    try:
        key = signing.load_private_key()
    except signing.SigningKeyMissing as e:
        raise ApiError(503, "signing_key_missing", str(e)) from None
    return signing.sign_policy(signing.policy_document(row), key)


# ---------- Heartbeat + lệnh (phía agent và phụ huynh) ----------


class HeartbeatIn(BaseModel):
    policy_version: int = Field(ge=0)
    used_sec_today: int = Field(ge=0, le=86400)
    state: Literal["active", "idle", "locked"]
    agent_time: datetime
    acked_commands: list[str] = Field(default_factory=list, max_length=100)


@router.post("/heartbeat")
def post_heartbeat(body: HeartbeatIn, db: DB, device: CurrentDevice):
    return heartbeat.process_heartbeat(
        db,
        device,
        policy_version=body.policy_version,
        used_sec_today=body.used_sec_today,
        state=body.state,
        agent_time=body.agent_time,
        acked_commands=body.acked_commands,
    )


class CommandIn(BaseModel):
    type: Literal["lock_now", "unlock", "add_minutes"]
    value: int | None = Field(default=None, ge=1, le=heartbeat.ADD_MINUTES_MAX)


@router.post("/devices/{device_id}/commands", status_code=201)
def create_command(
    device_id: str, body: CommandIn, request: Request, db: DB, parent: CurrentParent
):
    device = get_device_of_parent(db, parent.id, device_id)  # chống IDOR
    if device is None or device.revoked_at is not None:
        raise ApiError(404, "not_found", "Không tìm thấy thiết bị")
    if (body.type == "add_minutes") != (body.value is not None):
        raise ApiError(422, "invalid_request", "Chỉ add_minutes mới có value (số phút 1–240)")
    cmd = heartbeat.enqueue_command(
        db, device, body.type, body.value, parent.id, client_ip(request)
    )
    return {"id": heartbeat.command_id(cmd), "type": cmd.type, "value": cmd.value}


# ---------- Sự kiện theo lô (phía agent) ----------


def _with_uuid(event: dict) -> dict:
    raw = event.get("event_id")
    if not isinstance(raw, str):
        raise ValueError("thiếu event_id")
    UUID(raw)
    return event


class EventBatchIn(BaseModel):
    events: list[Annotated[dict, AfterValidator(_with_uuid)]] = Field(max_length=events.BATCH_MAX)


@router.post("/events/batch")
def post_events(body: EventBatchIn, db: DB, device: CurrentDevice):
    if not events_limiter.hit(device.id):
        raise ApiError(429, "rate_limited", "Gửi quá nhanh, thử lại sau")
    return events.ingest(db, device, body.events)


# ---------- Yêu cầu của trẻ (phía agent và phụ huynh) ----------

Text300 = StringConstraints(strip_whitespace=True, max_length=child_requests.TEXT_MAX)


class ChildRequestIn(BaseModel):
    id: UUID
    kind: Literal["extra_time", "false_block"]
    minutes: int | None = Field(default=None, ge=1, le=heartbeat.ADD_MINUTES_MAX)
    subject: str | None = Field(default=None, max_length=events.SUBJECT_MAX)
    reason: Annotated[str, Text300, Field(min_length=1)]

    @model_validator(mode="after")
    def check_minutes(self):
        if (self.kind == "extra_time") != (self.minutes is not None):
            raise ValueError("minutes chỉ đi với extra_time")
        return self


class ChildRequestSyncIn(BaseModel):
    requests: list[ChildRequestIn] = Field(max_length=child_requests.SYNC_MAX)


@router.post("/child-requests/sync")
def sync_child_requests(body: ChildRequestSyncIn, db: DB, device: CurrentDevice):
    if not requests_limiter.hit(device.id):
        raise ApiError(429, "rate_limited", "Gửi quá nhanh, thử lại sau")
    items = [item.model_dump() for item in body.requests]
    return {"responses": child_requests.sync(db, device, items)}


@router.get("/child-requests")
def get_child_requests(
    db: DB,
    parent: CurrentParent,
    state: Literal["pending", "approved", "rejected"] | None = None,
    before: Annotated[str | None, Query(max_length=24)] = None,
):
    cursor = child_requests.parse_request_id(before) if before else None
    if before and cursor is None:
        raise ApiError(422, "invalid_request", "before phải là request_id")
    rows = child_requests.list_for_parent(db, parent.id, state=state, before=cursor)
    for row in rows:
        for column in ("created_at", "decided_at"):
            row[column] = iso_utc(row[column]) if row[column] else None
    more = len(rows) == child_requests.PAGE_SIZE
    return {"requests": rows, "next_before": rows[-1]["request_id"] if more else None}


class DecisionIn(BaseModel):
    decision: Literal["approve", "reject"]
    minutes: int | None = Field(default=None, ge=1, le=heartbeat.ADD_MINUTES_MAX)
    message: Annotated[str, Text300] = ""


@router.post("/child-requests/{request_id}/decision")
def decide_child_request(
    request_id: str, body: DecisionIn, request: Request, db: DB, parent: CurrentParent
):
    try:
        row = child_requests.decide(
            db,
            parent.id,
            request_id,
            approve=body.decision == "approve",
            minutes=body.minutes,
            message=body.message,
            ip=client_ip(request),
        )
    except child_requests.NotFound:
        raise ApiError(404, "not_found", "Không tìm thấy yêu cầu") from None
    except child_requests.AlreadyDecided:
        raise ApiError(409, "already_decided", "Yêu cầu này đã được trả lời") from None
    except ValueError as e:
        raise ApiError(422, "invalid_request", str(e)) from None
    return {"request_id": request_id, "state": row.state}


# ---------- Trang trẻ xem (phía agent) ----------


@router.post("/child-view", status_code=201)
def create_child_view(db: DB, device: CurrentDevice):
    if not child_view_limiter.hit(device.id):
        raise ApiError(429, "rate_limited", "Mở trang quá nhiều lần, thử lại sau")
    code = child_view.create_code(db, device)
    return {
        "path": f"{child_view.PATH}/open?code={code}",
        "expires_in": int(child_view.CODE_TTL.total_seconds()),
    }
