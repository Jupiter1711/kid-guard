"""Trang phụ huynh thao tác: duyệt yêu cầu, lệnh khẩn."""

from typing import Annotated, Literal

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from server import child_requests, heartbeat
from server.crud import get_device_of_parent
from server.pages import DB, Writer, client_ip

router = APIRouter()


# ---------- Yêu cầu của trẻ ----------


@router.post("/requests/{request_id}/decision")
def decide_request(
    request_id: str,
    request: Request,
    db: DB,
    session: Writer,
    decision: Annotated[Literal["approve", "reject"], Form()],
    minutes: Annotated[str, Form(max_length=4)] = "",
    message: Annotated[str, Form(max_length=child_requests.TEXT_MAX)] = "",
):
    approve = decision == "approve"
    if (
        approve
        and minutes
        and not (
            minutes.isascii()
            and minutes.isdigit()
            and 1 <= int(minutes) <= heartbeat.ADD_MINUTES_MAX
        )
    ):
        return RedirectResponse("/?notice=bad_minutes", status_code=303)
    try:
        child_requests.decide(
            db,
            session.parent_id,
            request_id,
            approve=approve,
            minutes=int(minutes) if approve and minutes else None,
            message=message.strip(),
            ip=client_ip(request),
        )
    except child_requests.NotFound:
        return HTMLResponse("Không tìm thấy yêu cầu", status_code=404)
    except child_requests.AlreadyDecided:
        return RedirectResponse("/?notice=already_decided", status_code=303)
    return RedirectResponse(f"/?notice={'approved' if approve else 'rejected'}", status_code=303)


# ---------- Lệnh khẩn ----------

QUICK_COMMANDS = {"lock_now": None, "unlock": None, "add_minutes": 15}


@router.post("/devices/{device_id}/commands")
def quick_command(
    device_id: str,
    request: Request,
    db: DB,
    session: Writer,
    type: Annotated[Literal["lock_now", "unlock", "add_minutes"], Form()],
):
    device = get_device_of_parent(db, session.parent_id, device_id)
    if device is None or device.revoked_at is not None:
        return HTMLResponse("Không tìm thấy thiết bị", status_code=404)
    value = QUICK_COMMANDS[type]
    heartbeat.enqueue_command(db, device, type, value, session.parent_id, client_ip(request))
    return RedirectResponse(f"/?notice={type}", status_code=303)
