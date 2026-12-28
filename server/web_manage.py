"""Trang phụ huynh thao tác: cấu hình luật, duyệt yêu cầu, lệnh khẩn, xóa dữ liệu."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.datastructures import FormData

from server import child_requests, heartbeat, policy_form, privacy
from server.crud import get_device_of_parent, latest_policy, save_policy
from server.pages import DB, OwnChild, Reader, Writer, client_ip, templates
from server.seed import default_policy

router = APIRouter()


async def raw_form(request: Request) -> FormData:
    return await request.form()


# ---------- Cấu hình luật ----------


def _rules_page(request, session, child, policy, view, *, error=None, notice=None, status=200):
    context = {
        "csrf_token": session.csrf_token,
        "child": child,
        "version": policy.version if policy else 0,
        "view": view,
        "error": error,
        "notice": notice,
        "days": policy_form.DAYS,
        "slot_times": [policy_form.slot_time(s) for s in range(policy_form.SLOTS)],
        "categories": policy_form.CATEGORIES,
    }
    return templates.TemplateResponse(request, "rules.html", context, status_code=status)


@router.get("/children/{child_id}/rules")
def rules_page(request: Request, db: DB, session: Reader, child: OwnChild, saved: int = 0):
    policy = latest_policy(db, child.id)
    view = policy_form.view_from_policy(policy.body if policy else default_policy())
    notice = None
    if saved and policy:
        notice = f"Đã lưu luật phiên bản {policy.version}. Máy của con áp dụng trong vòng 60 giây."
    return _rules_page(request, session, child, policy, view, notice=notice)


@router.post("/children/{child_id}/rules")
def save_rules(
    request: Request,
    db: DB,
    session: Writer,
    child: OwnChild,
    form: Annotated[FormData, Depends(raw_form)],
):
    policy = latest_policy(db, child.id)
    current = policy.body if policy else default_policy()
    view = policy_form.view_from_form(form)
    try:
        body = policy_form.apply_form(view, current)
    except policy_form.PolicyFormError as e:
        return _rules_page(request, session, child, policy, view, error=str(e), status=422)
    if policy and body == current:
        notice = "Luật không có gì thay đổi."
        return _rules_page(request, session, child, policy, view, notice=notice)
    save_policy(db, child, body, session.parent_id, client_ip(request))
    return RedirectResponse(f"/children/{child.id}/rules?saved=1", status_code=303)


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


# ---------- Xóa dữ liệu ----------


@router.post("/children/{child_id}/wipe")
def wipe_data(
    request: Request,
    db: DB,
    session: Writer,
    child: OwnChild,
    confirm_name: Annotated[str, Form(max_length=50)] = "",
):
    target = f"/children/{child.id}/report"
    if confirm_name.strip().casefold() != child.name.strip().casefold():
        return RedirectResponse(f"{target}?notice=wrong_name#xoa-du-lieu", status_code=303)
    privacy.wipe_child(db, child, session.parent_id, client_ip(request))
    return RedirectResponse(f"{target}?notice=wiped", status_code=303)
