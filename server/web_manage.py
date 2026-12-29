"""Trang phụ huynh thao tác: cấu hình luật, duyệt yêu cầu, việc có thưởng, lệnh khẩn, xóa dữ liệu."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.datastructures import FormData

from server import child_requests, chores, heartbeat, policy_form, privacy
from server.crud import get_device_of_parent, latest_policy, list_devices, save_policy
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


# ---------- Việc có thưởng ----------

CHORE_NOTICES = {
    "created": "Đã giao việc. Con thấy việc này trong trang của mình.",
    "done": "Đã cộng giờ thưởng. Máy của con nhận trong ít giây.",
    "deleted": "Đã bỏ việc này.",
    "already_done": "Việc này đã được đánh dấu xong trước đó.",
}


def _chores_page(request, db, session, child, *, error=None, title="", minutes="15", status=200):
    context = {
        "csrf_token": session.csrf_token,
        "child": child,
        "chores": chores.for_child(db, child.id),
        "devices": list_devices(db, session.parent_id, child_id=child.id),
        "notice": CHORE_NOTICES.get(request.query_params.get("notice")),
        "error": error,
        "title": title,
        "minutes": minutes,
        "minutes_max": heartbeat.ADD_MINUTES_MAX,
        "title_max": chores.TITLE_MAX,
    }
    return templates.TemplateResponse(request, "chores.html", context, status_code=status)


@router.get("/children/{child_id}/chores")
def chores_page(request: Request, db: DB, session: Reader, child: OwnChild):
    return _chores_page(request, db, session, child)


@router.post("/children/{child_id}/chores")
def add_chore(
    request: Request,
    db: DB,
    session: Writer,
    child: OwnChild,
    title: Annotated[str, Form(max_length=1000)] = "",
    minutes: Annotated[str, Form(max_length=10)] = "",
):
    try:
        chores.create(db, child, title, minutes, session.parent_id, client_ip(request))
    except chores.ChoreError as e:
        typed = {"title": title, "minutes": minutes}
        return _chores_page(request, db, session, child, error=str(e), status=422, **typed)
    return RedirectResponse(f"/children/{child.id}/chores?notice=created", status_code=303)


@router.post("/children/{child_id}/chores/{chore_id}")
def close_chore(
    request: Request,
    db: DB,
    session: Writer,
    child: OwnChild,
    chore_id: int,
    action: Annotated[Literal["done", "delete"], Form()],
    device_id: Annotated[str, Form(max_length=40)] = "",
):
    chore = chores.find(db, child, chore_id)
    if chore is None:
        return HTMLResponse("Không tìm thấy việc này", status_code=404)
    ip = client_ip(request)
    if action == "delete":
        chores.remove(db, chore, session.parent_id, ip)
        notice = "deleted"
    else:
        own = {d.id: d for d in list_devices(db, session.parent_id, child_id=child.id)}
        if device_id not in own:
            return HTMLResponse("Không tìm thấy thiết bị", status_code=404)
        done = chores.finish(db, chore, own[device_id], session.parent_id, ip)
        notice = "done" if done else "already_done"
    return RedirectResponse(f"/children/{child.id}/chores?notice={notice}", status_code=303)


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
