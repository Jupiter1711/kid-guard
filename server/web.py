"""Trang web cho phụ huynh: đăng nhập, đăng ký, đăng xuất, dashboard (F5).

Mọi form ghi đều kèm csrf_token ẩn; thiếu hoặc sai → 403.
"""

from typing import Annotated

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy.orm import Session

from server import auth, child_requests, devices, heartbeat, legacy, reports, two_factor
from server.clock import to_vn
from server.crud import (
    get_child_of_parent,
    get_device_of_parent,
    latest_policy,
    list_children,
    list_devices,
    save_policy,
)
from server.models import Child, DeviceStatus, Parent, WebSession, utcnow
from server.pages import DB, Sess, client_ip, csrf_failed, templates, to_login
from server.ratelimit import RateLimiter
from server.seed import default_policy

router = APIRouter()

login_limiter = RateLimiter(max_hits=20, window_sec=900)  # 20 lần / 15 phút / IP
register_limiter = RateLimiter(max_hits=5, window_sec=3600)  # 5 tài khoản / giờ / IP

NOTICES = {
    "approved": "Đã đồng ý. Con sẽ thấy câu trả lời trong ít giây.",
    "rejected": "Đã từ chối. Con sẽ thấy câu trả lời trong ít giây.",
    "already_decided": "Yêu cầu này đã được trả lời trước đó.",
    "bad_minutes": "Số phút phải từ 1 đến 240.",
    "lock_now": "Đã gửi lệnh khóa máy.",
    "unlock": "Đã gửi lệnh mở khóa.",
    "add_minutes": "Đã cho thêm 15 phút.",
    "suspend": "Đã gửi lệnh tạm nghỉ 2 giờ.",
    "resume": "Đã gửi lệnh tiếp tục kiểm soát.",
}


def set_session_cookie(request: Request, response: Response, token: str) -> None:
    response.set_cookie(
        auth.SESSION_COOKIE,
        token,
        max_age=int(auth.SESSION_TTL.total_seconds()),
        httponly=True,  # JavaScript không đọc được cookie
        secure=request.url.scheme == "https",  # luôn bật khi có TLS (Sprint 2)
        samesite="lax",
        path="/",
    )


def start_session(request: Request, db: Session, parent: Parent, ip: str) -> RedirectResponse:
    token, _ = auth.create_session(db, parent, ip)
    response = RedirectResponse("/", status_code=303)
    set_session_cookie(request, response, token)
    return response


# ---------- Đăng nhập / đăng ký / đăng xuất ----------


@router.get("/login")
def login_page(request: Request, session: Sess):
    if session:
        return RedirectResponse("/", status_code=303)
    return templates.TemplateResponse(request, "login.html", {"error": None, "email": ""})


@router.post("/login")
def login(
    request: Request,
    db: DB,
    email: Annotated[str, Form(max_length=254)],
    password: Annotated[str, Form(max_length=auth.PASSWORD_MAX_LEN)],
):
    ip = client_ip(request)
    ctx = {"email": email}
    if not login_limiter.hit(ip):
        ctx["error"] = "Thử đăng nhập quá nhiều lần từ máy này, đợi 15 phút."
        return templates.TemplateResponse(request, "login.html", ctx, status_code=429)
    try:
        parent = auth.authenticate(db, email, password, ip)
    except auth.AuthError as e:
        ctx["error"] = e.message
        status = 423 if e.code == "locked" else 401
        return templates.TemplateResponse(request, "login.html", ctx, status_code=status)
    if not parent.totp_secret:
        return start_session(request, db, parent, ip)
    response = RedirectResponse("/login/code", status_code=303)
    response.set_cookie(
        two_factor.TICKET_COOKIE,
        two_factor.new_ticket(parent),
        max_age=two_factor.TICKET_TTL_SEC,
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="lax",
        path="/login",
    )
    return response


@router.get("/login/code")
def login_code_page(request: Request, db: DB):
    if two_factor.ticket_owner(db, request.cookies.get(two_factor.TICKET_COOKIE)) is None:
        return to_login()
    return templates.TemplateResponse(request, "login_code.html", {"error": None})


@router.post("/login/code")
def login_code(request: Request, db: DB, code: Annotated[str, Form(max_length=20)] = ""):
    ip = client_ip(request)
    parent = two_factor.ticket_owner(db, request.cookies.get(two_factor.TICKET_COOKIE))
    if parent is None:
        ctx = {"email": "", "error": "Đã quá 5 phút, hãy đăng nhập lại từ đầu."}
        return templates.TemplateResponse(request, "login.html", ctx, status_code=401)
    if not login_limiter.hit(ip):
        ctx = {"error": "Thử đăng nhập quá nhiều lần từ máy này, đợi 15 phút."}
        return templates.TemplateResponse(request, "login_code.html", ctx, status_code=429)
    try:
        two_factor.check_code(db, parent, code, ip)
    except auth.AuthError as e:
        status = 423 if e.code == "locked" else 401
        ctx = {"error": e.message}
        return templates.TemplateResponse(request, "login_code.html", ctx, status_code=status)
    response = start_session(request, db, parent, ip)
    response.delete_cookie(two_factor.TICKET_COOKIE, path="/login")
    return response


@router.get("/register")
def register_page(request: Request):
    return templates.TemplateResponse(request, "register.html", {"error": None, "email": ""})


@router.post("/register")
def register(
    request: Request,
    db: DB,
    email: Annotated[str, Form(max_length=254)],
    password: Annotated[str, Form(max_length=auth.PASSWORD_MAX_LEN)],
    password2: Annotated[str, Form(max_length=auth.PASSWORD_MAX_LEN)],
):
    ip = client_ip(request)
    ctx = {"email": email}
    if not register_limiter.hit(ip):
        ctx["error"] = "Tạo quá nhiều tài khoản từ máy này, đợi 1 giờ."
        return templates.TemplateResponse(request, "register.html", ctx, status_code=429)
    if password != password2:
        ctx["error"] = "Hai lần nhập mật khẩu không khớp"
        return templates.TemplateResponse(request, "register.html", ctx, status_code=400)
    try:
        parent = auth.register_parent(db, email, password, ip)
    except auth.AuthError as e:
        ctx["error"] = e.message
        return templates.TemplateResponse(request, "register.html", ctx, status_code=400)
    return start_session(request, db, parent, ip)


@router.post("/logout")
def logout(request: Request, db: DB, session: Sess, csrf_token: Annotated[str, Form()] = ""):
    if session is None:
        return to_login()
    if not auth.csrf_ok(session, csrf_token):
        return csrf_failed()
    auth.destroy_session(db, session, client_ip(request))  # hủy phiên phía server
    response = to_login()
    response.delete_cookie(auth.SESSION_COOKIE, path="/")
    return response


# ---------- Dashboard ----------


def render_dashboard(request: Request, db: Session, session: WebSession, **extra):
    parent = db.get(Parent, session.parent_id)
    children = []
    for child in list_children(db, parent.id):
        policy = latest_policy(db, child.id)
        devs = []
        for d in list_devices(db, parent.id, child_id=child.id):
            devs.append(
                {
                    "device": d,
                    "status": db.get(DeviceStatus, d.id),
                    "suspended_until": heartbeat.suspended_until(db, d.id, utcnow()),
                }
            )
        children.append(
            {
                "child": child,
                "policy": policy,
                "devices": devs,
                "today": reports.today_summary(db, child.id),
            }
        )
    ctx = {
        "parent": parent,
        "csrf_token": session.csrf_token,
        "children": children,
        "names": {item["child"].id: item["child"].name for item in children},
        "requests": child_requests.list_for_parent(db, parent.id, state="pending"),
        "policy": legacy.load_policy(),
        "pairing": None,
        "error": None,
        "notice": None,
        **extra,
    }
    return templates.TemplateResponse(request, "index.html", ctx)


@router.get("/")
def dashboard(request: Request, db: DB, session: Sess, notice: str = ""):
    if session is None:
        return to_login()
    return render_dashboard(request, db, session, notice=NOTICES.get(notice))


@router.post("/children")
def add_child(
    request: Request,
    db: DB,
    session: Sess,
    name: Annotated[str, Form(min_length=1, max_length=50)],
    csrf_token: Annotated[str, Form()] = "",
):
    if session is None:
        return to_login()
    if not auth.csrf_ok(session, csrf_token):
        return csrf_failed()
    child = Child(parent_id=session.parent_id, name=name.strip())
    db.add(child)
    db.commit()
    save_policy(db, child, default_policy(), session.parent_id, client_ip(request))
    return RedirectResponse("/", status_code=303)


@router.post("/children/{child_id}/pairing-code")
def web_pairing_code(
    child_id: int,
    request: Request,
    db: DB,
    session: Sess,
    csrf_token: Annotated[str, Form()] = "",
):
    if session is None:
        return to_login()
    if not auth.csrf_ok(session, csrf_token):
        return csrf_failed()
    child = get_child_of_parent(db, session.parent_id, child_id)  # chống IDOR
    if child is None:
        return HTMLResponse("Không tìm thấy trẻ", status_code=404)
    code, expires_at = devices.create_pairing_code(db, child, session.parent_id, client_ip(request))
    pairing = {"child": child, "code": code, "until": f"{to_vn(expires_at):%H:%M}"}
    # Hiện mã ngay trong trang (không redirect) để mã không nằm trong URL hay lịch sử
    return render_dashboard(request, db, session, pairing=pairing)


@router.post("/devices/{device_id}/revoke")
def web_revoke_device(
    device_id: str,
    request: Request,
    db: DB,
    session: Sess,
    csrf_token: Annotated[str, Form()] = "",
):
    if session is None:
        return to_login()
    if not auth.csrf_ok(session, csrf_token):
        return csrf_failed()
    device = get_device_of_parent(db, session.parent_id, device_id)  # chống IDOR
    if device is not None and device.revoked_at is None:
        devices.revoke_device(db, device, session.parent_id, client_ip(request))
    return RedirectResponse("/", status_code=303)


@router.post("/")
def update_legacy_policy(
    db: DB,
    session: Sess,
    quota_minutes: Annotated[int, Form(ge=1, le=1440)],
    blocked_domains: Annotated[str, Form()] = "",
    csrf_token: Annotated[str, Form()] = "",
):
    """Form luật cũ (policy.json) cho agent bộ khung. Bỏ ở Sprint 2."""
    if session is None:
        return to_login()
    if not auth.csrf_ok(session, csrf_token):
        return csrf_failed()
    policy = legacy.load_policy()
    policy["version"] += 1
    policy["quota_minutes"] = quota_minutes
    policy["blocked_domains"] = legacy.parse_domains(blocked_domains)
    legacy.save_policy(policy)
    return RedirectResponse("/", status_code=303)
