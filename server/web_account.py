"""Trang bật và tắt đăng nhập hai bước. Bước nhập mã lúc đăng nhập nằm ở web.py."""

from typing import Annotated

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from server import auth, totp, two_factor
from server.models import Parent, WebSession
from server.pages import DB, Reader, Writer, client_ip, templates

PATH = "/account/two-factor"
router = APIRouter(prefix=PATH)

NOTICES = {
    "on": "Đã bật. Từ lần đăng nhập sau, bạn cần cả mật khẩu lẫn mã trên điện thoại.",
    "off": "Đã tắt. Đăng nhập chỉ còn cần mật khẩu.",
}

Password = Annotated[str, Form(max_length=auth.PASSWORD_MAX_LEN)]
Code = Annotated[str, Form(max_length=20)]


def _page(request: Request, session: WebSession, parent: Parent, status_code=200, **extra):
    context = {"csrf_token": session.csrf_token, "parent": parent} | extra
    return templates.TemplateResponse(
        request,
        "two_factor.html",
        context,
        status_code=status_code,
        headers={"Cache-Control": "no-store"},  # trang có khóa bí mật
    )


def _setup_page(request: Request, session: WebSession, parent: Parent, secret: str, **extra):
    uri = totp.setup_uri(secret, parent.email)
    return _page(
        request,
        session,
        parent,
        secret=" ".join(secret[i : i + 4] for i in range(0, len(secret), 4)),
        setup_uri=uri,
        qr=totp.qr_image(uri),
        sealed=two_factor.seal_secret(parent, secret),
        **extra,
    )


def _error(e: auth.AuthError) -> dict:
    wrong_password = e.code == "invalid_credentials"
    return {
        "status_code": 423 if e.code == "locked" else 400,
        "error": "Mật khẩu không đúng" if wrong_password else e.message,
    }


def _back(notice: str = "") -> RedirectResponse:
    return RedirectResponse(f"{PATH}?notice={notice}" if notice else PATH, status_code=303)


@router.get("")
def two_factor_page(request: Request, db: DB, session: Reader, notice: str = ""):
    parent = db.get(Parent, session.parent_id)
    notice = NOTICES.get(notice)
    if parent.totp_secret:
        return _page(request, session, parent, notice=notice)
    return _setup_page(request, session, parent, totp.new_secret(), notice=notice)


@router.post("/enable")
def enable(
    request: Request,
    db: DB,
    session: Writer,
    sealed: Annotated[str, Form(max_length=255)] = "",
    password: Password = "",
    code: Code = "",
):
    parent = db.get(Parent, session.parent_id)
    secret = two_factor.open_secret(parent, sealed)
    if parent.totp_secret or secret is None:
        return _back()
    try:
        two_factor.enable(db, parent, session, password, secret, code, client_ip(request))
    except auth.AuthError as e:
        return _setup_page(request, session, parent, secret, **_error(e))
    return _back("on")


@router.post("/disable")
def disable(request: Request, db: DB, session: Writer, password: Password = "", code: Code = ""):
    parent = db.get(Parent, session.parent_id)
    if not parent.totp_secret:
        return _back()
    try:
        two_factor.disable(db, parent, password, code, client_ip(request))
    except auth.AuthError as e:
        return _page(request, session, parent, **_error(e))
    return _back("off")
