"""Trang /admin: mở khóa đăng nhập, tắt đăng nhập hai bước và xóa tài khoản phụ huynh.

require_admin gắn ở router nên mọi đường dẫn trong tệp này đều được kiểm trước tiên.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from server import admin
from server.auth import normalize_email
from server.models import Parent, utcnow
from server.pages import DB, Reader, Sess, Writer, client_ip, templates


def require_admin(session: Sess, db: DB) -> None:
    """Không phải admin thì 404 như đường dẫn không tồn tại, kể cả khi chưa đăng nhập."""
    account = db.get(Parent, session.parent_id) if session else None
    if account is None or account.role != admin.ROLE:
        raise HTTPException(404)


router = APIRouter(prefix="/admin", dependencies=[Depends(require_admin)])

NOTICES = {
    "unlocked": "Đã mở khóa đăng nhập.",
    "two_factor_off": "Đã tắt đăng nhập hai bước. Người đó đăng nhập bằng mật khẩu rồi nên bật lại.",
    "deleted": "Đã xóa tài khoản và toàn bộ dữ liệu của gia đình đó.",
}
ERRORS = {
    "wrong_email": "Email gõ lại không khớp nên chưa xóa gì.",
    "self_delete": "Bạn không thể tự xóa tài khoản của mình.",
    "self_reset": "Với tài khoản của bạn, hãy tắt ở trang Đăng nhập hai bước.",
}


def target_account(account_id: int, db: DB) -> Parent:
    account = db.get(Parent, account_id)
    if account is None:
        raise HTTPException(404)
    return account


Target = Annotated[Parent, Depends(target_account)]


def back_to_list(notice: str) -> RedirectResponse:
    return RedirectResponse(f"/admin?notice={notice}", status_code=303)


@router.get("")
def accounts_page(request: Request, db: DB, session: Reader, notice: str = ""):
    context = {
        "csrf_token": session.csrf_token,
        "my_id": session.parent_id,
        "accounts": admin.list_accounts(db),
        "now": utcnow(),
        "notice": NOTICES.get(notice),
        "error": ERRORS.get(notice),
    }
    return templates.TemplateResponse(request, "admin.html", context)


@router.post("/accounts/{account_id}/unlock")
def unlock_login(request: Request, db: DB, session: Writer, account: Target):
    admin.unlock_login(db, account, session.parent_id, client_ip(request))
    return back_to_list("unlocked")


@router.post("/accounts/{account_id}/reset-two-factor")
def reset_two_factor(request: Request, db: DB, session: Writer, account: Target):
    if account.id == session.parent_id:  # trang của mình còn hỏi mật khẩu và mã
        return back_to_list("self_reset")
    admin.reset_two_factor(db, account, session.parent_id, client_ip(request))
    return back_to_list("two_factor_off")


@router.post("/accounts/{account_id}/delete")
def delete_account(
    request: Request,
    db: DB,
    session: Writer,
    account: Target,
    confirm_email: Annotated[str, Form(max_length=254)] = "",
):
    if account.id == session.parent_id:
        return back_to_list("self_delete")
    if normalize_email(confirm_email) != account.email:
        return back_to_list("wrong_email")
    admin.delete_account(db, account, session.parent_id, client_ip(request))
    return back_to_list("deleted")
