"""Phần dùng chung của các trang web: phiên đăng nhập, CSRF, quyền sở hữu, template."""

from pathlib import Path
from typing import Annotated

from fastapi import Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from server import auth
from server.clock import to_vn
from server.crud import get_child_of_parent
from server.db import get_db
from server.models import Child, WebSession

ROOT = Path(__file__).resolve().parent.parent
templates = Jinja2Templates(directory=str(ROOT / "dashboard" / "templates"))

STATES = {"active": "đang dùng", "idle": "đang nghỉ tay", "locked": "đang khóa"}


def duration_text(seconds: int) -> str:
    hours, minutes = divmod(round(seconds / 60), 60)
    if not hours:
        return f"{minutes} phút"
    return f"{hours} giờ {minutes} phút" if minutes else f"{hours} giờ"


def short_duration(seconds: int) -> str:
    """Nhãn trên đầu cột biểu đồ, đủ ngắn cho màn hình điện thoại: 1g25, 45p."""
    hours, minutes = divmod(round(seconds / 60), 60)
    return f"{hours}g{minutes:02d}" if hours else f"{minutes}p"


templates.env.filters["duration"] = duration_text
templates.env.filters["short_duration"] = short_duration
templates.env.filters["vn_time"] = lambda dt: f"{to_vn(dt):%H:%M %d/%m}"
templates.env.filters["vn_date"] = lambda dt: f"{to_vn(dt):%d/%m/%Y}"
templates.env.filters["state_text"] = lambda state: STATES.get(state, state)


class PageExit(Exception):
    """Dừng xử lý trang và trả ngay một phản hồi, ví dụ chuyển về trang đăng nhập."""

    def __init__(self, response: Response):
        self.response = response


async def page_exit_handler(_request: Request, exc: PageExit) -> Response:
    return exc.response


DB = Annotated[Session, Depends(get_db)]


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def current_session(request: Request, db: DB) -> WebSession | None:
    return auth.get_session(db, request.cookies.get(auth.SESSION_COOKIE))


Sess = Annotated[WebSession | None, Depends(current_session)]


def to_login() -> RedirectResponse:
    return RedirectResponse("/login", status_code=303)


def csrf_failed() -> HTMLResponse:
    return HTMLResponse("Phiên không hợp lệ (CSRF). Tải lại trang rồi thử lại.", status_code=403)


def require_session(session: Sess) -> WebSession:
    if session is None:
        raise PageExit(to_login())
    return session


Reader = Annotated[WebSession, Depends(require_session)]


def require_csrf(session: Reader, csrf_token: Annotated[str, Form()] = "") -> WebSession:
    if not auth.csrf_ok(session, csrf_token):
        raise PageExit(csrf_failed())
    return session


Writer = Annotated[WebSession, Depends(require_csrf)]


def own_child(child_id: int, session: Reader, db: DB) -> Child:
    """Chống IDOR: trẻ của nhà khác cũng trả 404 như không tồn tại."""
    child = get_child_of_parent(db, session.parent_id, child_id)
    if child is None:
        raise PageExit(HTMLResponse("Không tìm thấy trẻ", status_code=404))
    return child


OwnChild = Annotated[Child, Depends(own_child)]
