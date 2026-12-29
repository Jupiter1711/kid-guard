"""Báo cáo và nhật ký: bản cho phụ huynh và bản cho trẻ dùng chung số liệu (F3, NT5)."""

from typing import Annotated, Literal

from fastapi import APIRouter, Cookie, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from server import audit_view, child_view, chores, report_csv, reports
from server.clock import vn_day
from server.models import Child, utcnow
from server.pages import DB, OwnChild, PageExit, Reader, templates

router = APIRouter()

RangeKey = Literal["today", "7d", "8w"]


def _report(request, db, child, range_key, **extra):
    context = {
        "child": child,
        "report": reports.build(db, child.id, range_key),
        "ranges": reports.RANGES,
        "chores": chores.for_child(db, child.id),
        **extra,
    }
    name = "child_report.html" if extra.get("child_base") else "report.html"
    return templates.TemplateResponse(request, name, context)


def _audit(request, db, child, number, **extra):
    context = {"child": child, "log": audit_view.page(db, child.id, number), **extra}
    return templates.TemplateResponse(request, "audit.html", context)


# ---------- Phụ huynh ----------


@router.get("/children/{child_id}/report")
def parent_report(
    request: Request,
    db: DB,
    session: Reader,
    child: OwnChild,
    range: RangeKey = "7d",
    notice: str = "",
):
    return _report(request, db, child, range, csrf_token=session.csrf_token, notice=notice)


@router.get("/children/{child_id}/report.csv")
def weekly_report_csv(db: DB, child: OwnChild):
    today = vn_day(utcnow())
    content = report_csv.weekly(child.name, reports.build(db, child.id, "7d", today), today)
    filename = f"bao-cao-tuan-{child.id}-{today:%Y-%m-%d}.csv"
    return Response(
        content,
        media_type="text/csv; charset=utf-16",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/children/{child_id}/audit")
def parent_audit(request: Request, db: DB, child: OwnChild, page: int = 1):
    return _audit(request, db, child, page, child_base=None)


@router.get("/children/{child_id}/preview")
def preview_child_report(request: Request, db: DB, child: OwnChild, range: RangeKey = "today"):
    return _report(
        request, db, child, range, child_base=f"/children/{child.id}/preview", preview=True
    )


# ---------- Trẻ (vai trò child-view, chỉ đọc) ----------


def viewing_child(
    db: DB, token: Annotated[str | None, Cookie(alias=child_view.COOKIE)] = None
) -> Child:
    child = child_view.child_of_session(db, token)
    if child is None:
        message = "Trang này đã đóng. Em mở lại từ biểu tượng OpenGuard ở góc màn hình nhé."
        raise PageExit(HTMLResponse(message, status_code=401))
    return child


Viewer = Annotated[Child, Depends(viewing_child)]


@router.get("/child/open")
def open_child_view(request: Request, db: DB, code: str = ""):
    token = child_view.redeem(db, code)
    if token is None:
        message = "Đường dẫn đã hết hạn. Em mở lại từ biểu tượng OpenGuard nhé."
        return HTMLResponse(message, status_code=400)
    response = RedirectResponse(child_view.PATH, status_code=303)
    response.set_cookie(
        child_view.COOKIE,
        token,
        max_age=int(child_view.SESSION_TTL.total_seconds()),
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="lax",
        path=child_view.PATH,
    )
    return response


@router.get("/child")
def child_report(request: Request, db: DB, child: Viewer, range: RangeKey = "today"):
    return _report(request, db, child, range, child_base=child_view.PATH, preview=False)


@router.get("/child/audit")
def child_audit(request: Request, db: DB, child: Viewer, page: int = 1):
    return _audit(request, db, child, page, child_base=child_view.PATH)
