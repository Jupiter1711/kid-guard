import asyncio
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError

from server import legacy, privacy, web, web_account, web_admin, web_manage, web_report, ws
from server.api_v1 import ApiError, api_error_handler, router, validation_error_handler
from server.db import init_db
from server.pages import PageExit, page_exit_handler


@asynccontextmanager
async def lifespan(_app):
    init_db()  # chạy migration còn thiếu; tài khoản demo thì chạy: python -m server.seed
    purge = asyncio.create_task(privacy.purge_forever())
    yield
    purge.cancel()
    with suppress(asyncio.CancelledError):
        await purge


app = FastAPI(title="OpenGuard Kids Server", lifespan=lifespan)
app.include_router(router)
app.include_router(ws.router)
app.include_router(web.router)
app.include_router(web_manage.router)
app.include_router(web_report.router)
app.include_router(web_admin.router)
app.include_router(web_account.router)
app.add_exception_handler(ApiError, api_error_handler)
app.add_exception_handler(PageExit, page_exit_handler)
app.add_exception_handler(RequestValidationError, validation_error_handler)


@app.get("/policy")
def get_legacy_policy():
    """Đường dẫn cũ cho agent bộ khung, không cần đăng nhập. Bỏ ở Sprint 2."""
    return legacy.load_policy()
