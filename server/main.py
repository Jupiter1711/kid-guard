import json
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Form, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from server.api_v1 import ApiError, api_error_handler, router, validation_error_handler
from server.db import init_db

ROOT = Path(__file__).resolve().parent.parent
DATA_FILE = ROOT / "server" / "data" / "policy.json"
DEFAULT_POLICY = {"version": 1, "quota_minutes": 90, "blocked_domains": []}


@asynccontextmanager
async def lifespan(_app):
    init_db()  # tạo bảng nếu chưa có; tài khoản demo thì chạy: python -m server.seed
    yield


app = FastAPI(title="OpenGuard Kids Server", lifespan=lifespan)
app.include_router(router)
app.add_exception_handler(ApiError, api_error_handler)
app.add_exception_handler(RequestValidationError, validation_error_handler)
templates = Jinja2Templates(directory=str(ROOT / "dashboard" / "templates"))


def load_policy():
    if DATA_FILE.exists():
        return json.loads(DATA_FILE.read_text(encoding="utf-8"))
    return dict(DEFAULT_POLICY)


def save_policy(policy):
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    DATA_FILE.write_text(json.dumps(policy, ensure_ascii=False, indent=2), encoding="utf-8")


def parse_domains(raw):
    domains = []
    for item in raw.replace(",", "\n").splitlines():
        domain = item.strip().lower().rstrip(".")
        if domain and domain not in domains:
            domains.append(domain)
    return domains


@app.get("/policy")
def get_policy():
    return load_policy()


@app.get("/")
def dashboard(request: Request):
    return templates.TemplateResponse(request, "index.html", {"policy": load_policy()})


@app.post("/")
def update_policy(
    quota_minutes: int = Form(..., ge=1, le=1440),
    blocked_domains: str = Form(""),
):
    policy = load_policy()
    policy["version"] += 1
    policy["quota_minutes"] = quota_minutes
    policy["blocked_domains"] = parse_domains(blocked_domains)
    save_policy(policy)
    return RedirectResponse("/", status_code=303)
