import json
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from server.db import init_db

ROOT = Path(__file__).resolve().parent.parent
DATA_FILE = ROOT / "server" / "data" / "policy.json"
DEFAULT_POLICY = {"version": 1, "quota_minutes": 90, "blocked_domains": []}


@asynccontextmanager
async def lifespan(_app):
    init_db()  # tạo bảng nếu chưa có; tài khoản demo thì chạy: python -m server.seed
    yield


app = FastAPI(title="OpenGuard Kids Server", lifespan=lifespan)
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
    quota_minutes: int | None = Form(None, ge=1, le=1440),
    quota_weekday_min: int | None = Form(None, ge=0, le=1440),
    quota_weekend_min: int | None = Form(None, ge=0, le=1440),
    blocked_domains: str = Form(""),
):
    policy = load_policy()
    if "time" in policy:
        if quota_minutes is not None or not isinstance(policy["time"], dict):
            raise HTTPException(409, "Cấu hình quota đã thay đổi. Hãy tải lại trang.")
        if quota_weekday_min is None or quota_weekend_min is None:
            raise HTTPException(422, "Cần nhập cả quota ngày thường và cuối tuần.")
        policy["time"].update(
            quota_weekday_min=quota_weekday_min, quota_weekend_min=quota_weekend_min
        )
    else:
        if quota_weekday_min is not None or quota_weekend_min is not None:
            raise HTTPException(409, "Cấu hình quota đã thay đổi. Hãy tải lại trang.")
        if quota_minutes is None:
            raise HTTPException(422, "Cần nhập quota mỗi ngày.")
        policy["quota_minutes"] = quota_minutes

    web = policy.get("web", policy)
    if not isinstance(web, dict):
        raise HTTPException(422, "Cấu hình web không hợp lệ.")
    web["blocked_domains"] = parse_domains(blocked_domains)
    policy["version"] += 1
    save_policy(policy)
    return RedirectResponse("/", status_code=303)
