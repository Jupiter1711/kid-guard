"""Tạo database và tài khoản demo.

Chạy từ thư mục gốc repo:   python -m server.seed
Chạy lại an toàn: đã có tài khoản demo thì bỏ qua.
"""

import copy
import os

from argon2 import PasswordHasher
from sqlalchemy import select

from server.crud import save_policy
from server.db import SessionLocal, init_db
from server.models import Child, Parent

DEMO_EMAIL = "demo@openguard.test"
DEMO_PASSWORD = os.environ.get("OGK_DEMO_PASSWORD", "demo-phuhuynh-2026")

_SCHOOL_DAY = "0" * 16 + "1" * 26 + "0" * 6  # 08:00–21:00
_WEEKEND = "0" * 18 + "1" * 26 + "0" * 4  # 09:00–22:00

# Chính sách mặc định cho trẻ 6–11 tuổi (docs/API.md mục 1)
DEFAULT_POLICY_6_11 = {
    "time": {
        "quota_weekday_min": 90,
        "quota_weekend_min": 120,
        "schedule": [_SCHOOL_DAY] * 5 + [_WEEKEND] * 2,
        "warn_before_min": [10, 5, 1],
        "grace_sec": 60,
        "idle_limit_sec": 300,
    },
    "apps": {"rules": []},
    "web": {
        "blocked_categories": ["social", "game", "adult"],
        "blocked_domains": [],
        "allowed_domains": [],
        "safesearch": True,
    },
}


def default_policy():
    return copy.deepcopy(DEFAULT_POLICY_6_11)


def seed():
    init_db()
    with SessionLocal() as db:
        if db.scalar(select(Parent).where(Parent.email == DEMO_EMAIL)):
            print("Đã có tài khoản demo, bỏ qua.")
            return
        parent = Parent(email=DEMO_EMAIL, password_hash=PasswordHasher().hash(DEMO_PASSWORD))
        parent.children = [
            Child(name="Bé An", birth_year=2017),
            Child(name="Bé Bình", birth_year=2019),
        ]
        db.add(parent)
        db.commit()
        for child in parent.children:
            save_policy(db, child, default_policy(), parent_id=None, ip=None)
        print(f"Đã tạo {DEMO_EMAIL} / {DEMO_PASSWORD} với 2 trẻ.")


if __name__ == "__main__":
    seed()
