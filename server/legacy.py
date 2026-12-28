"""Luật dạng cũ của bộ khung (policy.json, GET /policy). Bỏ ở Sprint 2 khi agent chuyển sang
heartbeat + GET /api/v1/policy (docs/API.md mục 6)."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_FILE = ROOT / "server" / "data" / "policy.json"
DEFAULT_POLICY = {"version": 1, "quota_minutes": 90, "blocked_domains": []}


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
