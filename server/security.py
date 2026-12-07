"""Sinh và băm bí mật (mã ghép, token). Server chỉ lưu bản băm SHA-256 (F5)."""

import hashlib
import secrets

# Bỏ 0/O và 1/I để đọc mã cho trẻ/phụ huynh gõ không nhầm
PAIRING_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
PAIRING_CODE_LEN = 8


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def new_pairing_code() -> str:
    return "".join(secrets.choice(PAIRING_ALPHABET) for _ in range(PAIRING_CODE_LEN))


def normalize_pairing_code(raw: str) -> str:
    """Cho phép người dùng gõ chữ thường, có dấu cách hoặc gạch nối: 'k7m2-q9xa'."""
    return raw.replace("-", "").replace(" ", "").strip().upper()


def new_token() -> str:
    return secrets.token_urlsafe(32)  # 256 bit ngẫu nhiên


def new_device_id() -> str:
    return "dev_" + secrets.token_hex(8)
