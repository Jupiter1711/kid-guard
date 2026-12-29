"""Mã 6 số đổi mỗi 30 giây theo RFC 6238 (TOTP), khớp với Google Authenticator và tương tự."""

import base64
import hmac
import secrets
import time
from urllib.parse import quote, urlencode

import segno

STEP_SEC = 30
DIGITS = 6
WINDOW = 1  # nhận thêm mã liền trước và liền sau, phòng khi đồng hồ điện thoại lệch
ISSUER = "OpenGuard Kids"


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def current_step() -> int:
    return int(time.time()) // STEP_SEC


def code_at(secret: str, step: int) -> str:
    digest = hmac.digest(base64.b32decode(secret), step.to_bytes(8, "big"), "sha1")
    offset = digest[-1] & 0x0F
    number = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return str(number % 10**DIGITS).zfill(DIGITS)


def matching_step(secret: str, code: str) -> int | None:
    """Trả về bước 30 giây khớp với mã, None là mã sai."""
    typed = "".join(code.split()).encode("utf-8")
    now = current_step()
    for step in range(now - WINDOW, now + WINDOW + 1):
        if hmac.compare_digest(code_at(secret, step).encode("ascii"), typed):
            return step
    return None


def setup_uri(secret: str, email: str) -> str:
    label = quote(f"{ISSUER}:{email}", safe="")
    return f"otpauth://totp/{label}?" + urlencode(
        {"secret": secret, "issuer": ISSUER}, quote_via=quote
    )


def qr_image(uri: str) -> str:
    """Địa chỉ ảnh SVG để đặt thẳng vào <img>. Vẽ tại server nên khóa không gửi cho trang nào khác."""
    return segno.make_qr(uri, error="m").svg_data_uri(border=4, light="#fff", omitsize=True)
