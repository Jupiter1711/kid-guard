"""Mã hóa trường nhạy cảm bằng AES-256-GCM (F5): lời nhắn của trẻ và của phụ huynh.

Khóa lấy từ biến môi trường OGK_DATA_KEY (base64 của 32 byte). Không có biến này thì trên
Windows server tự tạo khóa một lần và cất bằng DPAPI, chỉ tài khoản chạy server mở được.
"""

import base64
import ctypes
import os
import secrets
import sys
import threading
from functools import lru_cache
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parent.parent
KEY_FILE = ROOT / "server" / "data" / "data_key.dpapi"
KEY_BYTES = 32
NONCE_BYTES = 12
UNREADABLE = "(không giải mã được)"

_key_lock = threading.Lock()


class DataKeyError(RuntimeError):
    pass


class _Blob(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.POINTER(ctypes.c_char))]


def _dpapi(function: str, raw: bytes) -> bytes:
    if sys.platform != "win32":
        raise DataKeyError("Máy này không có DPAPI, hãy đặt biến môi trường OGK_DATA_KEY")
    source = _Blob(len(raw), ctypes.cast(ctypes.c_char_p(raw), ctypes.POINTER(ctypes.c_char)))
    result = _Blob()
    call = getattr(ctypes.windll.crypt32, function)
    if not call(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
        raise DataKeyError(f"{function} thất bại, mã lỗi {ctypes.GetLastError()}")
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        free = ctypes.windll.kernel32.LocalFree
        free.argtypes = [ctypes.c_void_p]
        free(result.data)


@lru_cache(maxsize=1)
def _load_key() -> bytes:
    raw = os.environ.get("OGK_DATA_KEY")
    if raw:
        try:
            key = base64.b64decode(raw, validate=True)
        except ValueError:
            raise DataKeyError("OGK_DATA_KEY không phải base64") from None
    elif KEY_FILE.exists():
        key = _dpapi("CryptUnprotectData", KEY_FILE.read_bytes())
    else:
        key = secrets.token_bytes(KEY_BYTES)
        protected = _dpapi("CryptProtectData", key)
        KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
        KEY_FILE.write_bytes(protected)
    if len(key) != KEY_BYTES:
        raise DataKeyError(f"Khóa dữ liệu phải dài {KEY_BYTES} byte")
    return key


def data_key() -> bytes:
    with _key_lock:
        return _load_key()


def encrypt(text: str, context: str) -> str:
    """context gắn bản mã với đúng dòng và đúng cột, chép sang chỗ khác là không giải mã được."""
    nonce = secrets.token_bytes(NONCE_BYTES)
    sealed = AESGCM(data_key()).encrypt(nonce, text.encode("utf-8"), context.encode("utf-8"))
    return base64.b64encode(nonce + sealed).decode("ascii")


def decrypt(token: str | None, context: str) -> str:
    if not token:
        return ""
    raw = base64.b64decode(token)
    try:
        opened = AESGCM(data_key()).decrypt(
            raw[:NONCE_BYTES], raw[NONCE_BYTES:], context.encode("utf-8")
        )
    except InvalidTag:
        return UNREADABLE
    return opened.decode("utf-8")
