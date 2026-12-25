"""Ký policy bằng Ed25519 (docs/API.md mục 2).

Server giữ khóa bí mật, agent giữ sẵn khóa công khai (agent/server_pub.pem) và từ chối
mọi policy có chữ ký sai. Cả hai bên phải tạo chuỗi để ký Y HỆT nhau: canonical_bytes().

Lệnh:
    python -m server.signing init      tạo khóa (nếu chưa có) + xuất agent/server_pub.pem
    python -m server.signing vectors   tạo lại docs/policy_signing_vectors.json cho Minh
"""

import base64
import hashlib
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from server.models import Policy

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_KEY_FILE = ROOT / "server" / "data" / "signing_key.pem"  # server/data/ nằm trong .gitignore
PUBLIC_KEY_FILE = ROOT / "agent" / "server_pub.pem"
VECTORS_FILE = ROOT / "docs" / "policy_signing_vectors.json"
KID = "k1"


class SigningKeyMissing(Exception):
    pass


def key_file() -> Path:
    """Đường dẫn khóa bí mật: biến môi trường OGK_SIGNING_KEY_FILE, không hardcode khóa (F5)."""
    return Path(os.environ.get("OGK_SIGNING_KEY_FILE", DEFAULT_KEY_FILE))


def canonical_bytes(policy: dict) -> bytes:
    return json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def generate_key(path: Path) -> Ed25519PrivateKey:
    key = Ed25519PrivateKey.generate()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return key


def load_private_key(path: Path | None = None) -> Ed25519PrivateKey:
    path = path or key_file()
    if not path.exists():
        raise SigningKeyMissing(f"Chưa có khóa ký {path}. Chạy: python -m server.signing init")
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SigningKeyMissing(f"{path} không phải khóa Ed25519")
    return key


def public_pem(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def policy_document(row: Policy) -> dict:
    """Policy đúng dạng docs/API.md mục 1: child_id, version, issued_at + time/apps/web."""
    return {
        "child_id": row.child_id,
        "version": row.version,
        "issued_at": row.created_at.replace(microsecond=0).isoformat() + "Z",
        **row.body,
    }


def sign_policy(policy: dict, key: Ed25519PrivateKey, kid: str = KID) -> dict:
    sig = key.sign(canonical_bytes(policy))
    return {"policy": policy, "sig": base64.b64encode(sig).decode("ascii"), "kid": kid}


def verify_envelope(envelope: dict, public_key: Ed25519PublicKey) -> dict:
    """Bản mẫu phía agent: ném cryptography.exceptions.InvalidSignature nếu bị sửa."""
    public_key.verify(base64.b64decode(envelope["sig"]), canonical_bytes(envelope["policy"]))
    return envelope["policy"]


# ---------- Bộ mẫu kiểm thử cho agent ----------


def _test_vector_key() -> Ed25519PrivateKey:
    # Khóa CỐ ĐỊNH chỉ để tạo bộ mẫu. Ai cũng tính ra được, KHÔNG BAO GIỜ dùng thật.
    seed = hashlib.sha256(b"openguard-kids test vector key - DO NOT USE").digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def build_test_vectors() -> dict:
    key = _test_vector_key()
    policy = {
        "child_id": 1,
        "version": 7,
        "issued_at": "2026-12-09T03:00:00Z",
        "time": {
            "quota_weekday_min": 90,
            "quota_weekend_min": 120,
            "schedule": ["0" * 16 + "1" * 26 + "0" * 6] * 5 + ["0" * 18 + "1" * 26 + "0" * 4] * 2,
            "warn_before_min": [10, 5, 1],
            "grace_sec": 60,
            "idle_limit_sec": 300,
        },
        "apps": {
            "rules": [
                {
                    "name": "game.exe",
                    "sha256": hashlib.sha256(b"game").hexdigest(),
                    "action": "block",
                    "label": "Trò chơi X",
                }
            ]
        },
        "web": {
            "blocked_categories": ["social", "game", "adult"],
            "blocked_domains": ["example.com"],
            "allowed_domains": [],
            "safesearch": True,
        },
    }
    valid = sign_policy(policy, key)

    tampered = json.loads(json.dumps(valid))
    tampered["policy"]["time"]["quota_weekday_min"] = 600  # trẻ tự sửa quota

    other_child = sign_policy({**policy, "child_id": 2}, key)
    older = sign_policy({**policy, "version": 5}, key)
    wrong_key = sign_policy(policy, Ed25519PrivateKey.from_private_bytes(b"\x01" * 32))

    agent_state = {"child_id": 1, "current_version": 6}
    return {
        "note": "Bộ mẫu kiểm thử chữ ký policy. Khóa trong file này là khóa giả, ai cũng biết.",
        "how_to_sign": "json.dumps(policy, sort_keys=True, separators=(',', ':'), "
        "ensure_ascii=False).encode('utf-8'), ký Ed25519, base64",
        "public_key_pem": public_pem(key).decode("ascii"),
        "canonical_payload_of_valid": canonical_bytes(policy).decode("utf-8"),
        "agent_state": agent_state,
        "cases": [
            {"name": "valid", "envelope": valid, "expect": "accept"},
            {"name": "tampered_quota", "envelope": tampered, "expect": "reject_signature"},
            {"name": "signed_by_other_key", "envelope": wrong_key, "expect": "reject_signature"},
            {"name": "other_child", "envelope": other_child, "expect": "reject_child"},
            {"name": "older_version", "envelope": older, "expect": "reject_version"},
        ],
    }


def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd == "init":
        path = key_file()
        if path.exists():
            key = load_private_key(path)
            print(f"Đã có khóa {path}, giữ nguyên.")
        else:
            key = generate_key(path)
            print(f"Đã tạo khóa bí mật {path} (KHÔNG commit, KHÔNG gửi ai).")
        PUBLIC_KEY_FILE.write_bytes(public_pem(key))
        print(f"Đã xuất khóa công khai {PUBLIC_KEY_FILE} cho agent.")
        return 0
    if cmd == "vectors":
        VECTORS_FILE.write_text(
            json.dumps(build_test_vectors(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"Đã ghi {VECTORS_FILE}")
        return 0
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
