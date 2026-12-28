import json
import socket
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from agent import dns_proxy, dns_service

TEST_PUBLIC_KEY_PEM = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MCowBQYDK2VwAyEAMKdU6eYWj+8pllS+PIDZkDXrfYZY4mFMOHvrwYOJkVE=\n"
    "-----END PUBLIC KEY-----\n"
)

BASE_POLICY = {
    "child_id": 1,
    "version": 7,
    "issued_at": "2026-12-09T03:00:00Z",
    "time": {
        "quota_weekday_min": 90,
        "quota_weekend_min": 120,
        "schedule": [
            "000000000000000011111111111111111111111111000000",
            "000000000000000011111111111111111111111111000000",
            "000000000000000011111111111111111111111111000000",
            "000000000000000011111111111111111111111111000000",
            "000000000000000011111111111111111111111111000000",
            "000000000000000000111111111111111111111111110000",
            "000000000000000000111111111111111111111111110000",
        ],
        "warn_before_min": [10, 5, 1],
        "grace_sec": 60,
        "idle_limit_sec": 300,
    },
    "apps": {
        "rules": [
            {
                "name": "game.exe",
                "sha256": "6ca5cab77e702c787b4c14b3d3bf26bad43da606be6eed04ab0b9720120ae081",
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

VALID_SIG = (
    "R23U/zTOO82gSuPAD60PfljxKx3NlMBogWY2mTBudEYO5TOpYzvmDkGcoNangzVFb1Qja9XyagXAFpG3dMoEDg=="
)
OTHER_KEY_SIG = (
    "Qw9Kom6bJW9603d2vL+fHjZk4wc7BV+bwbv6E8q5z42IMVbkdkXyCk9ZQCjqlL2zOblrM3o5B0f0LivHABj+BQ=="
)
OTHER_CHILD_SIG = (
    "6bluAL/XEprRQKAE2K/D7jy4jj50jVJPnIb1ZNxxFqEGcci6Ri6Pn899vTHOHD0hgysaflyizBXMm9kGHwZcAA=="
)
OLDER_VERSION_SIG = (
    "FaTIdessSlD2xjvev+lW32yiXzP59h5q4qgzFSx/ZNXIrpQs5ivK8rGpLznMYxM6/TIB7h2/ylJY2cHjAAMKBQ=="
)


def _clone_policy(**overrides) -> dict:
    cloned = json.loads(json.dumps(BASE_POLICY))
    for key, val in overrides.items():
        if key == "quota_weekday_min":
            cloned["time"]["quota_weekday_min"] = val
        else:
            cloned[key] = val
    return cloned


def build_dns_query(domain: str, qtype: int = 1, query_id: int = 0xBB22) -> bytes:
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    qname = dns_proxy.encode_dns_name(domain)
    return header + qname + struct.pack("!HH", qtype, 1)


@pytest.fixture(autouse=True)
def reset_proxy_state():
    dns_proxy.allowed = set()
    dns_proxy.blocked = set()
    dns_proxy.blocked_categories = set(dns_proxy.DEFAULT_BLOCKED_CATEGORIES)
    dns_proxy.safesearch_enabled = True
    dns_proxy.policy_version = None
    dns_proxy.clear_block_notifications()
    yield
    dns_proxy.allowed = set()
    dns_proxy.blocked = set()
    dns_proxy.blocked_categories = set(dns_proxy.DEFAULT_BLOCKED_CATEGORIES)
    dns_proxy.safesearch_enabled = True
    dns_proxy.policy_version = None
    dns_proxy.clear_block_notifications()


@pytest.mark.parametrize(
    ("case_name", "policy_obj", "sig", "expected_verdict"),
    [
        ("valid", _clone_policy(), VALID_SIG, "accept"),
        ("tampered_quota", _clone_policy(quota_weekday_min=600), VALID_SIG, "reject_signature"),
        ("signed_by_other_key", _clone_policy(), OTHER_KEY_SIG, "reject_signature"),
        ("other_child", _clone_policy(child_id=2), OTHER_CHILD_SIG, "reject_child"),
        ("older_version", _clone_policy(version=5), OLDER_VERSION_SIG, "reject_version"),
    ],
)
def test_ed25519_policy_signing_vectors_match_server_contract(
    case_name: str, policy_obj: dict, sig: str, expected_verdict: str
):
    """Kiểm chứng đủ 5 vector chữ ký Ed25519 chuẩn từ docs/policy_signing_vectors.json của Server."""
    envelope = {"policy": policy_obj, "sig": sig, "kid": "k1"}
    verdict, _ = dns_service.verify_signed_policy_envelope(
        envelope,
        public_key_pem=TEST_PUBLIC_KEY_PEM,
        expected_child_id=1,
        current_version=6,
    )
    assert verdict == expected_verdict, f"Sai kết quả ở trường hợp {case_name}"

    # Kiểm chứng trực tiếp cả nhánh RFC 8032 thuần Python (khi máy Windows sạch chưa cài cryptography)
    raw_pub = dns_service._extract_raw_ed25519_pubkey(TEST_PUBLIC_KEY_PEM)
    assert raw_pub is not None
    import base64

    raw_sig = base64.b64decode(sig)
    sig_ok = dns_service._ed25519_verify_rfc8032(
        raw_pub, raw_sig, dns_service.canonical_policy_bytes(policy_obj)
    )
    if case_name in ("tampered_quota", "signed_by_other_key"):
        assert sig_ok is False
    else:
        assert sig_ok is True


def test_heartbeat_policy_sync_token_refresh_and_revocation(tmp_path: Path):
    """Kiểm thử toàn trình Heartbeat -> Refresh Token 401 -> Tải /api/v1/policy -> Thu hồi 401."""
    creds_file = tmp_path / "device_credentials.json"
    cache_file = tmp_path / "dns_policy_cache.json"
    dns_service.save_device_credentials(
        {
            "device_id": "dev_test_01",
            "child_id": 1,
            "access_token": "expired_access_token",
            "refresh_token": "valid_refresh_token_1",
        },
        creds_file,
    )

    state = {
        "server_policy_version": 7,
        "valid_access": "fresh_access_token",
        "valid_refresh": "valid_refresh_token_1",
        "revoked": False,
        "policy_get_calls": 0,
        "heartbeat_calls": 0,
    }

    class MockServerHandler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, data: dict) -> None:
            raw = json.dumps(data).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))

            if self.path == "/api/v1/token/refresh":
                if state["revoked"]:
                    self._send_json(401, {"error": "revoked"})
                    return
                if body.get("refresh_token") == state["valid_refresh"]:
                    state["valid_access"] = "rotated_access_token_2"
                    state["valid_refresh"] = "rotated_refresh_token_2"
                    self._send_json(
                        200,
                        {
                            "device_id": "dev_test_01",
                            "child_id": 1,
                            "access_token": state["valid_access"],
                            "refresh_token": state["valid_refresh"],
                        },
                    )
                    return
                self._send_json(401, {"error": "invalid_token"})
                return

            if self.path == "/api/v1/heartbeat":
                state["heartbeat_calls"] += 1
                if state["revoked"]:
                    self._send_json(401, {"error": "revoked"})
                    return
                auth = self.headers.get("Authorization", "")
                if auth != f"Bearer {state['valid_access']}":
                    self._send_json(401, {"error": "token_expired"})
                    return
                self._send_json(
                    200,
                    {
                        "server_time": "2026-12-27T01:30:00Z",
                        "policy_version": state["server_policy_version"],
                        "commands": [],
                        "next_heartbeat_sec": 45,
                    },
                )

        def do_GET(self):
            if self.path == "/api/v1/policy":
                state["policy_get_calls"] += 1
                auth = self.headers.get("Authorization", "")
                if auth != f"Bearer {state['valid_access']}":
                    self._send_json(401, {"error": "token_expired"})
                    return
                self._send_json(
                    200,
                    {"policy": _clone_policy(), "sig": VALID_SIG, "kid": "k1"},
                )

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), MockServerHandler)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    try:
        syncer = dns_service.HeartbeatPolicySync(
            server_url=f"http://127.0.0.1:{port}",
            credentials_path=creds_file,
            public_key_pem=TEST_PUBLIC_KEY_PEM,
            cache_path=cache_file,
        )

        # 1. Lần sync đầu: access_token hết hạn -> tự refresh -> tải policy v7 -> chặn example.com
        assert syncer.sync_once() is True
        assert dns_proxy.policy_version == 7
        assert dns_proxy.is_blocked("example.com") is True
        assert syncer.next_heartbeat_sec == 45
        assert state["policy_get_calls"] == 1
        assert cache_file.exists()
        saved_creds = dns_service.load_device_credentials(creds_file)
        assert saved_creds is not None
        assert saved_creds["access_token"] == "rotated_access_token_2"

        # 2. Lần sync thứ hai: policy_version không đổi (v7 == v7) -> KHÔNG gọi lại GET /api/v1/policy
        assert syncer.sync_once() is True
        assert state["policy_get_calls"] == 1

        # 3. Phụ huynh thu hồi thiết bị (401 revoked) -> đánh dấu revoked nhưng VẪN GIỮ chặn example.com
        state["revoked"] = True
        assert syncer.sync_once() is False
        assert syncer.revoked is True
        assert dns_proxy.is_blocked("example.com") is True
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_dns_proxy_runtime_start_stop_and_external_service_hook(tmp_path: Path):
    """Kiểm thử vòng đời DNSProxyRuntime.start()/stop() nhúng vào Windows Service không treo cổng."""
    cache_file = tmp_path / "service_cache.json"
    runtime = dns_service.DNSProxyRuntime(
        dns_port=0,
        sinkhole_ip="127.0.0.1",
        block_page_port=0,
        cache_path=cache_file,
        sync_mode="external",
        manage_os_protection=False,
    )
    runtime.start()
    try:
        assert len(runtime.sockets) >= 1
        v4_sock = next(s for s in runtime.sockets if s.family == socket.AF_INET)
        bound_port = v4_sock.getsockname()[1]

        # Service của Minh đẩy gói policy v7 đã ký sang cho DNSProxyRuntime
        verdict, applied = runtime.apply_signed_envelope(
            {"policy": _clone_policy(), "sig": VALID_SIG, "kid": "k1"},
            public_key_pem=TEST_PUBLIC_KEY_PEM,
            expected_child_id=1,
        )
        assert verdict == "accept"
        assert applied is True
        assert cache_file.exists()

        # Gửi gói UDP DNS thật vào runtime đang chạy -> nhận Sinkhole cho example.com
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(2)
            client.sendto(
                build_dns_query("sub.example.com", query_id=0x6677), ("127.0.0.1", bound_port)
            )
            reply, _ = client.recvfrom(4096)
            assert struct.unpack("!H", reply[:2])[0] == 0x6677
            assert reply[-4:] == socket.inet_aton(dns_proxy.SINKHOLE)
    finally:
        runtime.stop()

    assert runtime.sockets == []
    assert runtime.http_server is None
