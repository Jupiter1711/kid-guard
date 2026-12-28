"""Tích hợp DNS Proxy vào Windows Service & đồng bộ luật qua Heartbeat /api/v1 (Sprint 2).

Cung cấp 3 thành phần phối hợp chặt chẽ với Server (Quốc Thắng) và Agent Service (Minh):
1. Xác thực chữ ký số Ed25519 (`verify_signed_policy_envelope`) theo chuẩn docs/API.md mục 2
   (dùng thư viện `cryptography` nếu có, kèm bộ kiểm chữ ký Ed25519 RFC 8032 thuần Python dự phòng
   để chạy được ngay trên máy Windows sạch không cần biên dịch C extension).
2. Bộ đồng bộ luật `HeartbeatPolicySync`: thay thế `GET /policy` cũ bằng quy trình chuẩn
   `POST /api/v1/heartbeat` (60s) -> phát hiện lệch `policy_version` -> `GET /api/v1/policy` ->
   tự động làm mới token (`POST /api/v1/token/refresh`) khi `401 token_expired`, giữ luật cũ khi
   `401 revoked`.
3. Bộ điều phối vòng đời `DNSProxyRuntime` (`start()` / `stop()` không treo cổng) và lớp dịch vụ
   Windows `OGKDNSService` (`pywin32`), cho phép chạy như dịch vụ độc lập hoặc nhúng trực tiếp vào
   Service chung của Minh (`sync_mode="external"`).
"""

import base64
import hashlib
import json
import os
import socket
import threading
import urllib.error
import urllib.request
from datetime import UTC, datetime
from http.server import ThreadingHTTPServer
from pathlib import Path

if __package__:
    from . import dns_guard, dns_proxy
else:
    import dns_guard
    import dns_proxy

DEFAULT_PUBKEY_FILE = Path(__file__).resolve().with_name("server_pub.pem")
DEFAULT_WATCHDOG_SECONDS = 30.0
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

# Hằng số toán học đường cong Twisted Edwards Ed25519 (IETF RFC 8032 mục 5.1)
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _ed_point_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return (e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P


def _ed_scalar_mult(scalar: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = (0, 1, 1, 0)
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            result = _ed_point_add(result, addend)
        addend = _ed_point_add(addend, addend)
        k >>= 1
    return result


def _ed_decode_point(raw: bytes) -> tuple[int, int, int, int] | None:
    if len(raw) != 32:
        return None
    num = int.from_bytes(raw, "little")
    y = num & ((1 << 255) - 1)
    x_sign = (num >> 255) & 1
    if y >= _P:
        return None
    y2 = (y * y) % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    x2 = (u * pow(v, _P - 2, _P)) % _P
    if x2 == 0:
        if x_sign:
            return None
        return 0, y, 1, 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != x_sign:
        x = _P - x
    return x, y, 1, (x * y) % _P


def _ed_encode_point(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    inv_z = pow(z, _P - 2, _P)
    px = (x * inv_z) % _P
    py = (y * inv_z) % _P
    encoded = py | ((px & 1) << 255)
    return encoded.to_bytes(32, "little")


_BX_Y = (4 * pow(5, _P - 2, _P)) % _P
_BASE_POINT = _ed_decode_point(_BX_Y.to_bytes(32, "little"))


def _extract_raw_ed25519_pubkey(pem_text: str) -> bytes | None:
    lines = [
        line.strip()
        for line in pem_text.strip().splitlines()
        if line.strip() and not line.strip().startswith("-----")
    ]
    if not lines:
        return None
    try:
        der = base64.b64decode("".join(lines), validate=True)
    except ValueError:
        return None
    if len(der) == 44 and der.startswith(_ED25519_SPKI_PREFIX):
        return der[12:]
    if len(der) == 32:
        return der
    return None


def _ed25519_verify_rfc8032(pub_bytes: bytes, sig_bytes: bytes, message: bytes) -> bool:
    if len(pub_bytes) != 32 or len(sig_bytes) != 64 or _BASE_POINT is None:
        return False
    r_bytes = sig_bytes[:32]
    s_int = int.from_bytes(sig_bytes[32:], "little")
    if s_int >= _L:
        return False
    a_point = _ed_decode_point(pub_bytes)
    r_point = _ed_decode_point(r_bytes)
    if a_point is None or r_point is None:
        return False
    digest = hashlib.sha512(r_bytes + pub_bytes + message).digest()
    k_int = int.from_bytes(digest, "little") % _L
    lhs = _ed_scalar_mult(s_int, _BASE_POINT)
    rhs = _ed_point_add(r_point, _ed_scalar_mult(k_int, a_point))
    return _ed_encode_point(lhs) == _ed_encode_point(rhs)


def canonical_policy_bytes(policy: dict) -> bytes:
    """Chuẩn hóa JSON chính sách y hệt phía Server để ký/kiểm chữ ký Ed25519."""
    return json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def verify_ed25519_signature(public_key_pem: str, signature_b64: str, payload: bytes) -> bool:
    try:
        sig_bytes = base64.b64decode(signature_b64, validate=True)
    except (ValueError, TypeError):
        return False
    if len(sig_bytes) != 64:
        return False

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key

        pub = load_pem_public_key(public_key_pem.encode("utf-8"))
        if not isinstance(pub, Ed25519PublicKey):
            return False
        pub.verify(sig_bytes, payload)
        return True
    except ImportError:
        raw_pub = _extract_raw_ed25519_pubkey(public_key_pem)
        if raw_pub is None:
            return False
        return _ed25519_verify_rfc8032(raw_pub, sig_bytes, payload)
    except (ValueError, TypeError, InvalidSignature):
        return False


def verify_signed_policy_envelope(
    envelope: dict,
    *,
    public_key_pem: str,
    expected_child_id: int | None = None,
    current_version: int | None = None,
) -> tuple[str, dict | None]:
    """Kiểm tra gói policy đã ký từ GET /api/v1/policy theo đúng 5 trường hợp docs/API.md mục 2.

    Trả về `(status, policy)` với `status` thuộc:
    - `"accept"`: chữ ký hợp lệ, đúng `child_id`, `version` mới hơn bản đang giữ.
    - `"unchanged"`: chữ ký hợp lệ, đúng `child_id`, `version` bằng bản đang giữ.
    - `"reject_signature"`: sai cấu trúc, sai khóa hoặc nội dung bị sửa sau khi ký.
    - `"reject_child"`: chữ ký đúng nhưng của `child_id` khác.
    - `"reject_version"`: chữ ký đúng nhưng `version` cũ hơn `current_version`.
    """
    if not isinstance(envelope, dict):
        return "reject_signature", None
    if "kid" in envelope and envelope.get("kid") != "k1":
        return "reject_signature", None
    policy = envelope.get("policy")
    sig = envelope.get("sig")
    if not isinstance(policy, dict) or not isinstance(sig, str):
        return "reject_signature", None

    payload = canonical_policy_bytes(policy)
    if not verify_ed25519_signature(public_key_pem, sig, payload):
        return "reject_signature", None

    if expected_child_id is not None and policy.get("child_id") != expected_child_id:
        return "reject_child", None

    version = policy.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 0:
        return "reject_signature", None

    if current_version is not None:
        if version < current_version:
            return "reject_version", None
        if version == current_version:
            return "unchanged", policy

    return "accept", policy


def default_credentials_path() -> Path:
    override = os.environ.get("OGK_DEVICE_CREDENTIALS")
    if override:
        return Path(override)
    program_data = os.environ.get("ProgramData")
    if program_data:
        return Path(program_data) / "OpenGuardKids" / "device_credentials.json"
    return Path(__file__).resolve().with_name("device_credentials.json")


def load_device_credentials(path: Path | None = None) -> dict | None:
    target = default_credentials_path() if path is None else path
    if not target.exists():
        return None
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    required = ("device_id", "child_id", "access_token", "refresh_token")
    if not isinstance(data, dict) or not all(k in data for k in required):
        return None
    return data


def save_device_credentials(creds: dict, path: Path | None = None) -> bool:
    target = default_credentials_path() if path is None else path
    return dns_proxy.save_policy_cache(creds, path=target)


class HeartbeatPolicySync:
    """Đồng bộ chính sách qua POST /api/v1/heartbeat + GET /api/v1/policy (kèm xoay vòng token)."""

    def __init__(
        self,
        *,
        server_url: str | None = None,
        credentials_path: Path | None = None,
        pubkey_path: Path = DEFAULT_PUBKEY_FILE,
        public_key_pem: str | None = None,
        cache_path: Path | None = None,
    ) -> None:
        self.server_url = (server_url or dns_proxy.SERVER).rstrip("/")
        if not self.server_url.startswith(("http://", "https://")):
            raise ValueError("server_url must start with http:// or https://")
        self.credentials_path = credentials_path or default_credentials_path()
        self.pubkey_path = pubkey_path
        self._inline_pubkey_pem = public_key_pem
        self.cache_path = cache_path
        self.next_heartbeat_sec: int = 60
        self.revoked: bool = False
        self._verified_version: int | None = None
        self._verified_child_id: int | None = None

    def _get_public_key_pem(self) -> str | None:
        if self._inline_pubkey_pem:
            return self._inline_pubkey_pem
        if self.pubkey_path.exists():
            try:
                return self.pubkey_path.read_text(encoding="utf-8")
            except OSError:
                return None
        return None

    def _request_json(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        bearer_token: str | None = None,
    ) -> tuple[int, dict]:
        url = f"{self.server_url}{path}"
        raw_body = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(url, data=raw_body, method=method)  # noqa: S310
        if raw_body is not None:
            req.add_header("Content-Type", "application/json")
        if bearer_token:
            req.add_header("Authorization", f"Bearer {bearer_token}")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            try:
                err_payload = json.loads(err.read().decode("utf-8"))
            except (ValueError, OSError):
                err_payload = {"error": "http_error"}
            return err.code, err_payload

    def _refresh_tokens(self, creds: dict) -> dict | None:
        status, payload = self._request_json(
            "POST",
            "/api/v1/token/refresh",
            body={
                "device_id": creds["device_id"],
                "refresh_token": creds["refresh_token"],
            },
        )
        if status == 200 and "access_token" in payload and "refresh_token" in payload:
            updated = dict(creds)
            updated["access_token"] = payload["access_token"]
            updated["refresh_token"] = payload["refresh_token"]
            if "child_id" in payload:
                updated["child_id"] = payload["child_id"]
            save_device_credentials(updated, self.credentials_path)
            return updated
        if status == 401 and payload.get("error") == "revoked":
            self.revoked = True
            dns_proxy.log("device revoked by parent; keeping cached policy active")
        return None

    def _authorized_call(
        self,
        creds: dict,
        method: str,
        path: str,
        body: dict | None = None,
    ) -> tuple[int, dict, dict]:
        status, payload = self._request_json(
            method, path, body=body, bearer_token=creds["access_token"]
        )
        if status == 401 and payload.get("error") == "token_expired":
            refreshed = self._refresh_tokens(creds)
            if refreshed is not None:
                status, payload = self._request_json(
                    method, path, body=body, bearer_token=refreshed["access_token"]
                )
                return status, payload, refreshed
        elif status == 401 and payload.get("error") == "revoked":
            self.revoked = True
            dns_proxy.log("device revoked by parent; keeping cached policy active")
        return status, payload, creds

    def sync_once(self, *, used_sec_today: int = 0, state: str = "active") -> bool:
        """Thực hiện 1 chu kỳ Heartbeat -> nếu có version mới thì tải & xác thực /api/v1/policy."""
        if self.revoked:
            return False
        creds = load_device_credentials(self.credentials_path)
        if creds is None:
            return False

        current_ver = 0 if dns_proxy.policy_version is None else dns_proxy.policy_version
        hb_body = {
            "policy_version": current_ver,
            "used_sec_today": used_sec_today,
            "state": state,
            "agent_time": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "acked_commands": [],
        }
        status, hb_resp, creds = self._authorized_call(creds, "POST", "/api/v1/heartbeat", hb_body)
        if status != 200:
            return False

        next_sec = hb_resp.get("next_heartbeat_sec")
        if isinstance(next_sec, int) and next_sec >= 5:
            self.next_heartbeat_sec = next_sec

        remote_ver = hb_resp.get("policy_version")
        if not isinstance(remote_ver, int) or remote_ver <= current_ver:
            return True

        pol_status, envelope, _ = self._authorized_call(creds, "GET", "/api/v1/policy")
        if pol_status != 200:
            return False

        pubkey_pem = self._get_public_key_pem()
        if not pubkey_pem:
            dns_proxy.log("missing server_pub.pem; cannot verify /api/v1/policy")
            return False

        child_id = int(creds["child_id"])
        baseline = (
            self._verified_version
            if self._verified_child_id is not None and self._verified_child_id == child_id
            else None
        )
        verdict, verified_policy = verify_signed_policy_envelope(
            envelope,
            public_key_pem=pubkey_pem,
            expected_child_id=child_id,
            current_version=baseline,
        )
        if verdict == "accept" and verified_policy is not None:
            applied = dns_proxy.apply_policy(
                verified_policy, persist=True, cache_path=self.cache_path, force=True
            )
            if applied:
                self._verified_child_id = child_id
                self._verified_version = verified_policy["version"]
            return applied
        if verdict != "unchanged":
            dns_proxy.log(f"rejected /api/v1/policy envelope: {verdict}")
            return False
        return True


class DNSProxyRuntime:
    """Quản lý vòng đời đa luồng (start / stop sạch sẽ) của DNS Proxy để nhúng vào Windows Service.

    Cách phối hợp với Service chung của Minh:
    - Chế độ chung Service (`sync_mode="external"`): Minh quản lý vòng lặp Heartbeat duy nhất của
      thiết bị và gọi `runtime.apply_signed_envelope(envelope, expected_child_id=...)` mỗi khi
      `policy_version` tăng.
    - Chế độ tự đồng bộ (`sync_mode="auto"`): Nếu máy đã ghép đôi (`device_credentials.json`),
      tự động đồng bộ qua `POST /api/v1/heartbeat` mỗi 60s; nếu chưa ghép đôi (môi trường lab cũ),
      tự lùi về `GET /policy` để tương thích ngược.
    """

    def __init__(
        self,
        *,
        dns_port: int | None = None,
        sinkhole_ip: str | None = None,
        block_page_port: int | None = None,
        cache_path: Path | None = None,
        agent_db_path: Path | None = None,
        upstream_ip: str | None = None,
        sync_mode: str = "auto",
        heartbeat_sync: HeartbeatPolicySync | None = None,
        manage_os_protection: bool = False,
        watchdog_interval_sec: float = DEFAULT_WATCHDOG_SECONDS,
    ) -> None:
        self.dns_port = dns_proxy.DNS_PORT if dns_port is None else dns_port
        self.sinkhole_ip = dns_proxy.SINKHOLE if sinkhole_ip is None else sinkhole_ip
        self.block_page_port = (
            dns_proxy.BLOCK_PAGE_PORT if block_page_port is None else block_page_port
        )
        self.cache_path = cache_path
        self.agent_db_path = agent_db_path
        self.upstream_ip = upstream_ip
        self.sync_mode = sync_mode
        self.heartbeat_sync = heartbeat_sync or HeartbeatPolicySync(cache_path=cache_path)
        self.manage_os_protection = manage_os_protection
        self.watchdog_interval_sec = max(0.01, float(watchdog_interval_sec))

        self.stop_event = threading.Event()
        self.sockets: list[socket.socket] = []
        self.http_server: ThreadingHTTPServer | None = None
        self._threads: list[threading.Thread] = []
        self._started = False
        self._os_protection_enabled = False
        self._verified_version: int | None = None
        self._verified_child_id: int | None = None

    def apply_signed_envelope(
        self,
        envelope: dict,
        *,
        public_key_pem: str,
        expected_child_id: int | None = None,
    ) -> tuple[str, bool]:
        """Điểm nối trực tiếp cho Agent Service của Minh truyền gói policy đã ký sang DNS Proxy.

        Chỉ so sánh chống hạ cấp `version` khi cùng `child_id`. Nếu cache cũ không rõ của bé nào
        (`policy_child_id is None`) hoặc thiết bị vừa ghép sang bé khác, bỏ qua `version` cũ để
        tránh kẹt vĩnh viễn ở luật cũ.
        """
        raw_policy = envelope.get("policy") if isinstance(envelope, dict) else None
        raw_cid = raw_policy.get("child_id") if isinstance(raw_policy, dict) else None
        target_child_id = (
            expected_child_id
            if expected_child_id is not None
            else (raw_cid if type(raw_cid) is int else None)
        )

        same_verified_child = (
            target_child_id is not None
            and self._verified_child_id is not None
            and self._verified_child_id == target_child_id
        )
        if same_verified_child:
            baseline: int | None = self._verified_version
        elif (
            target_child_id is not None
            and dns_proxy.policy_child_id is not None
            and dns_proxy.policy_child_id == target_child_id
        ):
            baseline = dns_proxy.policy_version
        else:
            baseline = None

        verdict, policy = verify_signed_policy_envelope(
            envelope,
            public_key_pem=public_key_pem,
            expected_child_id=expected_child_id,
            current_version=baseline,
        )
        if policy is not None and (
            verdict == "accept" or (verdict == "unchanged" and not same_verified_child)
        ):
            applied = dns_proxy.apply_policy(
                policy, persist=True, cache_path=self.cache_path, force=True
            )
            if applied:
                cid = policy.get("child_id")
                self._verified_child_id = cid if type(cid) is int else target_child_id
                self._verified_version = policy["version"]
                return "accept", True
        return verdict, False

    def _sync_from_agent_db(self) -> bool:
        """Nếu máy đã ghép đôi qua `agent.db` (Minh's `device.py`), áp dụng gói luật đã ký Ed25519."""
        saved = dns_proxy.read_agent_db_settings(self.agent_db_path)
        device_info = saved.get("device")
        if not isinstance(device_info, dict):
            return False

        envelope = saved.get("signed")
        child_id = device_info.get("child_id")
        if not isinstance(envelope, dict) or type(child_id) is not int:
            return True

        pubkey_pem = self.heartbeat_sync._get_public_key_pem()
        if not pubkey_pem:
            dns_proxy.log("missing server_pub.pem; cannot verify signed policy in agent.db")
            return True

        verdict, _ = self.apply_signed_envelope(
            envelope,
            public_key_pem=pubkey_pem,
            expected_child_id=child_id,
        )
        if verdict not in ("accept", "unchanged"):
            dns_proxy.log(f"rejected signed policy from agent.db: {verdict}")
        return True

    def _sync_loop(self) -> None:
        while not self.stop_event.is_set():
            wait_sec = dns_proxy.POLL_SECONDS
            if self.sync_mode in ("auto", "heartbeat"):
                if self._sync_from_agent_db():
                    wait_sec = dns_proxy.POLL_SECONDS
                else:
                    creds = load_device_credentials(self.heartbeat_sync.credentials_path)
                    if creds is not None:
                        try:
                            self.heartbeat_sync.sync_once()
                        except OSError as error:
                            dns_proxy.log(f"heartbeat sync error ({error}), keeping cached policy")
                        wait_sec = self.heartbeat_sync.next_heartbeat_sec
                    elif self.sync_mode == "auto":
                        try:
                            url = f"{self.heartbeat_sync.server_url}/policy"
                            with urllib.request.urlopen(url, timeout=5) as resp:  # noqa: S310
                                legacy_policy = json.loads(resp.read().decode("utf-8"))
                            dns_proxy.apply_policy(
                                legacy_policy, persist=True, cache_path=self.cache_path
                            )
                        except (OSError, ValueError) as error:
                            dns_proxy.log(
                                f"cannot reach legacy /policy ({error}), keeping last policy"
                            )
            self.stop_event.wait(wait_sec)

    def _watchdog_loop(self) -> None:
        """Luồng riêng canh gác khôi phục DNS Loopback (chạy cả khi sync_mode='external')."""
        while not self.stop_event.wait(self.watchdog_interval_sec):
            if self._os_protection_enabled:
                try:
                    dns_guard.ensure_loopback_dns()
                except Exception as error:
                    dns_proxy.log(f"DNS watchdog error ({error})")

    def _cleanup(self) -> None:
        self.stop_event.set()
        if self.http_server is not None:
            try:
                self.http_server.shutdown()
                self.http_server.server_close()
            except OSError:
                pass
            self.http_server = None
        for sock in self.sockets:
            try:
                sock.close()
            except OSError:
                pass
        self.sockets.clear()
        for thread in self._threads:
            thread.join(timeout=2)
        self._threads.clear()
        if self._os_protection_enabled:
            dns_guard.disable_all_protections()
            self._os_protection_enabled = False
        self._started = False

    def start(self) -> None:
        if self._started:
            return
        self.stop_event.clear()
        if not self._sync_from_agent_db():
            dns_proxy.load_cached_policy(self.cache_path)

        # Phát hiện DNS Upstream thật của hệ điều hành TRƯỚC khi đổi card mạng sang 127.0.0.1
        resolved_upstream: str | None = None
        if self.manage_os_protection:
            resolved_upstream = dns_guard.resolve_upstream_dns(
                upstream_ip=self.upstream_ip, fallback=dns_proxy.UPSTREAM[0]
            )
            dns_proxy.UPSTREAM = (resolved_upstream, dns_proxy.UPSTREAM[1])

        try:
            # 1. Mở socket UDP DNS (cổng 53) & khởi chạy luồng lắng nghe TRƯỚC khi đổi DNS hệ thống
            self.sockets = dns_proxy.bind_dns_sockets(port=self.dns_port)
            for idx, sock in enumerate(self.sockets):
                udp_thread = threading.Thread(
                    target=dns_proxy.serve_udp_socket,
                    args=(sock, self.stop_event),
                    name=f"ogk-dns-udp-{idx}",
                    daemon=True,
                )
                udp_thread.start()
                self._threads.append(udp_thread)

            # 2. Mở HTTP BlockPage theo chế độ an toàn (cổng 80 bận vẫn giữ DNS cổng 53 thông mạng)
            try:
                self.http_server = ThreadingHTTPServer(
                    (self.sinkhole_ip, self.block_page_port), dns_proxy.BlockPage
                )
            except OSError as error:
                dns_proxy.log(
                    f"block page http://{self.sinkhole_ip}:{self.block_page_port} unavailable "
                    f"({error}); continuing DNS proxy without HTTP block page"
                )
                self.http_server = None
            else:
                http_thread = threading.Thread(
                    target=self.http_server.serve_forever, name="ogk-dns-http", daemon=True
                )
                http_thread.start()
                self._threads.append(http_thread)

            # 3. CHỈ bật đổi DNS Loopback & Firewall SAU KHI socket UDP 53 đã lắng nghe thành công
            if self.manage_os_protection:
                status = dns_guard.enable_all_protections(upstream_ip=resolved_upstream)
                self._os_protection_enabled = bool(
                    status.get("dns") or status.get("firewall") or status.get("browser_doh_policy")
                )
                if not status.get("dns"):
                    raise OSError(f"OS DNS loopback protection failed: {status}")
                watchdog_thread = threading.Thread(
                    target=self._watchdog_loop, name="ogk-dns-watchdog", daemon=True
                )
                watchdog_thread.start()
                self._threads.append(watchdog_thread)

            if self.sync_mode != "external":
                sync_thread = threading.Thread(
                    target=self._sync_loop, name="ogk-dns-sync", daemon=True
                )
                sync_thread.start()
                self._threads.append(sync_thread)
        except Exception:
            self._cleanup()
            raise

        self._started = True

    def stop(self) -> None:
        if not self._started and not self._os_protection_enabled and not self.sockets:
            return
        self._cleanup()


try:
    import servicemanager
    import win32event
    import win32service
    import win32serviceutil

    class OGKDNSService(win32serviceutil.ServiceFramework):
        """Windows Service chính thức chạy dưới LocalSystem (dùng pywin32)."""

        _svc_name_ = "OGKDNSProxy"
        _svc_display_name_ = "OpenGuard Kids DNS Proxy Service"
        _svc_description_ = (
            "Dịch vụ lọc tên miền cục bộ, cưỡng chế SafeSearch và bảo vệ an toàn NT6 cho trẻ em."
        )

        def __init__(self, args):
            win32serviceutil.ServiceFramework.__init__(self, args)
            self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
            self.runtime = DNSProxyRuntime(manage_os_protection=True)

        def SvcDoRun(self):
            servicemanager.LogInfoMsg("OGKDNSProxy: Service starting")
            self.runtime.start()
            servicemanager.LogInfoMsg("OGKDNSProxy: Service running")
            win32event.WaitForSingleObject(self.hWaitStop, win32event.INFINITE)
            servicemanager.LogInfoMsg("OGKDNSProxy: Service stopped")

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self.runtime.stop()
            win32event.SetEvent(self.hWaitStop)

        SvcShutdown = SvcStop

except ImportError:
    OGKDNSService = None  # type: ignore[assignment,misc]


def main() -> None:
    if OGKDNSService is None:
        raise RuntimeError(
            "Cần cài đặt pywin32 (`pip install pywin32`) trên Windows để đăng ký Windows Service."
        )
    win32serviceutil.HandleCommandLine(OGKDNSService)


if __name__ == "__main__":
    main()
