import base64
import ctypes
import json
import socket
import struct
import subprocess
import sys
from pathlib import Path
from queue import SimpleQueue
from unittest.mock import MagicMock, Mock, patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

with (
    patch.dict(
        sys.modules,
        {m: Mock() for m in ["pywintypes", "servicemanager", "win32ts", "win32service"]}
        | {"win32serviceutil": Mock(ServiceFramework=object)},
    ),
    patch.object(ctypes, "windll", Mock(), create=True),
):
    from agent import cache, dns_guard, dns_proxy, dns_service, service


def _build_dns_query(domain: str, qtype: int = 1, query_id: int = 0x4142) -> bytes:
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    qname = dns_proxy.encode_dns_name(domain)
    return header + qname + struct.pack("!HH", qtype, 1)


def _sign_policy(priv: Ed25519PrivateKey, policy: dict) -> dict:
    raw = json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return {
        "policy": policy,
        "sig": base64.b64encode(priv.sign(raw)).decode("ascii"),
        "kid": "k1",
    }


@pytest.fixture(autouse=True)
def _reset_dns_globals():
    orig_upstream = dns_proxy.UPSTREAM
    dns_proxy.allowed = set()
    dns_proxy.blocked = set()
    dns_proxy.blocked_categories = set(dns_proxy.DEFAULT_BLOCKED_CATEGORIES)
    dns_proxy.safesearch_enabled = True
    dns_proxy.policy_version = None
    dns_proxy.verified_paired_version = None
    dns_proxy.clear_block_notifications()
    yield
    dns_proxy.UPSTREAM = orig_upstream
    dns_proxy.allowed = set()
    dns_proxy.blocked = set()
    dns_proxy.blocked_categories = set(dns_proxy.DEFAULT_BLOCKED_CATEGORIES)
    dns_proxy.safesearch_enabled = True
    dns_proxy.policy_version = None
    dns_proxy.verified_paired_version = None
    dns_proxy.clear_block_notifications()


def test_kids_service_creates_external_dns_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """KidsService.SvcDoRun phải khởi tạo DNSProxyRuntime(sync_mode='external') và truyền vào run."""
    db_path = tmp_path / "service_dns.db"
    store = service.Store(db_path)
    store.put("usage", {"used_seconds": 12})
    monkeypatch.setattr(service, "DATABASE", db_path)
    monkeypatch.setattr(service, "load_state", lambda _: {})
    monkeypatch.setattr(service, "TOKEN_PATH", Mock())

    worker = service.KidsService.__new__(service.KidsService)
    worker.stop = service.threading.Event()
    with (
        patch.object(service, "serve") as mock_serve,
        patch.object(service, "run") as mock_run,
        patch("agent.network.watch_adapters"),
    ):
        worker.SvcDoRun()
        mock_serve.assert_called_once()
        mock_run.assert_called_once()
        runtime = mock_run.call_args.kwargs["dns_runtime"]
        assert isinstance(runtime, dns_service.DNSProxyRuntime)
        assert runtime.sync_mode == "external"
        assert runtime.manage_os_protection is True


def test_service_run_embeds_dns_runtime_applies_signed_envelope_and_records_blocks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """service.run chạy DNSProxyRuntime(sync_mode='external'), gọi apply_signed_envelope và nối Tray/Store."""
    priv = Ed25519PrivateKey.generate()
    pub_pem = (
        priv.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("utf-8")
    )
    key_file = tmp_path / "server_pub.pem"
    key_file.write_text(pub_pem, encoding="utf-8")
    monkeypatch.setattr(service.device_mod, "KEY", key_file)

    cache_file = tmp_path / "dns_policy_cache.json"
    # Giả lập tệp JSON cache cục bộ cùng version=3 nhưng bị sửa rỗng blocked_domains trước khi khởi động
    cache_file.write_text(
        json.dumps({"version": 3, "web": {"blocked_domains": []}}), encoding="utf-8"
    )

    v3_policy = {
        "child_id": 1,
        "version": 3,
        "quota_minutes": 90,
        "web": {
            "blocked_domains": ["startup-block.example"],
            "allowed_domains": [],
            "blocked_categories": ["social", "game", "adult"],
            "safesearch": True,
        },
    }
    v4_policy = {
        "child_id": 1,
        "version": 4,
        "quota_minutes": 90,
        "web": {
            "blocked_domains": ["startup-block.example", "hot-reload.example"],
            "allowed_domains": [],
            "blocked_categories": ["social", "game", "adult"],
            "safesearch": True,
        },
    }
    v3_env = _sign_policy(priv, v3_policy)
    v4_env = _sign_policy(priv, v4_policy)

    store = service.Store(tmp_path / "agent.db")
    store.put(
        "device",
        {
            "child_id": 1,
            "device_id": "dev-01",
            "access_token": "tok-a",
            "refresh_token": "tok-r",
        },
    )
    store.put("server", "http://127.0.0.1:8000")
    store.put("signed", v3_env)

    dev = service.Device(store)
    monkeypatch.setattr(dev, "sync", lambda _controller: None)
    controller = service.Controller({"day": "2026-12-28", "policy": v3_policy})
    monkeypatch.setattr(service, "active_child", lambda: None)
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)

    runtime = dns_service.DNSProxyRuntime(
        dns_port=0,
        sinkhole_ip="127.0.0.1",
        block_page_port=0,
        cache_path=cache_file,
        sync_mode="external",
        manage_os_protection=False,
    )
    ipc = Mock(pulse=0)
    step = {"n": 0}

    def on_wait(_delay):
        step["n"] += 1
        if step["n"] == 1:
            # Ngay tick 1: bản ký Ed25519 v3 phải ghi đè bản JSON cache v3 chưa xác thực và chặn UDP thật
            assert dns_proxy.policy_version == 3
            assert dns_proxy.is_blocked("startup-block.example") is True
            v4_sock = next(s for s in runtime.sockets if s.family == socket.AF_INET)
            port = v4_sock.getsockname()[1]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(2)
                client.sendto(
                    _build_dns_query("sub.startup-block.example", query_id=0x5152),
                    ("127.0.0.1", port),
                )
                reply, _ = client.recvfrom(4096)
                assert struct.unpack("!H", reply[:2])[0] == 0x5152
                assert reply[-4:] == socket.inet_aton(dns_proxy.SINKHOLE)
            # Giả lập Device.sync vừa nhận gói policy mới v4 từ Server
            store.put("signed", v4_env)
            dev.signed_envelope = v4_env
        else:
            assert dns_proxy.policy_version == 4
            assert dns_proxy.is_blocked("hot-reload.example") is True
            controller.stop.set()

    monkeypatch.setattr(controller.stop, "wait", on_wait)
    service.run(
        controller,
        store,
        ipc,
        dev,
        saved_time="2026-12-28T10:00:00+07:00",
        dns_runtime=runtime,
    )

    # Socket phải đóng sạch sẽ sau khi service.run kết thúc
    assert runtime.sockets == []
    assert runtime.http_server is None
    # IPC status phải mang thông báo tiếng Việt thân thiện cho Tray hiển thị (NT4 / D2)
    assert "startup-block.example" in ipc.status["notice"]
    # Thống kê chặn trong ngày cho màn hình "Hôm nay em đã dùng gì?" (NT5) và hàng đợi sự kiện (NT2: chỉ miền cấp 2)
    assert store.summary("2026-12-28") == {"Web: startup-block.example": 1}
    pending = store.pending()
    assert len(pending) == 1
    assert pending[0]["kind"] == "blocked_domain"
    assert pending[0]["detail"] == {
        "subject": "startup-block.example",
        "reason": "blocked_domains",
        "policy_version": 3,
    }
    api_item = cache.api_event(pending[0], server_date=None)
    assert api_item["type"] == "blocked_domain"
    assert api_item["subject"] == "startup-block.example"
    assert api_item["policy_version"] == 3


def test_paused_tray_suppresses_dns_activity_logging_while_keeping_blocking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Tuân thủ NT1: khi Tray hỏng (paused=True), DNS vẫn chặn nhưng ngừng ghi lịch sử tên miền."""
    store = service.Store(tmp_path / "paused_dns.db")
    store.set_paused(True)
    controller = service.Controller(
        {
            "day": "2026-12-28",
            "policy": {"version": 2, "quota_minutes": 90, "blocked_domains": ["paused.example"]},
        }
    )
    monkeypatch.setattr(service, "active_child", lambda: None)
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)
    monkeypatch.setattr(controller, "poll_loop", lambda: None)

    runtime = dns_service.DNSProxyRuntime(
        dns_port=0,
        sinkhole_ip="127.0.0.1",
        block_page_port=0,
        cache_path=tmp_path / "cache.json",
        sync_mode="external",
        manage_os_protection=False,
    )

    def on_wait(_delay):
        v4_sock = next(s for s in runtime.sockets if s.family == socket.AF_INET)
        port = v4_sock.getsockname()[1]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(2)
            client.sendto(_build_dns_query("www.paused.example"), ("127.0.0.1", port))
            reply, _ = client.recvfrom(4096)
            assert reply[-4:] == socket.inet_aton(dns_proxy.SINKHOLE)
        controller.stop.set()

    monkeypatch.setattr(controller.stop, "wait", on_wait)
    ipc = Mock(pulse=0)
    service.run(
        controller,
        store,
        ipc,
        paused=True,
        saved_time="2026-12-28T10:00:00+07:00",
        dns_runtime=runtime,
    )

    assert store.summary("2026-12-28") == {}
    assert store.pending() == []


def test_service_rejects_wrong_child_dns_envelope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Gói policy ký cho child_id khác bị DNSProxyRuntime từ chối và ghi cảnh báo SCM."""
    priv = Ed25519PrivateKey.generate()
    pub_pem = (
        priv.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("utf-8")
    )
    wrong_child_env = _sign_policy(
        priv,
        {
            "child_id": 99,
            "version": 5,
            "quota_minutes": 60,
            "web": {"blocked_domains": ["wrong-child.example"]},
        },
    )

    store = service.Store(tmp_path / "wrong_child.db")
    fake_device = Mock(
        inbox=SimpleQueue(),
        cached=({"version": 1}, None),
        tokens={"child_id": 1},
        public_key_pem=pub_pem,
        signed_envelope=wrong_child_env,
        sync=lambda _c: None,
    )
    controller = service.Controller({"day": "2026-12-28"})
    monkeypatch.setattr(service, "active_child", lambda: None)
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)
    monkeypatch.setattr(controller.stop, "wait", lambda _: controller.stop.set())

    runtime = dns_service.DNSProxyRuntime(
        dns_port=0,
        sinkhole_ip="127.0.0.1",
        block_page_port=0,
        cache_path=tmp_path / "cache.json",
        sync_mode="external",
        manage_os_protection=False,
    )
    service.run(
        controller,
        store,
        Mock(pulse=0),
        fake_device,
        saved_time="2026-12-28T10:00:00+07:00",
        dns_runtime=runtime,
    )

    assert dns_proxy.is_blocked("wrong-child.example") is False


def test_paired_agent_db_policy_v1_overrides_higher_unsigned_legacy_cache(tmp_path: Path):
    """Sửa lỗi review #2: máy đã ghép đôi (agent.db) phải áp luật ký v1 dù cache cũ v5 chưa ký."""
    priv = Ed25519PrivateKey.generate()
    pub_pem = (
        priv.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("utf-8")
    )
    key_file = tmp_path / "server_pub.pem"
    key_file.write_text(pub_pem, encoding="utf-8")

    # Giả lập cache legacy /policy v5 chưa ký không chặn tên miền nào
    cache_file = tmp_path / "dns_policy_cache.json"
    cache_file.write_text(
        json.dumps({"version": 5, "blocked_domains": []}),
        encoding="utf-8",
    )
    assert dns_proxy.load_cached_policy(cache_file) is True
    assert dns_proxy.policy_version == 5
    assert dns_proxy.is_blocked("parent-paired.example") is False

    # Sau khi ghép đôi: agent.db lưu device + gói policy v1 có chữ ký Ed25519 của phụ huynh
    db_path = tmp_path / "agent.db"
    store = service.Store(db_path)
    store.put("device", {"child_id": 1, "device_id": "dev-01", "access_token": "a"})
    v1_policy = {
        "child_id": 1,
        "version": 1,
        "quota_minutes": 90,
        "web": {
            "blocked_domains": ["parent-paired.example"],
            "allowed_domains": [],
            "blocked_categories": ["social", "game", "adult"],
            "safesearch": True,
        },
    }
    store.put("signed", _sign_policy(priv, v1_policy))

    # 1. Kiểm thử đường dẫn dns_proxy độc lập đọc trực tiếp từ agent.db
    is_paired, applied = dns_proxy.sync_paired_policy_from_agent_db(
        db_path, pubkey_path=key_file, persist=True, cache_path=cache_file
    )
    assert is_paired is True
    assert applied is True
    assert dns_proxy.policy_version == 1
    assert dns_proxy.is_blocked("sub.parent-paired.example") is True

    # 2. Kiểm thử poll_policy(use_agent_db=True) KHÔNG được lùi về gọi legacy GET /policy
    with (
        patch.object(dns_proxy.urllib.request, "urlopen") as mock_urlopen,
        patch.object(dns_proxy.time, "sleep", side_effect=StopIteration),
        pytest.raises(StopIteration),
    ):
        dns_proxy.poll_policy(
            persist=False, use_agent_db=True, agent_db_path=db_path, pubkey_path=key_file
        )
    mock_urlopen.assert_not_called()

    # 3. Kiểm thử DNSProxyRuntime(sync_mode='auto') tự nạp luật đã ký từ agent.db lúc khởi động
    dns_proxy.blocked = set()
    dns_proxy.policy_version = 9
    runtime = dns_service.DNSProxyRuntime(
        dns_port=0,
        sinkhole_ip="127.0.0.1",
        block_page_port=0,
        cache_path=cache_file,
        agent_db_path=db_path,
        sync_mode="external",
        heartbeat_sync=dns_service.HeartbeatPolicySync(pubkey_path=key_file, cache_path=cache_file),
        manage_os_protection=False,
    )
    runtime.start()
    try:
        assert dns_proxy.policy_version == 1
        assert dns_proxy.is_blocked("parent-paired.example") is True
    finally:
        runtime.stop()


def test_runtime_never_touches_os_dns_when_port_53_bind_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Sửa lỗi review #3a: nếu mở cổng 53 thất bại, TUYỆT ĐỐI không đổi DNS/Firewall (tránh mất mạng)."""
    monkeypatch.setattr(dns_guard, "resolve_upstream_dns", lambda **_kw: "192.168.1.1")
    enable_mock = Mock()
    disable_mock = Mock()
    monkeypatch.setattr(dns_guard, "enable_all_protections", enable_mock)
    monkeypatch.setattr(dns_guard, "disable_all_protections", disable_mock)
    monkeypatch.setattr(
        dns_proxy, "bind_dns_sockets", Mock(side_effect=OSError("Port 53 already in use"))
    )

    runtime = dns_service.DNSProxyRuntime(
        dns_port=53,
        sinkhole_ip="127.0.0.1",
        block_page_port=0,
        cache_path=tmp_path / "cache.json",
        sync_mode="external",
        manage_os_protection=True,
    )
    with pytest.raises(OSError, match="Port 53"):
        runtime.start()

    enable_mock.assert_not_called()
    disable_mock.assert_not_called()
    assert runtime.sockets == []


def test_runtime_keeps_dns_alive_when_block_page_port_80_is_busy_and_detects_real_upstream(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Sửa lỗi review #3b/3c: cổng 80 bận không làm sập DNS cổng 53, tự nhận DNS Wi-Fi thật (không hardcode 10.0.2.3)."""
    order: list[str] = []
    real_bind = dns_proxy.bind_dns_sockets

    def tracked_bind(*, port=None):
        order.append("bind_udp")
        return real_bind(port=port)

    def tracked_enable(*, upstream_ip=None, **_kw):
        order.append(f"enable_os:{upstream_ip}")
        return {"dns": True, "firewall": True, "browser_doh_policy": True}

    disable_mock = Mock(return_value={"firewall": True, "browser_doh_policy": True, "dns": True})
    monkeypatch.setattr(dns_proxy, "bind_dns_sockets", tracked_bind)
    monkeypatch.setattr(
        dns_service, "ThreadingHTTPServer", Mock(side_effect=OSError("Port 80 in use"))
    )
    monkeypatch.setattr(dns_guard, "resolve_upstream_dns", lambda **_kw: "192.168.1.1")
    monkeypatch.setattr(dns_guard, "enable_all_protections", tracked_enable)
    monkeypatch.setattr(dns_guard, "disable_all_protections", disable_mock)

    runtime = dns_service.DNSProxyRuntime(
        dns_port=0,
        sinkhole_ip="127.0.0.1",
        block_page_port=80,
        cache_path=tmp_path / "cache.json",
        sync_mode="external",
        manage_os_protection=True,
    )
    runtime.start()
    try:
        assert order == ["bind_udp", "enable_os:192.168.1.1"]
        assert dns_proxy.UPSTREAM == ("192.168.1.1", 53)
        assert runtime.http_server is None
        assert len(runtime.sockets) >= 1
    finally:
        runtime.stop()

    disable_mock.assert_called_once()


def test_resolve_upstream_dns_detects_and_persists_real_adapter_dns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Phát hiện DNS thật của card mạng đang chạy và khôi phục lại được sau khi đã trỏ về 127.0.0.1."""
    monkeypatch.delenv("OGK_UPSTREAM", raising=False)
    state_file = tmp_path / "dns_upstream.json"

    def fake_detect_wifi(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 0, "192.168.50.1\n", "")

    resolved = dns_guard.resolve_upstream_dns(runner=fake_detect_wifi, state_path=state_file)
    assert resolved == "192.168.50.1"
    assert state_file.exists()

    # Sau khi card mạng đã đổi sang 127.0.0.1 (không còn IP ngoài), vẫn khôi phục đúng 192.168.50.1 từ state_file
    def fake_only_loopback(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 0, "", "")

    recovered = dns_guard.resolve_upstream_dns(runner=fake_only_loopback, state_path=state_file)
    assert recovered == "192.168.50.1"


def test_enable_all_protections_rolls_back_firewall_on_partial_failure():
    """Nếu dựng tường lửa thất bại giữa chừng, tự động gỡ sạch luật OGK tránh khóa mạng cục bộ."""
    executed: list[list[str]] = []

    def fake_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        executed.append(cmd)
        # Giả lập bước add rule thứ 4 bị lỗi quyền/cú pháp
        if "add" in cmd and any("OGK-Block-Bypass-DNS-UDP-53" in part for part in cmd):
            return subprocess.CompletedProcess(cmd, 1, "", "failed")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    status = dns_guard.enable_all_protections(
        upstream_ip="10.0.2.3", runner=fake_runner, reg_module=MagicMock()
    )
    assert status["dns"] is True
    assert status["firewall"] is False
    # Phải có lời gọi delete rule sau bước lỗi để dọn sạch tường lửa
    delete_cmds = [c for c in executed if "delete" in c]
    assert len(delete_cmds) >= len(dns_guard.FIREWALL_RULE_NAMES) * 2
