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
def _reset_dns_globals(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(service, "DNS_WAIT_SECONDS", 30)
    orig_upstream = dns_proxy.UPSTREAM
    dns_proxy.allowed = set()
    dns_proxy.blocked = set()
    dns_proxy.blocked_categories = set(dns_proxy.DEFAULT_BLOCKED_CATEGORIES)
    dns_proxy.safesearch_enabled = True
    dns_proxy.policy_version = None
    dns_proxy.policy_child_id = None
    dns_proxy.verified_paired_version = None
    dns_proxy.verified_paired_child_id = None
    dns_proxy.clear_block_notifications()
    dns_proxy.clear_query_notifications()
    yield
    dns_proxy.UPSTREAM = orig_upstream
    dns_proxy.allowed = set()
    dns_proxy.blocked = set()
    dns_proxy.blocked_categories = set(dns_proxy.DEFAULT_BLOCKED_CATEGORIES)
    dns_proxy.safesearch_enabled = True
    dns_proxy.policy_version = None
    dns_proxy.policy_child_id = None
    dns_proxy.verified_paired_version = None
    dns_proxy.verified_paired_child_id = None
    dns_proxy.clear_block_notifications()
    dns_proxy.clear_query_notifications()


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
    monkeypatch.setattr(dev, "run", lambda _controller: None)
    controller = service.Controller({"day": "2026-12-28", "policy": v3_policy})
    monkeypatch.setattr(service, "active_child", lambda: (1, 0))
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
    monkeypatch.setattr(service, "active_child", lambda: (1, 0))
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

    assert store.summary(controller.day) == {}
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
        run=lambda _c: None,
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

    # 3. Kiểm thử DNSProxyRuntime(sync_mode='external') tự nạp luật đã ký từ agent.db lúc khởi động dù cache cũ không rõ bé ở v9
    dns_proxy.blocked = set()
    dns_proxy.policy_version = 9
    dns_proxy.policy_child_id = None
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


def test_child_id_scoped_version_and_no_repeated_reject_log_spam(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Lỗi 1 của Minh: chỉ so version khi cùng child_id, cache cũ không rõ bé bỏ qua version, và không spam log mỗi giây."""
    priv = Ed25519PrivateKey.generate()
    pub_pem = (
        priv.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("utf-8")
    )
    cache_file = tmp_path / "dns_policy_cache.json"
    # 1. Cache v8 cũ không có child_id -> server ký v1 cho bé 2 phải được áp dụng (không bị reject_version)
    cache_file.write_text(json.dumps({"version": 8, "blocked_domains": []}), encoding="utf-8")
    runtime = dns_service.DNSProxyRuntime(
        dns_port=0,
        sinkhole_ip="127.0.0.1",
        block_page_port=0,
        cache_path=cache_file,
        sync_mode="external",
        manage_os_protection=False,
    )
    dns_proxy.load_cached_policy(cache_file)
    assert dns_proxy.policy_version == 8
    assert dns_proxy.policy_child_id is None

    child2_v8 = _sign_policy(
        priv,
        {
            "child_id": 2,
            "version": 8,
            "quota_minutes": 90,
            "web": {"blocked_domains": ["child2.example"]},
        },
    )
    verdict, applied = runtime.apply_signed_envelope(
        child2_v8, public_key_pem=pub_pem, expected_child_id=2
    )
    assert (verdict, applied) == ("accept", True)
    assert (dns_proxy.policy_child_id, dns_proxy.policy_version) == (2, 8)

    # 2. Ghép lại máy sang bé 1 có bản ký v2 (< v8 của bé 2) -> phải được chấp nhận vì khác child_id
    child1_v2 = _sign_policy(
        priv,
        {
            "child_id": 1,
            "version": 2,
            "quota_minutes": 60,
            "web": {"blocked_domains": ["child1.example"]},
        },
    )
    verdict, applied = runtime.apply_signed_envelope(
        child1_v2, public_key_pem=pub_pem, expected_child_id=1
    )
    assert (verdict, applied) == ("accept", True)
    assert (dns_proxy.policy_child_id, dns_proxy.policy_version) == (1, 2)
    assert dns_proxy.is_blocked("child1.example") is True

    # 3. Cùng bé 1 mà đưa bản cũ v1 -> bị reject_version; chạy 3 tick trong service.run chỉ log lỗi ĐÚNG 1 lần
    child1_v1_stale = _sign_policy(
        priv,
        {
            "child_id": 1,
            "version": 1,
            "quota_minutes": 60,
            "web": {"blocked_domains": []},
        },
    )
    fake_scm = Mock()
    monkeypatch.setattr(service, "servicemanager", fake_scm)
    store = service.Store(tmp_path / "no_spam.db")
    fake_device = Mock(
        inbox=SimpleQueue(),
        cached=({"version": 2}, None),
        tokens={"child_id": 1},
        public_key_pem=pub_pem,
        signed_envelope=child1_v1_stale,
        run=lambda _c: None,
    )
    controller = service.Controller({"day": "2026-12-28"})
    monkeypatch.setattr(service, "active_child", lambda: None)
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)
    ticks = {"n": 0}

    def wait_3_ticks(_delay):
        ticks["n"] += 1
        if ticks["n"] >= 3:
            controller.stop.set()

    monkeypatch.setattr(controller.stop, "wait", wait_3_ticks)
    service.run(
        controller,
        store,
        Mock(pulse=0),
        fake_device,
        saved_time="2026-12-28T10:00:00+07:00",
        dns_runtime=runtime,
    )
    reject_logs = [
        call.args[0]
        for call in fake_scm.LogErrorMsg.call_args_list
        if "rejected DNS policy envelope (reject_version)" in str(call.args[0])
    ]
    assert len(reject_logs) == 1
    assert dns_proxy.is_blocked("child1.example") is True


def test_service_retries_dns_startup_after_transient_port_53_busy_with_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Lỗi 2 của Minh: mở cổng 53 lỗi thì không bật bảo vệ DNS (hoặc rollback nếu OS fail), và service tự thử lại sau."""
    real_bind = dns_proxy.bind_dns_sockets
    attempts = {"bind": 0}

    def flaky_bind(*, port=None):
        attempts["bind"] += 1
        if attempts["bind"] == 1:
            raise OSError("Port 53 busy during boot")
        return real_bind(port=port)

    enable_mock = Mock(return_value={"dns": True, "firewall": True, "browser_doh_policy": True})
    disable_mock = Mock(return_value={"firewall": True, "browser_doh_policy": True, "dns": True})
    monkeypatch.setattr(dns_proxy, "bind_dns_sockets", flaky_bind)
    monkeypatch.setattr(dns_guard, "resolve_upstream_dns", lambda **_kw: "192.168.1.1")
    monkeypatch.setattr(dns_guard, "enable_all_protections", enable_mock)
    monkeypatch.setattr(dns_guard, "disable_all_protections", disable_mock)
    monkeypatch.setattr(dns_guard, "ensure_loopback_dns", Mock(return_value=True))
    monkeypatch.setattr(service, "DNS_RETRY_SECONDS", 0)
    monkeypatch.setattr(service, "active_child", lambda: None)
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)

    store = service.Store(tmp_path / "retry.db")
    controller = service.Controller(
        {
            "day": "2026-12-28",
            "policy": {"version": 2, "quota_minutes": 90, "blocked_domains": ["retry.example"]},
        }
    )
    monkeypatch.setattr(controller, "poll_loop", lambda: None)
    runtime = dns_service.DNSProxyRuntime(
        dns_port=0,
        sinkhole_ip="127.0.0.1",
        block_page_port=0,
        cache_path=tmp_path / "cache.json",
        sync_mode="external",
        manage_os_protection=True,
        watchdog_interval_sec=60.0,
    )

    def on_wait(_delay):
        if attempts["bind"] == 1:
            return  # Lần đầu lỗi, service vẫn chạy tiếp
        # Retry ở tick 2 phải thành công, đã bật bảo vệ và áp luật chặn retry.example
        assert runtime._started is True
        assert dns_proxy.is_blocked("retry.example") is True
        controller.stop.set()

    monkeypatch.setattr(controller.stop, "wait", on_wait)
    service.run(
        controller,
        store,
        Mock(pulse=0),
        saved_time="2026-12-28T10:00:00+07:00",
        dns_runtime=runtime,
    )

    assert attempts["bind"] == 2
    enable_mock.assert_called_once_with(upstream_ip="192.168.1.1")
    disable_mock.assert_called_once()
    assert runtime.sockets == []

    # Kiểm chứng rollback khi enable_all_protections thất bại nửa chừng (dns=False, firewall=True)
    partial_enable = Mock(
        return_value={"dns": False, "firewall": True, "browser_doh_policy": False}
    )
    rollback_disable = Mock()
    monkeypatch.setattr(dns_proxy, "bind_dns_sockets", real_bind)
    monkeypatch.setattr(dns_guard, "enable_all_protections", partial_enable)
    monkeypatch.setattr(dns_guard, "disable_all_protections", rollback_disable)
    failing_runtime = dns_service.DNSProxyRuntime(
        dns_port=0,
        sinkhole_ip="127.0.0.1",
        block_page_port=0,
        cache_path=tmp_path / "cache2.json",
        sync_mode="external",
        manage_os_protection=True,
    )
    with pytest.raises(OSError, match="OS DNS loopback protection failed"):
        failing_runtime.start()
    rollback_disable.assert_called_once()
    assert failing_runtime.sockets == []


def test_blocked_domain_event_ingested_by_server_without_bad_subject(tmp_path: Path):
    """Lỗi 3 của Minh: api_event gửi đủ subject cho blocked_domain để server/events.py chấp nhận lên Dashboard."""
    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import Session

    from server import events as server_events
    from server.models import Base, Child, Device, Event, Parent, Policy

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        parent = Parent(email="p@example.test", password_hash="x")
        db.add(parent)
        db.flush()
        child = Child(parent_id=parent.id, name="Be")
        db.add(child)
        db.flush()
        policy = Policy(child_id=child.id, version=3, body_json="{}")
        dev = Device(id="dev_dns_01", child_id=child.id, name="VM", fingerprint_hash="h" * 64)
        db.add_all([policy, dev])
        db.commit()

        store = service.Store(tmp_path / "events.db")
        store.event(
            "blocked_domain",
            {
                "subject": "sub.blocked-web.example",
                "reason": "blocked_domains",
                "policy_version": 3,
            },
        )
        sent_batches: list[dict] = []

        def fake_send(path: str, body: dict):
            assert path == "/events/batch"
            sent_batches.append(body)
            return server_events.ingest(db, dev, body["events"])

        store.flush(fake_send)
        assert len(sent_batches) == 1
        assert sent_batches[0]["events"][0]["subject"] == "sub.blocked-web.example"
        assert store.pending() == []

        rows = db.scalars(select(Event).where(Event.type == "blocked_domain")).all()
        assert len(rows) == 1
        assert rows[0].subject == "blocked-web.example"
        assert rows[0].policy_id == policy.id


def test_external_sync_mode_runs_dns_watchdog_in_background_thread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Lỗi 4 của Minh: sync_mode='external' vẫn chạy ensure_loopback_dns() định kỳ ở luồng riêng."""
    import threading

    called = threading.Event()
    caller_threads: list[str] = []

    def fake_watchdog():
        caller_threads.append(threading.current_thread().name)
        called.set()
        return True

    monkeypatch.setattr(dns_guard, "resolve_upstream_dns", lambda **_kw: "10.0.2.3")
    monkeypatch.setattr(
        dns_guard,
        "enable_all_protections",
        Mock(return_value={"dns": True, "firewall": True, "browser_doh_policy": True}),
    )
    monkeypatch.setattr(
        dns_guard,
        "disable_all_protections",
        Mock(return_value={"firewall": True, "browser_doh_policy": True, "dns": True}),
    )
    monkeypatch.setattr(dns_guard, "ensure_loopback_dns", fake_watchdog)

    runtime = dns_service.DNSProxyRuntime(
        dns_port=0,
        sinkhole_ip="127.0.0.1",
        block_page_port=0,
        cache_path=tmp_path / "watchdog_cache.json",
        sync_mode="external",
        manage_os_protection=True,
        watchdog_interval_sec=0.05,
    )
    runtime.start()
    try:
        assert called.wait(timeout=2.0), "ensure_loopback_dns() không chạy ở sync_mode='external'"
        assert caller_threads[0] == "ogk-dns-watchdog"
        assert caller_threads[0] != threading.current_thread().name
    finally:
        runtime.stop()


@pytest.mark.parametrize(
    ("session", "device_state", "shown", "sent"),
    [
        (None, "paired", False, False),
        ((1, 0), "unpaired", True, False),
        ((1, 0), "revoked", True, False),
        ((1, 0), "paired", True, True),
    ],
    ids=["no-child-session", "unpaired", "revoked", "paired-child"],
)
def test_blocked_domain_is_recorded_only_for_the_paired_child(
    session, device_state, shown, sent, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Trang phụ huynh mở hoặc bị chặn trước khi ghép máy không được vào báo cáo của trẻ."""
    priv = Ed25519PrivateKey.generate()
    pub_pem = (
        priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    )
    key_file = tmp_path / "server_pub.pem"
    key_file.write_text(pub_pem, encoding="utf-8")
    monkeypatch.setattr(service.device_mod, "KEY", key_file)

    policy = {"child_id": 1, "version": 1, "quota_minutes": 90, "blocked_domains": []}
    store = service.Store(tmp_path / "agent.db")
    dev = None
    if device_state != "unpaired":
        tokens = {
            "child_id": 1,
            "device_id": "dev-01",
            "access_token": "tok-a",
            "refresh_token": "tok-r",
            "revoked": device_state == "revoked",
        }
        store.put("device", tokens)
        store.put("server", "http://127.0.0.1:8000")
        store.put("signed", _sign_policy(priv, policy))
        dev = service.Device(store)
        assert dev.cached
        monkeypatch.setattr(dev, "run", lambda _controller: None)

    controller = service.Controller({"day": "2026-12-28", "policy": policy})
    monkeypatch.setattr(service, "active_child", lambda: session)
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)
    monkeypatch.setattr(controller, "poll_loop", lambda: None)

    def on_wait(_delay):
        assert dns_proxy.record_block_notification("www.blocked.example", "blocked_domains")
        controller.stop.set()

    monkeypatch.setattr(controller.stop, "wait", on_wait)
    service.run(
        controller,
        store,
        Mock(pulse=0),
        dev,
        saved_time="2026-12-28T10:00:00+07:00",
        dns_runtime=Mock(
            cache_path=tmp_path / "cache.json",
            apply_signed_envelope=Mock(return_value=("accept", True)),
        ),
    )

    assert bool(controller.app_notice[1]) is shown
    assert store.summary(controller.day) == ({"Web: blocked.example": 1} if shown else {})
    assert [e["detail"]["subject"] for e in store.pending()] == (
        ["blocked.example"] if sent else []
    )


def test_oversized_udp_packet_does_not_stop_dns(tmp_path: Path):
    """Một gói UDP lớn (trẻ gửi được từ tài khoản thường) không được làm chết luồng DNS."""
    runtime = dns_service.DNSProxyRuntime(
        dns_port=0,
        sinkhole_ip="127.0.0.1",
        block_page_port=0,
        cache_path=tmp_path / "cache.json",
        sync_mode="external",
    )
    runtime.start()
    try:
        for sock in runtime.sockets:
            address = sock.getsockname()[:2]
            with socket.socket(sock.family, socket.SOCK_DGRAM) as client:
                client.settimeout(2)
                client.sendto(b"x" * 5000, address)
                client.sendto(_build_dns_query("use-application-dns.net"), address)
                reply, _ = client.recvfrom(4096)
                assert struct.unpack("!H", reply[:2])[0] == 0x4142
    finally:
        runtime.stop()


def test_record_domain_query_minimises_filters_noise_and_deduplicates(
    monkeypatch: pytest.MonkeyPatch,
):
    """NT2: domain_query rút về miền cấp 2, lọc nhiễu/trang cầu cứu, chống lặp 5 phút và bỏ qua miền chặn."""
    received: list[dict[str, object]] = []
    dns_proxy.register_query_listener(received.append)
    try:
        ev1 = dns_proxy.record_domain_query(
            "vi.wikipedia.org", qtype=dns_proxy.TYPE_A, now_monotonic=100.0
        )
        assert ev1 is not None
        assert ev1["domain"] == "wikipedia.org"

        # Miền con khác và truy vấn AAAA trong vòng 5 phút (300s) bị gộp
        assert (
            dns_proxy.record_domain_query(
                "en.wikipedia.org", qtype=dns_proxy.TYPE_AAAA, now_monotonic=120.0
            )
            is None
        )

        # Tên miền .edu.vn giữ 3 nhãn (multi-part TLD)
        ev2 = dns_proxy.record_domain_query(
            "lms.hcmus.edu.vn", qtype=dns_proxy.TYPE_A, now_monotonic=101.0
        )
        assert ev2 is not None
        assert ev2["domain"] == "hcmus.edu.vn"

        # Nhiễu nội bộ, bản ghi không phải A/AAAA và trang cầu cứu của trẻ bị bỏ qua
        for noisy, qtype in [
            ("localhost", dns_proxy.TYPE_A),
            ("1.0.0.127.in-addr.arpa", dns_proxy.TYPE_A),
            ("printer.local", dns_proxy.TYPE_A),
            ("_dns.resolver.arpa", dns_proxy.TYPE_A),
            ("_ldap._tcp.example.com", dns_proxy.TYPE_A),
            ("tongdai111.vn", dns_proxy.TYPE_A),
            ("www.treem.gov.vn", dns_proxy.TYPE_A),
            ("childhelplineinternational.org", dns_proxy.TYPE_A),
            ("khanacademy.org", 16),  # TXT
            ("khanacademy.org", 65),  # HTTPS RR
        ]:
            assert dns_proxy.record_domain_query(noisy, qtype=qtype, now_monotonic=102.0) is None, (
                f"Should ignore {noisy} (qtype={qtype})"
            )

        # Hết 5 phút (300 giây) cooldown -> ghi nhận lại
        ev3 = dns_proxy.record_domain_query(
            "www.wikipedia.org", qtype=dns_proxy.TYPE_A, now_monotonic=401.0
        )
        assert ev3 is not None
        assert ev3["domain"] == "wikipedia.org"
        assert [ev["domain"] for ev in received] == [
            "wikipedia.org",
            "hcmus.edu.vn",
            "wikipedia.org",
        ]

        # Kiểm tra handle(): cho phép và SafeSearch sinh domain_query; trang cầu cứu, chặn & canary thì KHÔNG
        received.clear()
        dns_proxy.clear_query_notifications()
        fake_sock = MagicMock()
        monkeypatch.setattr(dns_proxy, "forward", lambda q: b"\x00" * 12)
        dns_proxy.handle(fake_sock, _build_dns_query("sub.khanacademy.org"), ("127.0.0.1", 55000))
        dns_proxy.handle(fake_sock, _build_dns_query("tongdai111.vn"), ("127.0.0.1", 55000))
        dns_proxy.handle(fake_sock, _build_dns_query("www.google.com"), ("127.0.0.1", 55000))
        dns_proxy.handle(fake_sock, _build_dns_query("www.tiktok.com"), ("127.0.0.1", 55000))
        dns_proxy.handle(
            fake_sock, _build_dns_query("use-application-dns.net"), ("127.0.0.1", 55000)
        )
        assert [ev["domain"] for ev in received] == [
            "khanacademy.org",
            "google.com",
        ]

        # Khi upstream lỗi OSError -> không ghi nhận domain_query
        received.clear()
        dns_proxy.clear_query_notifications()
        monkeypatch.setattr(dns_proxy, "forward", Mock(side_effect=OSError("timeout")))
        dns_proxy.handle(fake_sock, _build_dns_query("offline-test.example"), ("127.0.0.1", 55000))
        assert received == []
    finally:
        dns_proxy.unregister_query_listener(received.append)


@pytest.mark.parametrize(
    ("session", "device_state", "paused", "sent"),
    [
        (None, "paired", False, False),
        ((1, 0), "unpaired", False, False),
        ((1, 0), "revoked", False, False),
        ((1, 0), "paired", True, False),
        ((1, 0), "paired", False, True),
    ],
    ids=["no-child-session", "unpaired", "revoked", "paused-tray", "paired-child"],
)
def test_domain_query_is_recorded_only_for_paired_active_unpaused_child(
    session, device_state, paused, sent, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Chỉ gửi domain_query khi phiên trẻ hoạt động, khay không tạm dừng (NT1) và máy đã ghép."""
    priv = Ed25519PrivateKey.generate()
    pub_pem = (
        priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    )
    key_file = tmp_path / "server_pub.pem"
    key_file.write_text(pub_pem, encoding="utf-8")
    monkeypatch.setattr(service.device_mod, "KEY", key_file)

    policy = {"child_id": 1, "version": 2, "quota_minutes": 90, "blocked_domains": []}
    store = service.Store(tmp_path / "agent.db")
    if paused:
        store.set_paused(True)
    dev = None
    if device_state != "unpaired":
        tokens = {
            "child_id": 1,
            "device_id": "dev-01",
            "access_token": "tok-a",
            "refresh_token": "tok-r",
            "revoked": device_state == "revoked",
        }
        store.put("device", tokens)
        store.put("server", "http://127.0.0.1:8000")
        store.put("signed", _sign_policy(priv, policy))
        dev = service.Device(store)
        monkeypatch.setattr(dev, "run", lambda _controller: None)

    dns_proxy.policy_version = 2
    controller = service.Controller({"day": "2026-12-28", "policy": policy})
    monkeypatch.setattr(service, "active_child", lambda: session)
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)
    monkeypatch.setattr(controller, "poll_loop", lambda: None)

    def on_wait(_delay):
        assert dns_proxy.record_domain_query("vi.wikipedia.org", now_monotonic=50.0)
        controller.stop.set()

    monkeypatch.setattr(controller.stop, "wait", on_wait)
    service.run(
        controller,
        store,
        Mock(pulse=0),
        dev,
        paused=paused,
        saved_time="2026-12-28T10:00:00+07:00",
        dns_runtime=Mock(
            cache_path=tmp_path / "cache.json",
            apply_signed_envelope=Mock(return_value=("accept", True)),
        ),
    )

    pending = [e for e in store.pending() if e["kind"] == "domain_query"]
    if sent:
        assert len(pending) == 1
        assert pending[0]["detail"] == {"subject": "wikipedia.org", "policy_version": 2}
        api_item = cache.api_event(pending[0], server_date=None)
        assert api_item["type"] == "domain_query"
        assert api_item["subject"] == "wikipedia.org"
        assert api_item["policy_version"] == 2
    else:
        assert pending == []


def test_wipe_pending_clears_in_memory_dns_buffers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Lệnh wipe_data phải xóa cả hàng đợi sự kiện lẫn bộ đệm tên miền trong bộ nhớ DNS."""
    store = service.Store(tmp_path / "wipe.db")
    controller = service.Controller({"day": "2026-12-28", "policy": {"version": 1}})
    monkeypatch.setattr(service, "active_child", lambda: (1, 0))
    monkeypatch.setattr(service, "monitor_apps", lambda *_: None)
    monkeypatch.setattr(controller, "poll_loop", lambda: None)

    assert dns_proxy.record_block_notification(
        "www.roblox.com", "category:game", now_monotonic=10.0
    )
    assert dns_proxy.record_domain_query("vi.wikipedia.org", now_monotonic=10.0)
    assert len(dns_proxy.get_blocked_events_since(0)[0]) == 1

    controller.commands["wipe_pending"] = True
    monkeypatch.setattr(controller.stop, "wait", lambda _: controller.stop.set())
    service.run(
        controller,
        store,
        Mock(pulse=0),
        saved_time="2026-12-28T10:00:00+07:00",
        dns_runtime=Mock(
            cache_path=tmp_path / "cache.json",
            apply_signed_envelope=Mock(return_value=("accept", True)),
        ),
    )

    assert dns_proxy.get_blocked_events_since(0) == ([], 0)
    # Sau khi xóa bộ đệm chống lặp, truy vấn lại trong cùng cửa sổ 60s vẫn được ghi nhận bình thường
    assert dns_proxy.record_domain_query("vi.wikipedia.org", now_monotonic=12.0) is not None


def test_domain_query_end_to_end_populates_dashboard_top_domains(
    client, db, child, device, tmp_path: Path
):
    """Toàn trình Agent Store.flush -> POST /api/v1/events/batch -> Báo cáo top_domains có số liệu thật."""
    from server import reports
    from tests.conftest import bearer

    store = cache.Store(tmp_path / "e2e_agent.db")
    store.event("domain_query", {"subject": "wikipedia.org", "policy_version": 1})
    store.event("domain_query", {"subject": "wikipedia.org", "policy_version": 1})
    store.event("domain_query", {"subject": "hcmus.edu.vn", "policy_version": 1})
    store.event(
        "blocked_domain",
        {"subject": "tiktok.com", "reason": "category:social", "policy_version": 1},
    )

    def send(path: str, body: dict) -> dict:
        resp = client.post(f"/api/v1{path}", json=body, headers=bearer(device))
        assert resp.status_code == 200, resp.text
        return resp.json()

    store.flush(send)
    assert store.pending() == []

    report = reports.build(db, child.id, "today")
    assert [(item["name"], item["value"]) for item in report["top_domains"]] == [
        ("wikipedia.org", 2),
        ("hcmus.edu.vn", 1),
    ]
    assert [(item["name"], item["value"]) for item in report["blocked_domains"]] == [
        ("tiktok.com", 1),
    ]
