import base64
import ctypes
import json
import socket
import struct
import sys
from pathlib import Path
from queue import SimpleQueue
from unittest.mock import Mock, patch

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
    from agent import dns_proxy, dns_service, service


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
    }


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
