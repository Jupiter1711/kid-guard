import struct
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest.mock import MagicMock

import pytest

from agent import dns_proxy, tray_notifier


def build_dns_query(domain: str, qtype: int = 1, query_id: int = 0xAA11) -> bytes:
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
    dns_proxy.clear_query_notifications()
    yield
    dns_proxy.allowed = set()
    dns_proxy.blocked = set()
    dns_proxy.blocked_categories = set(dns_proxy.DEFAULT_BLOCKED_CATEGORIES)
    dns_proxy.safesearch_enabled = True
    dns_proxy.policy_version = None
    dns_proxy.clear_block_notifications()
    dns_proxy.clear_query_notifications()


@pytest.mark.parametrize(
    ("raw_domain", "expected_sld"),
    [
        ("tiktok.com", "tiktok.com"),
        ("v16-webapp.m.tiktok.com", "tiktok.com"),
        ("WWW.Roblox.COM.", "roblox.com"),
        ("www.adult-sim-02.example", "adult-sim-02.example"),
        ("play.gamevui.com.vn", "gamevui.com.vn"),
        ("portal.hcmus.edu.vn", "hcmus.edu.vn"),
        ("news.bbc.co.uk", "bbc.co.uk"),
    ],
)
def test_extract_registrable_domain_nt2_minimisation(raw_domain: str, expected_sld: str):
    """NT2: Chỉ trích xuất tên miền cấp hai (hỗ trợ cả đuôi quốc gia 2 tầng như .com.vn, .co.uk)."""
    assert dns_proxy.extract_registrable_domain(raw_domain) == expected_sld


def test_cooldown_prevents_notification_storm_for_same_domain():
    """Mở 1 trang bắn hàng loạt truy vấn DNS trong 60s chỉ phát đúng 1 thông báo khay duy nhất."""
    received: list[dict[str, object]] = []
    dns_proxy.register_block_listener(received.append)
    try:
        ev1 = dns_proxy.record_block_notification(
            "www.tiktok.com", "category:social", now_monotonic=100.0
        )
        assert ev1 is not None
        assert ev1["domain"] == "tiktok.com"
        assert "Mạng xã hội" in str(ev1["reason_vi"])

        # Hàng loạt miền con khác của tiktok.com trong vòng 60s bị gộp im lặng
        assert (
            dns_proxy.record_block_notification(
                "m.tiktok.com", "category:social", now_monotonic=100.2
            )
            is None
        )
        assert (
            dns_proxy.record_block_notification(
                "api.tiktok.com", "category:social", now_monotonic=159.9
            )
            is None
        )
        assert len(received) == 1

        # Miền bị chặn KHÁC (roblox.com) trong cùng giây đó vẫn được báo ngay lập tức
        ev_other = dns_proxy.record_block_notification(
            "play.roblox.com", "category:game", now_monotonic=100.5
        )
        assert ev_other is not None
        assert ev_other["domain"] == "roblox.com"
        assert len(received) == 2

        # Sau khi hết 60s cooldown, truy cập lại tiktok.com được thông báo lại
        ev2 = dns_proxy.record_block_notification(
            "www.tiktok.com", "category:social", now_monotonic=161.0
        )
        assert ev2 is not None
        assert len(received) == 3
    finally:
        dns_proxy.unregister_block_listener(received.append)


def test_doh_endpoint_blocks_do_not_spam_child_tray():
    """Chặn ngầm máy chủ kỹ thuật DoH (dns.google) không bật thông báo làm trẻ hoang mang."""
    assert dns_proxy.record_block_notification("dns.google", "doh_endpoint") is None
    events, latest = dns_proxy.get_blocked_events_since(0)
    assert events == []
    assert latest == 0


def test_handle_emits_single_notification_on_dns_burst():
    """Khi trình duyệt bắn đồng thời type 65, type 28, type 1 vào handle(), chỉ sinh 1 sự kiện."""
    fake_sock = MagicMock()
    client_addr = ("127.0.0.1", 59000)
    for qtype in (65, dns_proxy.TYPE_AAAA, dns_proxy.TYPE_A):
        dns_proxy.handle(fake_sock, build_dns_query("www.facebook.com", qtype=qtype), client_addr)

    events, latest = dns_proxy.get_blocked_events_since(0)
    assert latest == 1
    assert len(events) == 1
    assert events[0]["domain"] == "facebook.com"
    assert events[0]["reason"] == "category:social"


def test_ipc_http_endpoint_and_tray_poller_with_local_token(monkeypatch: pytest.MonkeyPatch):
    """Kiểm thử toàn trình kênh IPC Loopback (có xác thực X-OGK-Local-Token) tới BlockEventPoller."""
    monkeypatch.setenv("OGK_LOCAL_TOKEN", "local-secret-123")
    server = ThreadingHTTPServer(("127.0.0.1", 0), dns_proxy.BlockPage)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        ipc_base = f"http://127.0.0.1:{port}"
        delivered: list[dict[str, object]] = []

        # 1. Sai token cục bộ -> bị từ chối (403), poller không nhận sự kiện nào
        dns_proxy.record_block_notification("www.roblox.com", "category:game", now_monotonic=10.0)
        bad_poller = tray_notifier.BlockEventPoller(
            delivered.append, ipc_base=ipc_base, local_token="wrong-token"
        )
        assert bad_poller.poll_once() == 0
        assert delivered == []

        # 2. Đúng token -> nhận sự kiện seq=1, lần poll kế tiếp không lặp lại seq=1
        good_poller = tray_notifier.BlockEventPoller(
            delivered.append, ipc_base=ipc_base, local_token="local-secret-123"
        )
        assert good_poller.poll_once() == 1
        assert len(delivered) == 1
        assert delivered[0]["domain"] == "roblox.com"

        assert good_poller.poll_once() == 0
        assert len(delivered) == 1

        # 3. Phát sinh sự kiện chặn mới -> chỉ nhận phần mới tăng thêm (seq=2)
        dns_proxy.record_block_notification(
            "m.instagram.com", "category:social", now_monotonic=12.0
        )
        assert good_poller.poll_once() == 1
        assert len(delivered) == 2
        assert delivered[1]["domain"] == "instagram.com"
    finally:
        server.shutdown()
        server.server_close()


def test_ipc_http_endpoint_rejects_when_local_token_unset(monkeypatch: pytest.MonkeyPatch):
    """Khi chạy dưới Windows Service (không đặt OGK_LOCAL_TOKEN), endpoint IPC đóng kín (403)."""
    monkeypatch.delenv("OGK_LOCAL_TOKEN", raising=False)
    dns_proxy.record_block_notification("www.roblox.com", "category:game", now_monotonic=10.0)
    server = ThreadingHTTPServer(("127.0.0.1", 0), dns_proxy.BlockPage)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        url = f"http://127.0.0.1:{port}{dns_proxy.LOCAL_EVENTS_PATH}?after=0"
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(url, timeout=2)  # noqa: S310
        assert exc_info.value.code == 403
    finally:
        server.shutdown()
        server.server_close()
