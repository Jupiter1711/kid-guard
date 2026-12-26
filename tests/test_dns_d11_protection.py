import ipaddress
import socket
import struct
import subprocess
import threading
from unittest.mock import MagicMock, patch

import pytest

from agent import dns_guard, dns_proxy


def build_dns_query(domain: str, qtype: int = 1, query_id: int = 0x99AA) -> bytes:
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
    yield
    dns_proxy.allowed = set()
    dns_proxy.blocked = set()
    dns_proxy.blocked_categories = set(dns_proxy.DEFAULT_BLOCKED_CATEGORIES)
    dns_proxy.safesearch_enabled = True
    dns_proxy.policy_version = None


@pytest.mark.parametrize(
    ("canary_domain", "qtype"),
    [
        ("use-application-dns.net", dns_proxy.TYPE_A),
        ("use-application-dns.net", dns_proxy.TYPE_AAAA),
        ("sub.use-application-dns.net", dns_proxy.TYPE_A),
        ("_dns.resolver.arpa", 64),
    ],
)
def test_canary_domains_return_nxdomain_without_forwarding(canary_domain: str, qtype: int):
    """Canary domain phải trả RCODE=3 (NXDOMAIN), ANCOUNT=0 để Firefox & DDR tự tắt DoH."""
    fake_sock = MagicMock()
    client_addr = ("127.0.0.1", 58000)
    query = build_dns_query(canary_domain, qtype=qtype, query_id=0x2233)

    with patch.object(dns_proxy, "forward") as mock_forward:
        dns_proxy.handle(fake_sock, query, client_addr)
        mock_forward.assert_not_called()

    sent_packet, sent_addr = fake_sock.sendto.call_args[0]
    assert sent_addr == client_addr
    resp_id, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", sent_packet[:12])
    assert resp_id == 0x2233
    assert (flags & 0x8000) != 0  # QR = 1 (Response)
    assert (flags & 0x000F) == dns_proxy.RCODE_NXDOMAIN  # RCODE = 3 (NXDOMAIN)
    assert (qdcount, ancount, nscount, arcount) == (1, 0, 0, 0)


@pytest.mark.parametrize(
    "doh_host",
    [
        "dns.google",
        "dns.google.com",
        "cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "one.one.one.one",
        "dns.quad9.net",
        "doh.opendns.com",
        "dns.adguard-dns.com",
        "dns.nextdns.io",
        "custom.dns.nextdns.io",
    ],
)
def test_public_doh_endpoints_are_blocked(doh_host: str):
    """Chặn phân giải các máy chủ DoH công cộng phổ biến."""
    assert dns_proxy.block_reason(doh_host) == "doh_endpoint"
    assert dns_proxy.is_blocked(doh_host) is True


def test_dual_stack_ipv6_loopback_listener_handles_queries():
    """DNS Proxy mở được cả IPv4 (127.0.0.1) và IPv6 (::1), xử lý truy vấn thực qua [::1]."""
    sockets = dns_proxy.bind_dns_sockets(port=0)
    try:
        families = {s.family for s in sockets}
        assert socket.AF_INET in families
        v6_sockets = [s for s in sockets if s.family == socket.AF_INET6]
        if not v6_sockets:
            pytest.skip("Kernel hiện tại không bật IPv6 loopback")

        v6_server = v6_sockets[0]
        v6_port = v6_server.getsockname()[1]
        stop_event = threading.Event()
        server_thread = threading.Thread(
            target=dns_proxy.serve_udp_socket, args=(v6_server, stop_event), daemon=True
        )
        server_thread.start()

        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
            client.settimeout(2)
            # 1. Hỏi miền bị chặn qua IPv6 [::1] -> nhận Sinkhole 127.0.0.2
            client.sendto(build_dns_query("tiktok.com", query_id=0x3344), ("::1", v6_port))
            reply_block, _ = client.recvfrom(4096)
            assert struct.unpack("!H", reply_block[:2])[0] == 0x3344
            assert reply_block[-4:] == socket.inet_aton(dns_proxy.SINKHOLE)

            # 2. Hỏi Canary domain qua IPv6 [::1] -> nhận NXDOMAIN
            client.sendto(
                build_dns_query("use-application-dns.net", query_id=0x4455), ("::1", v6_port)
            )
            reply_canary, _ = client.recvfrom(4096)
            _, flags = struct.unpack("!HH", reply_canary[:4])
            assert (flags & 0x000F) == dns_proxy.RCODE_NXDOMAIN
    finally:
        stop_event_local = locals().get("stop_event")
        if stop_event_local is not None:
            stop_event_local.set()
        for s in sockets:
            s.close()


def test_firewall_cidr_exclusion_protects_loopback_and_upstream_only():
    """Dải IP chặn cổng 53 phải loại trừ đúng 127.0.0.0/8, ::1 và Upstream, nhưng chặn 8.8.8.8 & IPv6 DNS."""
    cidrs = dns_guard.compute_blocked_dns_remote_ips("10.0.2.3")
    v4_nets = [ipaddress.ip_network(c) for c in cidrs if ":" not in c]
    v6_nets = [ipaddress.ip_network(c) for c in cidrs if ":" in c]

    def is_blocked_ip(ip_str: str) -> bool:
        addr = ipaddress.ip_address(ip_str)
        pool = v4_nets if addr.version == 4 else v6_nets
        return any(addr in net for net in pool)

    # Loopback và Upstream của Agent KHÔNG bị chặn
    assert is_blocked_ip("127.0.0.1") is False
    assert is_blocked_ip("127.0.0.2") is False
    assert is_blocked_ip("::1") is False
    assert is_blocked_ip("10.0.2.3") is False

    # Mọi DNS bên ngoài (Google, Cloudflare, Quad9, VirtualBox IPv6 RDNSS) ĐỀU bị chặn
    assert is_blocked_ip("8.8.8.8") is True
    assert is_blocked_ip("1.1.1.1") is True
    assert is_blocked_ip("9.9.9.9") is True
    assert is_blocked_ip("10.0.2.2") is True
    assert is_blocked_ip("2001:4860:4860::8888") is True
    assert is_blocked_ip("fd17:625c:f037:2::3") is True


def test_firewall_commands_cover_ports_53_and_853_and_agent_exception():
    """Kiểm tra bộ lệnh netsh tạo đủ luật cho cổng 853 (DoT), cổng 53 và ngoại lệ chương trình Agent."""
    cmds = dns_guard.build_firewall_enable_commands(
        upstream_ip="10.0.2.3",
        agent_program=r"C:\Program Files\Python312\python.exe",
    )
    joined = [" ".join(c) for c in cmds]
    assert any("name=OGK-Block-DoT-TCP-853" in c and "remoteport=853" in c for c in joined)
    assert any("name=OGK-Block-DoT-UDP-853" in c and "remoteport=853" in c for c in joined)
    assert any("name=OGK-Block-Bypass-DNS-UDP-53" in c and "remoteport=53" in c for c in joined)
    assert any("name=OGK-Block-Bypass-DNS-TCP-53" in c and "remoteport=53" in c for c in joined)
    assert any(
        "name=OGK-Allow-Agent-DNS-UDP" in c
        and r"program=C:\Program Files\Python312\python.exe" in c
        for c in joined
    )


def test_browser_doh_registry_policy_locks_and_unlocks():
    """Kiểm tra ghi và xóa khóa Registry tắt DoH cho Edge, Chrome và Firefox."""
    written: dict[tuple[str, str], tuple[int, object]] = {}

    class FakeKey:
        def __init__(self, subkey: str):
            self.subkey = subkey

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class FakeWinreg:
        HKEY_LOCAL_MACHINE = 0x80000002
        KEY_SET_VALUE = 0x0002
        REG_SZ = 1
        REG_DWORD = 4

        def CreateKeyEx(self, root, subkey, reserved, access):
            assert root == self.HKEY_LOCAL_MACHINE
            return FakeKey(subkey)

        def OpenKey(self, root, subkey, reserved, access):
            return FakeKey(subkey)

        def SetValueEx(self, key: FakeKey, name: str, reserved: int, reg_type: int, value: object):
            written[(key.subkey, name)] = (reg_type, value)

        def DeleteValue(self, key: FakeKey, name: str):
            written.pop((key.subkey, name), None)

    fake_reg = FakeWinreg()
    assert dns_guard.apply_browser_doh_policies(reg_module=fake_reg) is True
    assert written[(r"SOFTWARE\Policies\Microsoft\Edge", "DnsOverHttpsMode")] == (1, "off")
    assert written[(r"SOFTWARE\Policies\Google\Chrome", "DnsOverHttpsMode")] == (1, "off")
    assert written[(r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Enabled")] == (4, 0)
    assert written[(r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Locked")] == (4, 1)

    assert dns_guard.remove_browser_doh_policies(reg_module=fake_reg) is True
    assert written == {}


def test_dns_watchdog_restores_loopback_when_tampered():
    """Khi phát hiện DNS card mạng bị lệch khỏi 127.0.0.1, watchdog tự động đặt lại 127.0.0.1 và ::1."""
    calls: list[list[str]] = []

    def fake_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        # Lần gọi 1 (kiểm tra) trả mã lỗi 1 (bị sửa DNS); lần gọi 2 (khôi phục) trả 0
        rc = 1 if len(calls) == 1 else 0
        return subprocess.CompletedProcess(cmd, rc, "", "")

    assert dns_guard.ensure_loopback_dns(runner=fake_runner) is True
    assert len(calls) == 2
    assert "@('127.0.0.1', '::1')" in calls[1][-1]
