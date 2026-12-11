import socket
import struct
from unittest.mock import MagicMock, patch

import pytest

from agent import dns_proxy


def build_dns_query(domain: str, qtype: int = 1, query_id: int = 0x4321) -> bytes:
    """Đóng gói bản tin truy vấn DNS chuẩn RFC 1035."""
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    qname = dns_proxy.encode_dns_name(domain)
    return header + qname + struct.pack("!HH", qtype, 1)


def decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Giải mã tên miền DNS trong bản tin phản hồi (hỗ trợ nén con trỏ 0xC0 RFC 1035)."""
    labels: list[str] = []
    jumped = False
    end_offset = offset
    while True:
        length = packet[offset]
        if length == 0:
            if not jumped:
                end_offset = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                end_offset = offset + 2
                jumped = True
            offset = pointer
            continue
        labels.append(packet[offset + 1 : offset + 1 + length].decode("ascii"))
        offset += 1 + length
    return ".".join(labels), end_offset


def parse_dns_answers(packet: bytes) -> list[tuple[str, int, bytes]]:
    """Tách danh sách bản ghi Answer (owner, rtype, rdata) từ gói phản hồi DNS."""
    _, _, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    offset = 12
    for _ in range(qdcount):
        _, offset = decode_name(packet, offset)
        offset += 4
    answers: list[tuple[str, int, bytes]] = []
    for _ in range(ancount):
        owner, offset = decode_name(packet, offset)
        rtype, _, _, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        rdata = packet[offset : offset + rdlength]
        offset += rdlength
        answers.append((owner, rtype, rdata))
    return answers


@pytest.fixture(autouse=True)
def reset_proxy_state():
    dns_proxy.allowed = set()
    dns_proxy.blocked = set()
    dns_proxy.safesearch_enabled = True
    dns_proxy.policy_version = None
    yield
    dns_proxy.allowed = set()
    dns_proxy.blocked = set()
    dns_proxy.safesearch_enabled = True
    dns_proxy.policy_version = None


@pytest.mark.parametrize(
    ("domain", "expected_cname", "expected_ip"),
    [
        # Google -> forcesafesearch
        ("google.com", "forcesafesearch.google.com", "216.239.38.120"),
        ("www.google.com", "forcesafesearch.google.com", "216.239.38.120"),
        ("google.com.vn", "forcesafesearch.google.com", "216.239.38.120"),
        ("www.google.com.vn", "forcesafesearch.google.com", "216.239.38.120"),
        # YouTube -> restrict
        ("youtube.com", "restrict.youtube.com", "216.239.38.120"),
        ("www.youtube.com", "restrict.youtube.com", "216.239.38.120"),
        ("m.youtube.com", "restrict.youtube.com", "216.239.38.120"),
        ("youtubei.googleapis.com", "restrict.youtube.com", "216.239.38.120"),
        ("youtube.googleapis.com", "restrict.youtube.com", "216.239.38.120"),
        ("www.youtube-nocookie.com", "restrict.youtube.com", "216.239.38.120"),
        # Bing -> strict
        ("bing.com", "strict.bing.com", "204.79.197.220"),
        ("www.bing.com", "strict.bing.com", "204.79.197.220"),
    ],
)
def test_safesearch_type_a_returns_cname_and_vip(
    domain: str, expected_cname: str, expected_ip: str
):
    """Truy vấn Type A cho Google/YouTube/Bing trả về đúng cặp CNAME + A VIP."""
    fake_sock = MagicMock()
    client_addr = ("127.0.0.1", 55000)
    query = build_dns_query(domain, qtype=dns_proxy.TYPE_A)

    with patch.object(dns_proxy, "forward") as mock_forward:
        dns_proxy.handle(fake_sock, query, client_addr)
        mock_forward.assert_not_called()

    sent_packet, sent_addr = fake_sock.sendto.call_args[0]
    assert sent_addr == client_addr
    answers = parse_dns_answers(sent_packet)
    assert len(answers) == 2

    cname_owner, cname_type, cname_rdata = answers[0]
    assert cname_owner == domain
    assert cname_type == dns_proxy.TYPE_CNAME
    cname_target, _ = decode_name(cname_rdata, 0)
    assert cname_target == expected_cname

    a_owner, a_type, a_rdata = answers[1]
    assert a_owner == expected_cname
    assert a_type == dns_proxy.TYPE_A
    assert socket.inet_ntoa(a_rdata) == expected_ip


def test_safesearch_ipv6_aaaa_does_not_leak_upstream():
    """Truy vấn AAAA trả về IPv6 SafeSearch (Google/YouTube) hoặc CNAME NODATA (Bing), không rò lên upstream."""
    fake_sock = MagicMock()
    client_addr = ("127.0.0.1", 55001)

    with patch.object(dns_proxy, "forward") as mock_forward:
        # Google có VIP IPv6
        dns_proxy.handle(
            fake_sock, build_dns_query("www.google.com", qtype=dns_proxy.TYPE_AAAA), client_addr
        )
        pkt_google, _ = fake_sock.sendto.call_args[0]
        ans_google = parse_dns_answers(pkt_google)
        assert len(ans_google) == 2
        assert ans_google[1][1] == dns_proxy.TYPE_AAAA
        assert socket.inet_ntop(socket.AF_INET6, ans_google[1][2]) == "2001:4860:4802:32::78"

        # Bing không có VIP IPv6 -> chỉ trả CNAME, không có bản ghi AAAA lách luật
        fake_sock.reset_mock()
        dns_proxy.handle(
            fake_sock, build_dns_query("www.bing.com", qtype=dns_proxy.TYPE_AAAA), client_addr
        )
        pkt_bing, _ = fake_sock.sendto.call_args[0]
        ans_bing = parse_dns_answers(pkt_bing)
        assert len(ans_bing) == 1
        assert ans_bing[0][1] == dns_proxy.TYPE_CNAME

        mock_forward.assert_not_called()


def test_safesearch_https_rr_type_65_returns_nodata_without_forwarding():
    """Chặn rò rỉ bản ghi HTTPS (QTYPE=65) chứa ipv4hint/ECH trên Chrome/Edge."""
    fake_sock = MagicMock()
    client_addr = ("127.0.0.1", 55002)

    with patch.object(dns_proxy, "forward") as mock_forward:
        dns_proxy.handle(fake_sock, build_dns_query("www.youtube.com", qtype=65), client_addr)
        mock_forward.assert_not_called()

    sent_packet, _ = fake_sock.sendto.call_args[0]
    assert parse_dns_answers(sent_packet) == []


def test_safesearch_direct_cname_query_avoids_loop():
    """Truy vấn trực tiếp forcesafesearch.google.com trả thẳng bản ghi A, không lặp CNAME."""
    fake_sock = MagicMock()
    query = build_dns_query("forcesafesearch.google.com", qtype=dns_proxy.TYPE_A)
    dns_proxy.handle(fake_sock, query, ("127.0.0.1", 55003))
    sent_packet, _ = fake_sock.sendto.call_args[0]
    answers = parse_dns_answers(sent_packet)
    assert len(answers) == 1
    assert answers[0][0] == "forcesafesearch.google.com"
    assert answers[0][1] == dns_proxy.TYPE_A
    assert socket.inet_ntoa(answers[0][2]) == "216.239.38.120"


@pytest.mark.parametrize(
    "learning_google_domain",
    [
        "classroom.google.com",
        "docs.google.com",
        "drive.google.com",
        "mail.google.com",
        "accounts.google.com",
    ],
)
def test_non_search_google_subdomains_are_not_hijacked(learning_google_domain: str):
    """Các dịch vụ học tập như Google Classroom/Docs không bị trỏ nhầm vào forcesafesearch."""
    assert dns_proxy.get_safesearch_target(learning_google_domain) is None


def test_safesearch_respects_policy_toggle_and_block_priority():
    """Tắt web.safesearch thì chuyển tiếp bình thường; miền bị chặn tường minh thì ưu tiên chặn."""
    fake_sock = MagicMock()
    client_addr = ("127.0.0.1", 55004)
    upstream_reply = b"\x43\x21\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"

    # 1. Phụ huynh tắt safesearch trong policy v1 -> forward lên upstream
    dns_proxy.apply_policy({"version": 1, "web": {"safesearch": False, "blocked_domains": []}})
    with patch.object(dns_proxy, "forward", return_value=upstream_reply) as mock_forward:
        dns_proxy.handle(fake_sock, build_dns_query("www.google.com"), client_addr)
        mock_forward.assert_called_once()

    # 2. Phụ huynh bật safesearch nhưng chặn hẳn youtube.com -> phải trả sinkhole 127.0.0.2
    fake_sock.reset_mock()
    dns_proxy.apply_policy(
        {"version": 2, "web": {"safesearch": True, "blocked_domains": ["youtube.com"]}}
    )
    dns_proxy.handle(fake_sock, build_dns_query("www.youtube.com"), client_addr)
    sent_packet, _ = fake_sock.sendto.call_args[0]
    assert sent_packet[-4:] == socket.inet_aton(dns_proxy.SINKHOLE)
