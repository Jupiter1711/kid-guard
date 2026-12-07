import socket
import struct
from unittest.mock import MagicMock, patch

import pytest

from agent import dns_proxy


def build_dns_query(domain: str, qtype: int = 1, query_id: int = 0x1234) -> bytes:
    """Đóng gói bản tin truy vấn DNS chuẩn RFC 1035 để kiểm thử."""
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in domain.strip(".").split(".")
    )
    return header + qname + b"\x00" + struct.pack("!HH", qtype, 1)


@pytest.fixture(autouse=True)
def reset_proxy_state():
    """Đặt lại trạng thái toàn cục của DNS proxy trước mỗi test."""
    dns_proxy.allowed = set()
    dns_proxy.blocked = set()
    dns_proxy.policy_version = None
    yield
    dns_proxy.allowed = set()
    dns_proxy.blocked = set()
    dns_proxy.policy_version = None


def test_nt6_whitelist_is_immutable():
    """SAFETY_WHITELIST phải là frozenset để không thể bị sửa đổi lúc chạy."""
    assert isinstance(dns_proxy.SAFETY_WHITELIST, frozenset)
    with pytest.raises(AttributeError):
        dns_proxy.SAFETY_WHITELIST.add("bad.example")  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    "domain",
    [
        # Tổng đài bảo vệ trẻ em 111
        "tongdai111.vn",
        "www.tongdai111.vn",
        "treem.gov.vn",
        "molisa.gov.vn",
        "childhelplineinternational.org",
        # Dịch vụ cứu hộ, y tế, công an, thiên tai
        "bocongan.gov.vn",
        "dichvucong.bocongan.gov.vn",
        "moh.gov.vn",
        "chinhphu.vn",
        "dichvucong.gov.vn",
        "nchmf.gov.vn",
        "redcross.org.vn",
        # Cổng thông tin trường học & ngành giáo dục
        "hcmus.edu.vn",
        "portal.hcmus.edu.vn",
        "hcm.edu.vn",
        "moet.gov.vn",
        "csdl.moet.gov.vn",
        "igiaoduc.vn",
    ],
)
def test_nt6_essential_domains_are_whitelisted(domain: str):
    """Mọi miền trường học, tổng đài 111 và cứu hộ đều được nhận diện trong NT6."""
    assert dns_proxy.is_safe_whitelisted(domain) is True


def test_nt6_case_insensitive_and_trailing_dot():
    """Chuẩn hóa tên miền hoa/thường và dấu chấm cuối theo RFC 1035/4343."""
    assert dns_proxy.is_safe_whitelisted("WWW.TongDai111.VN.") is True
    assert dns_proxy.is_safe_whitelisted("Portal.HCMUS.EDU.VN.") is True


@pytest.mark.parametrize(
    "spoofed_domain",
    [
        "faketongdai111.vn",
        "tongdai111.vn.evil.example",
        "hcmus.edu.vn.game.example",
        "edu.vn.bypass.test",
        "my-edu-vn.example",
    ],
)
def test_nt6_rejects_spoofed_domains(spoofed_domain: str):
    """Chống giả mạo tên miền (ghép tiền tố hoặc gắn làm miền con của miền lạ)."""
    dns_proxy.apply_policy(
        {
            "version": 1,
            "blocked_domains": [
                "faketongdai111.vn",
                "evil.example",
                "game.example",
                "bypass.test",
                "my-edu-vn.example",
            ],
        }
    )
    assert dns_proxy.is_safe_whitelisted(spoofed_domain) is False
    assert dns_proxy.is_blocked(spoofed_domain) is True


def test_nt6_cannot_be_overridden_by_legacy_policy():
    """Server gửi /policy cũ đòi chặn miền NT6 thì agent vẫn bắt buộc cho qua."""
    dns_proxy.apply_policy(
        {
            "version": 2,
            "blocked_domains": [
                "tongdai111.vn",
                "hcmus.edu.vn",
                "edu.vn",
                "bocongan.gov.vn",
                "moh.gov.vn",
                "blocked.example",
            ],
        }
    )
    assert dns_proxy.is_blocked("tongdai111.vn") is False
    assert dns_proxy.is_blocked("www.tongdai111.vn") is False
    assert dns_proxy.is_blocked("portal.hcmus.edu.vn") is False
    assert dns_proxy.is_blocked("bocongan.gov.vn") is False
    assert dns_proxy.is_blocked("moh.gov.vn") is False
    # Miền thường nằm trong danh sách chặn vẫn bị chặn bình thường
    assert dns_proxy.is_blocked("blocked.example") is True
    assert dns_proxy.is_blocked("sub.blocked.example") is True


def test_nt6_and_allowed_domains_priority_in_v1_policy():
    """Kiểm tra đúng thứ tự ưu tiên mục 1.3 trong docs/API.md với cấu trúc policy.web."""
    dns_proxy.apply_policy(
        {
            "version": 3,
            "web": {
                "blocked_domains": ["tongdai111.vn", "khanacademy.org", "social.example"],
                "allowed_domains": ["khanacademy.org"],
            },
        }
    )
    # Ưu tiên 1: NT6 thắng blocked_domains
    assert dns_proxy.is_blocked("tongdai111.vn") is False
    # Ưu tiên 2: allowed_domains thắng blocked_domains
    assert dns_proxy.is_blocked("www.khanacademy.org") is False
    # Ưu tiên 3: blocked_domains chặn miền và miền con
    assert dns_proxy.is_blocked("app.social.example") is True


def test_handle_forwards_nt6_and_blocks_regular_domain():
    """Kiểm thử luồng gói tin UDP: miền NT6 được forward lên upstream, miền chặn trả 127.0.0.2."""
    dns_proxy.apply_policy(
        {
            "version": 4,
            "blocked_domains": ["tongdai111.vn", "blocked.example"],
        }
    )
    fake_sock = MagicMock()
    client_addr = ("127.0.0.1", 54321)
    upstream_reply = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"

    with patch.object(dns_proxy, "forward", return_value=upstream_reply) as mock_forward:
        # 1. Truy vấn tongdai111.vn dù nằm trong blocked_domains vẫn phải gọi forward()
        q_safe = build_dns_query("tongdai111.vn")
        dns_proxy.handle(fake_sock, q_safe, client_addr)
        mock_forward.assert_called_once_with(q_safe)
        fake_sock.sendto.assert_called_once_with(upstream_reply, client_addr)

        mock_forward.reset_mock()
        fake_sock.reset_mock()

        # 2. Truy vấn blocked.example phải trả về IP sinkhole 127.0.0.2 và không gọi forward()
        q_blocked = build_dns_query("blocked.example")
        dns_proxy.handle(fake_sock, q_blocked, client_addr)
        mock_forward.assert_not_called()
        sent_packet, sent_addr = fake_sock.sendto.call_args[0]
        assert sent_addr == client_addr
        assert sent_packet[-4:] == socket.inet_aton(dns_proxy.SINKHOLE)
