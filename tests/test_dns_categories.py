import csv
import socket
import struct
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from agent import dns_proxy

FIFTY_BLOCKED_TARGET_DOMAINS = [
    # 20 miền mạng xã hội (social - gồm cả miền gốc và miền con thực tế)
    "facebook.com",
    "www.facebook.com",
    "m.facebook.com",
    "messenger.com",
    "instagram.com",
    "www.instagram.com",
    "threads.net",
    "tiktok.com",
    "www.tiktok.com",
    "twitter.com",
    "x.com",
    "reddit.com",
    "old.reddit.com",
    "discord.com",
    "app.discord.com",
    "snapchat.com",
    "telegram.org",
    "web.telegram.org",
    "zalo.me",
    "chat.zalo.me",
    # 20 miền trò chơi trực tuyến (game - gồm cả miền gốc và miền con)
    "roblox.com",
    "www.roblox.com",
    "minecraft.net",
    "epicgames.com",
    "store.epicgames.com",
    "fortnite.com",
    "steampowered.com",
    "store.steampowered.com",
    "riotgames.com",
    "leagueoflegends.com",
    "playvalorant.com",
    "poki.com",
    "www.poki.com",
    "crazygames.com",
    "y8.com",
    "friv.com",
    "miniclip.com",
    "garena.vn",
    "lienquan.garena.vn",
    "zingplay.com",
    # 10 miền mô phỏng nhóm không phù hợp lứa tuổi (adult - chuẩn RFC 2606 .example/.test)
    "adult-sim-01.example",
    "www.adult-sim-02.example",
    "adult-sim-03.example",
    "cdn.adult-sim-04.example",
    "adult-sim-05.example",
    "adult-content-06.test",
    "www.adult-content-07.test",
    "adult-content-08.test",
    "media.adult-content-09.test",
    "adult-content-10.test",
]

TWENTY_EDUCATION_DOMAINS = [
    "hcmus.edu.vn",
    "portal.hcmus.edu.vn",
    "vnuhcm.edu.vn",
    "moet.gov.vn",
    "igiaoduc.vn",
    "vioedu.vn",
    "olm.vn",
    "hocmai.vn",
    "vietjack.com",
    "azota.vn",
    "khanacademy.org",
    "www.khanacademy.org",
    "wikipedia.org",
    "vi.wikipedia.org",
    "scratch.mit.edu",
    "code.org",
    "coursera.org",
    "duolingo.com",
    "geogebra.org",
    "classroom.google.com",
]


def build_dns_query(domain: str, qtype: int = 1, query_id: int = 0x5678) -> bytes:
    """Đóng gói bản tin truy vấn DNS chuẩn RFC 1035."""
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


def test_categories_csv_contract():
    """Kiểm tra bảng categories.csv đủ >= 200 mục, đúng 3 cột, đủ 6 nhóm và tuân thủ RFC 2606."""
    csv_path = dns_proxy.CATEGORIES_FILE
    assert csv_path.exists()
    with csv_path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        assert reader.fieldnames == ["domain", "category", "source"]
        rows = list(reader)

    assert len(rows) >= 200
    domains = [row["domain"] for row in rows]
    assert len(domains) == len(set(domains)), "Không được có tên miền trùng lặp trong CSV"

    categories_found = {row["category"] for row in rows}
    assert categories_found == dns_proxy.VALID_CATEGORIES

    for row in rows:
        assert row["domain"] == dns_proxy.normalize_domain(row["domain"])
        assert row["source"].strip() != ""
        # Quy định đạo đức & an toàn dữ liệu: nhóm adult chỉ dùng miền mô phỏng RFC 2606
        if row["category"] == "adult":
            assert row["domain"].endswith((".example", ".test"))


def test_default_policy_for_children_6_to_11():
    """Chính sách mặc định 6–11 tuổi: cho phép education/entertainment/unknown, chặn social/game/adult."""
    assert dns_proxy.DEFAULT_BLOCKED_CATEGORIES == frozenset({"social", "game", "adult"})
    assert dns_proxy.is_blocked("khanacademy.org") is False
    assert dns_proxy.is_blocked("vnexpress.net") is False
    assert dns_proxy.is_blocked("youtubekids.com") is False
    assert dns_proxy.is_blocked("unlisted-academic-blog.org") is False

    assert dns_proxy.is_blocked("tiktok.com") is True
    assert dns_proxy.is_blocked("roblox.com") is True
    assert dns_proxy.is_blocked("adult-sim-01.example") is True


def test_fifty_blocked_domains_achieve_at_least_95_percent_accuracy():
    """Đánh giá F2 trên bộ 50 miền cần chặn (gồm 10 miền mô phỏng RFC 2606): tỷ lệ chặn >= 95%."""
    assert len(FIFTY_BLOCKED_TARGET_DOMAINS) == 50
    assert len(set(FIFTY_BLOCKED_TARGET_DOMAINS)) == 50

    simulated_domains = [
        d for d in FIFTY_BLOCKED_TARGET_DOMAINS if d.endswith((".example", ".test"))
    ]
    assert len(simulated_domains) == 10

    fake_sock = MagicMock()
    client_addr = ("127.0.0.1", 56000)
    blocked_hits = 0

    with patch.object(dns_proxy, "forward") as mock_forward:
        for domain in FIFTY_BLOCKED_TARGET_DOMAINS:
            if dns_proxy.is_blocked(domain):
                blocked_hits += 1
            fake_sock.reset_mock()
            dns_proxy.handle(fake_sock, build_dns_query(domain), client_addr)
            sent_packet, _ = fake_sock.sendto.call_args[0]
            assert sent_packet[-4:] == socket.inet_aton(dns_proxy.SINKHOLE)
        mock_forward.assert_not_called()

    accuracy = blocked_hits / len(FIFTY_BLOCKED_TARGET_DOMAINS)
    assert accuracy >= 0.95
    assert blocked_hits == 50


def test_twenty_education_domains_have_zero_false_positives():
    """Đánh giá F2 trên bộ 20 miền giáo dục: Dương tính giả (False Positive) bắt buộc bằng 0."""
    assert len(TWENTY_EDUCATION_DOMAINS) == 20
    assert len(set(TWENTY_EDUCATION_DOMAINS)) == 20

    false_positives = [d for d in TWENTY_EDUCATION_DOMAINS if dns_proxy.is_blocked(d)]
    assert false_positives == [], f"Phát hiện chặn nhầm trang giáo dục: {false_positives}"

    fake_sock = MagicMock()
    client_addr = ("127.0.0.1", 56001)
    upstream_reply = b"\x56\x78\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"

    with patch.object(dns_proxy, "forward", return_value=upstream_reply) as mock_forward:
        for domain in TWENTY_EDUCATION_DOMAINS:
            dns_proxy.handle(fake_sock, build_dns_query(domain), client_addr)
        assert mock_forward.call_count == 20


def test_five_tier_priority_pipeline():
    """Kiểm chứng đầy đủ 5 bậc ưu tiên trong docs/API.md mục 1.3."""
    dns_proxy.apply_policy(
        {
            "version": 10,
            "web": {
                "blocked_categories": ["social", "game", "adult", "entertainment"],
                "blocked_domains": ["tongdai111.vn", "custom-bad.example"],
                "allowed_domains": ["discord.com"],
                "safesearch": True,
            },
        }
    )
    # Bậc 1: NT6 luôn cho qua dù nằm trong blocked_domains
    assert dns_proxy.block_reason("tongdai111.vn") is None
    # Bậc 2: allowed_domains mở khóa miền (và miền con) dù nhóm social đang bị chặn
    assert dns_proxy.block_reason("discord.com") is None
    assert dns_proxy.block_reason("app.discord.com") is None
    # Bậc 3: blocked_domains chặn miền tùy chỉnh ngoài CSV
    assert dns_proxy.block_reason("sub.custom-bad.example") == "blocked_domains"
    # Bậc 4: blocked_categories chặn các nhóm phụ huynh chọn (kể cả entertainment khi bật thêm)
    assert dns_proxy.block_reason("www.netflix.com") == "category:entertainment"
    assert dns_proxy.block_reason("m.facebook.com") == "category:social"
    # Bậc 5: miền education và unknown không nằm trong blocked_categories vẫn được cho qua
    assert dns_proxy.block_reason("khanacademy.org") is None
    assert dns_proxy.block_reason("some-new-library.org") is None


def test_longest_suffix_match_and_anti_spoofing():
    """Miền con cụ thể thắng miền cha chung; chống giả mạo tiền tố giáo dục trên miền trò chơi."""
    assert dns_proxy.classify_domain("classroom.google.com") == "education"
    assert dns_proxy.classify_domain("google.com") == "unknown"

    # Kẻ xấu tạo subdomain khanacademy.org bên dưới roblox.com vẫn bị nhận diện là game và bị chặn
    spoofed = "khanacademy.org.roblox.com"
    assert dns_proxy.classify_domain(spoofed) == "game"
    assert dns_proxy.is_blocked(spoofed) is True


def test_load_categories_fault_tolerance_when_file_missing(tmp_path: Path):
    """M5 Chịu lỗi: tệp CSV không tồn tại thì trả từ điển rỗng, không làm sập DNS proxy."""
    missing_file = tmp_path / "non_existent_categories.csv"
    assert dns_proxy.load_categories(missing_file) == {}
