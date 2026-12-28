import json
import socket
import struct
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from agent import dns_proxy


def build_dns_query(domain: str, qtype: int = 1, query_id: int = 0x7788) -> bytes:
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


def test_default_policy_cache_path_resolution(monkeypatch: pytest.MonkeyPatch):
    """Ưu tiên OGK_POLICY_CACHE, sau đó đến %ProgramData%\\OpenGuardKids\\dns_policy_cache.json."""
    monkeypatch.setenv("OGK_POLICY_CACHE", "D:/custom/cache.json")
    assert dns_proxy.default_policy_cache_path() == Path("D:/custom/cache.json")

    monkeypatch.delenv("OGK_POLICY_CACHE", raising=False)
    monkeypatch.setenv("ProgramData", "C:/ProgramData")
    assert dns_proxy.default_policy_cache_path() == (
        Path("C:/ProgramData") / "OpenGuardKids" / "dns_policy_cache.json"
    )

    monkeypatch.delenv("ProgramData", raising=False)
    assert dns_proxy.default_policy_cache_path().name == "dns_policy_cache.json"


def test_save_policy_cache_atomic_write_leaves_no_tmp_file(tmp_path: Path):
    """Ghi nguyên tử qua tệp .tmp rồi os.replace, không để sót tệp nháp trên đĩa."""
    cache_file = tmp_path / "OpenGuardKids" / "dns_policy_cache.json"
    policy = {
        "version": 5,
        "web": {
            "blocked_domains": ["offline-block.example"],
            "allowed_domains": ["discord.com"],
            "blocked_categories": ["social", "game", "adult"],
            "safesearch": True,
        },
    }
    assert dns_proxy.apply_policy(policy, persist=True, cache_path=cache_file) is True
    assert cache_file.exists()
    assert not cache_file.with_suffix(".json.tmp").exists()
    saved = json.loads(cache_file.read_text(encoding="utf-8"))
    assert saved == policy


def test_offline_startup_restores_cached_policy_and_blocks(tmp_path: Path):
    """Khởi động lại lúc mất mạng (không gọi được Server) vẫn khôi phục và chặn theo luật cũ."""
    cache_file = tmp_path / "dns_policy_cache.json"
    online_policy = {
        "version": 7,
        "web": {
            "blocked_domains": ["offline-game.example", "tongdai111.vn"],
            "allowed_domains": ["discord.com"],
            "blocked_categories": ["social", "game", "adult", "entertainment"],
            "safesearch": False,
        },
    }
    # 1. Lúc còn mạng: nhận luật v7 từ Server và lưu xuống đĩa
    assert dns_proxy.apply_policy(online_policy, persist=True, cache_path=cache_file) is True

    # 2. Giả lập tắt máy khởi động lại (RAM bị xóa trắng về mặc định ban đầu)
    dns_proxy.allowed = set()
    dns_proxy.blocked = set()
    dns_proxy.blocked_categories = set(dns_proxy.DEFAULT_BLOCKED_CATEGORIES)
    dns_proxy.safesearch_enabled = True
    dns_proxy.policy_version = None
    assert dns_proxy.is_blocked("offline-game.example") is False

    # 3. Khởi động lúc mất mạng: nạp lại từ đĩa trước khi nối được với Server
    assert dns_proxy.load_cached_policy(cache_file) is True
    assert dns_proxy.policy_version == 7
    assert dns_proxy.safesearch_enabled is False
    assert dns_proxy.is_blocked("sub.offline-game.example") is True
    assert dns_proxy.is_blocked("www.netflix.com") is True
    assert dns_proxy.is_blocked("app.discord.com") is False
    # Whitelist NT6 vẫn luôn thắng luật đọc từ đĩa
    assert dns_proxy.is_blocked("tongdai111.vn") is False

    # Kiểm chứng gói tin UDP thật trả về Sinkhole 127.0.0.2 ngay khi đang ngoại tuyến
    fake_sock = MagicMock()
    client_addr = ("127.0.0.1", 57000)
    with patch.object(dns_proxy, "forward") as mock_forward:
        dns_proxy.handle(fake_sock, build_dns_query("offline-game.example"), client_addr)
        mock_forward.assert_not_called()
    sent_packet, _ = fake_sock.sendto.call_args[0]
    assert sent_packet[-4:] == socket.inet_aton(dns_proxy.SINKHOLE)


def test_anti_rollback_protects_cached_policy_from_stale_versions(tmp_path: Path):
    """Từ chối gói luật có version nhỏ hơn hoặc bằng bản đang áp (chống hạ cấp phiên bản)."""
    cache_file = tmp_path / "dns_policy_cache.json"
    v7 = {"version": 7, "blocked_domains": ["current.example"]}
    v3_stale = {"version": 3, "blocked_domains": []}
    v8_newer = {"version": 8, "blocked_domains": ["current.example", "new.example"]}

    assert dns_proxy.apply_policy(v7, persist=True, cache_path=cache_file) is True
    # Gói cũ v3 hoặc trùng v7 đều bị từ chối và không được phép ghi đè lên đĩa
    assert dns_proxy.apply_policy(v3_stale, persist=True, cache_path=cache_file) is False
    assert dns_proxy.apply_policy(v7, persist=True, cache_path=cache_file) is False
    assert dns_proxy.policy_version == 7
    assert dns_proxy.is_blocked("current.example") is True
    assert json.loads(cache_file.read_text(encoding="utf-8"))["version"] == 7

    # Gói mới hơn v8 được chấp nhận và cập nhật xuống đĩa
    assert dns_proxy.apply_policy(v8_newer, persist=True, cache_path=cache_file) is True
    assert dns_proxy.policy_version == 8
    assert dns_proxy.is_blocked("new.example") is True
    assert json.loads(cache_file.read_text(encoding="utf-8"))["version"] == 8


@pytest.mark.parametrize(
    "bad_content",
    [
        "{broken json half written",
        json.dumps({"version": "not-an-int", "blocked_domains": []}),
        json.dumps({"version": True, "blocked_domains": []}),
        json.dumps({"version": -1, "blocked_domains": []}),
        json.dumps({"version": 2, "blocked_domains": "example.com"}),
        json.dumps({"version": 2, "web": {"blocked_categories": "social"}}),
    ],
)
def test_corrupted_cache_file_is_ignored_safely(tmp_path: Path, bad_content: str):
    """Tệp cache bị hỏng hoặc sai kiểu dữ liệu bị bỏ qua êm ái, giữ nguyên mặc định 6–11 tuổi."""
    cache_file = tmp_path / "corrupted_cache.json"
    cache_file.write_text(bad_content, encoding="utf-8")

    assert dns_proxy.load_cached_policy(cache_file) is False
    assert dns_proxy.policy_version is None
    assert dns_proxy.blocked_categories == set(dns_proxy.DEFAULT_BLOCKED_CATEGORIES)
    assert dns_proxy.is_blocked("tiktok.com") is True
