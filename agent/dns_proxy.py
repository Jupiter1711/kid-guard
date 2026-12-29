import csv
import hmac
import html
import json
import os
import re
import socket
import sqlite3
import struct
import threading
import time
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

SERVER = os.environ.get("OGK_SERVER", "http://10.0.2.2:8000")
UPSTREAM = (os.environ.get("OGK_UPSTREAM", "10.0.2.3"), 53)
DNS_PORT = int(os.environ.get("OGK_DNS_PORT", "53"))
LISTEN = ("127.0.0.1", DNS_PORT)
LISTEN_V6 = ("::1", DNS_PORT)
SINKHOLE = os.environ.get("OGK_SINKHOLE", "127.0.0.2")
BLOCK_PAGE_PORT = int(os.environ.get("OGK_BLOCK_PAGE_PORT", "80"))
POLL_SECONDS = 10
TTL = 60
TYPE_A = 1
TYPE_CNAME = 5
TYPE_AAAA = 28
RCODE_NXDOMAIN = 3

PAGE = """<!DOCTYPE html>
<html lang="vi"><head><meta charset="utf-8"><title>Trang bị chặn</title></head>
<body style="font-family: system-ui, sans-serif; max-width: 560px; margin: 64px auto; padding: 0 16px; color: #222">
<h1 style="color: #b3261e">Trang {host} đang bị chặn</h1>
<p>Bố mẹ đã đặt luật chặn trang này (luật v{version}).</p>
<p>Nếu em nghĩ trang này bị chặn nhầm, hãy nói với bố mẹ nhé.</p>
<p style="color: #666; font-size: 14px">OpenGuard Kids</p>
</body></html>"""

# NT6: Danh sách miễn chặn vĩnh viễn (cố định trong agent, server không thể ghi đè)
SAFETY_WHITELIST = frozenset(
    {
        # Tổng đài Quốc gia Bảo vệ Trẻ em 111 & cơ quan bảo vệ trẻ em
        "tongdai111.vn",
        "treem.gov.vn",
        "molisa.gov.vn",
        "childhelplineinternational.org",
        # Cứu hộ khẩn cấp, y tế (115), công an (113/114), thiên tai & chữ thập đỏ
        "bocongan.gov.vn",
        "moh.gov.vn",
        "chinhphu.vn",
        "dichvucong.gov.vn",
        "nchmf.gov.vn",
        "redcross.org.vn",
        # Cổng thông tin trường học (.edu.vn) & Bộ Giáo dục và Đào tạo
        "edu.vn",
        "moet.gov.vn",
        "igiaoduc.vn",
    }
)

# NT6 / Bảo vệ an toàn: không ghi lịch sử truy vấn khi trẻ tìm tới trang cầu cứu
HELP_DOMAINS = frozenset({"tongdai111.vn", "treem.gov.vn", "childhelplineinternational.org"})

# D11 / F2: Chống vượt rào qua DoH (Canary domain trả NXDOMAIN + chặn điểm cuối DoH công cộng)
DOH_CANARY_DOMAINS = frozenset(
    {
        "use-application-dns.net",  # Mozilla Firefox DoH canary
        "_dns.resolver.arpa",  # RFC 9462 DDR auto-upgrade discovery
    }
)

DOH_ENDPOINTS = frozenset(
    {
        "dns.google",
        "dns.google.com",
        "dns64.dns.google",
        "cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "one.one.one.one",
        "1dot1dot1dot1.cloudflare-dns.com",
        "dns.quad9.net",
        "dns9.quad9.net",
        "doh.opendns.com",
        "doh.familyshield.opendns.com",
        "dns.adguard-dns.com",
        "unfiltered.adguard-dns.com",
        "dns.nextdns.io",
        "doh.cleanbrowsing.org",
    }
)

# F2: Cưỡng chế SafeSearch qua bản ghi DNS (CNAME + VIP IPv4/IPv6 chính thức)
GOOGLE_SAFESEARCH = ("forcesafesearch.google.com", "216.239.38.120", "2001:4860:4802:32::78")
YOUTUBE_SAFESEARCH = ("restrict.youtube.com", "216.239.38.120", "2001:4860:4802:32::78")
BING_SAFESEARCH = ("strict.bing.com", "204.79.197.220", None)

SAFESEARCH_TARGETS: dict[str, tuple[str, str, str | None]] = {
    # Google Search (chỉ khớp đúng miền tìm kiếm, không ảnh hưởng Classroom/Docs/Gmail)
    "google.com": GOOGLE_SAFESEARCH,
    "www.google.com": GOOGLE_SAFESEARCH,
    "google.com.vn": GOOGLE_SAFESEARCH,
    "www.google.com.vn": GOOGLE_SAFESEARCH,
    "google.co.uk": GOOGLE_SAFESEARCH,
    "www.google.co.uk": GOOGLE_SAFESEARCH,
    "google.co.jp": GOOGLE_SAFESEARCH,
    "www.google.co.jp": GOOGLE_SAFESEARCH,
    "google.com.sg": GOOGLE_SAFESEARCH,
    "www.google.com.sg": GOOGLE_SAFESEARCH,
    "google.com.au": GOOGLE_SAFESEARCH,
    "www.google.com.au": GOOGLE_SAFESEARCH,
    "forcesafesearch.google.com": GOOGLE_SAFESEARCH,
    # YouTube Strict Restricted Mode (theo tài liệu quản trị mạng của Google)
    "youtube.com": YOUTUBE_SAFESEARCH,
    "www.youtube.com": YOUTUBE_SAFESEARCH,
    "m.youtube.com": YOUTUBE_SAFESEARCH,
    "youtubei.googleapis.com": YOUTUBE_SAFESEARCH,
    "youtube.googleapis.com": YOUTUBE_SAFESEARCH,
    "youtube-nocookie.com": YOUTUBE_SAFESEARCH,
    "www.youtube-nocookie.com": YOUTUBE_SAFESEARCH,
    "restrict.youtube.com": YOUTUBE_SAFESEARCH,
    # Microsoft Bing Strict SafeSearch
    "bing.com": BING_SAFESEARCH,
    "www.bing.com": BING_SAFESEARCH,
    "www2.bing.com": BING_SAFESEARCH,
    "strict.bing.com": BING_SAFESEARCH,
}

# D2 / NT2 / NT4: Trích xuất tên miền cấp 2 & thông báo khay hệ thống khi chặn tên miền
NOTIFY_COOLDOWN_SECONDS = float(os.environ.get("OGK_NOTIFY_COOLDOWN", "60"))
QUERY_COOLDOWN_SECONDS = float(os.environ.get("OGK_QUERY_COOLDOWN", "300"))
MAX_BLOCK_EVENTS = 100
MAX_QUERY_CACHE = 1000
LOCAL_EVENTS_PATH = "/__ogk__/blocked-events"
IGNORED_QUERY_SUFFIXES = (
    ".arpa",
    ".local",
    ".lan",
    ".home",
    ".internal",
    ".localhost",
    ".invalid",
)
_VALID_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)

MULTI_PART_TLDS = frozenset(
    {
        "com.vn",
        "net.vn",
        "org.vn",
        "edu.vn",
        "gov.vn",
        "int.vn",
        "ac.vn",
        "pro.vn",
        "info.vn",
        "health.vn",
        "name.vn",
        "biz.vn",
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "co.jp",
        "ne.jp",
        "or.jp",
        "ac.jp",
        "com.sg",
        "edu.sg",
        "gov.sg",
        "com.au",
        "edu.au",
        "gov.au",
        "org.au",
    }
)

REASON_LABELS_VI: dict[str, str] = {
    "blocked_domains": "Bố mẹ đã thêm trang này vào danh sách chặn",
    "category:social": "Thuộc nhóm Mạng xã hội bố mẹ đang tạm chặn",
    "category:game": "Thuộc nhóm Trò chơi trực tuyến bố mẹ đang tạm chặn",
    "category:adult": "Bố mẹ tạm chặn vì nội dung chưa phù hợp với lứa tuổi của em",
    "category:entertainment": "Thuộc nhóm Giải trí bố mẹ đang tạm chặn",
    "category:unknown": "Trang web chưa được phân loại theo luật của bố mẹ",
}

BlockEventListener = Callable[[dict[str, object]], None]
QueryEventListener = Callable[[dict[str, object]], None]
_notify_lock = threading.Lock()
_last_notified_at: dict[str, float] = {}
_block_events: list[dict[str, object]] = []
_next_event_seq: int = 1
_block_listeners: list[BlockEventListener] = []
_query_lock = threading.Lock()
_last_queried_at: dict[str, float] = {}
_query_listeners: list[QueryEventListener] = []


def extract_registrable_domain(name: str) -> str:
    """Trích xuất tên miền cấp hai (registrable domain) tuân thủ nguyên tắc NT2."""
    normalized = normalize_domain(name)
    if not normalized:
        return ""
    labels = normalized.split(".")
    if len(labels) <= 2:
        return normalized
    if ".".join(labels[-2:]) in MULTI_PART_TLDS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def format_block_reason_vi(reason: str) -> str:
    return REASON_LABELS_VI.get(reason, "Bố mẹ đã đặt luật tạm chặn trang web này")


def register_block_listener(listener: BlockEventListener) -> None:
    with _notify_lock:
        if listener not in _block_listeners:
            _block_listeners.append(listener)


def unregister_block_listener(listener: BlockEventListener) -> None:
    with _notify_lock:
        if listener in _block_listeners:
            _block_listeners.remove(listener)


def clear_block_notifications() -> None:
    global _next_event_seq
    with _notify_lock:
        _last_notified_at.clear()
        _block_events.clear()
        _next_event_seq = 1


def record_block_notification(
    name: str,
    reason: str,
    *,
    now_monotonic: float | None = None,
) -> dict[str, object] | None:
    """Ghi nhận sự kiện chặn tên miền cấp 2 (có cooldown chống bão popup) và báo cho Tray UI."""
    if reason == "doh_endpoint":
        # Truy vấn kỹ thuật nền của trình duyệt tới máy chủ DoH không bật popup làm rối trẻ
        return None
    subject = extract_registrable_domain(name)
    if not subject:
        return None
    now = time.monotonic() if now_monotonic is None else now_monotonic
    reason_vi = format_block_reason_vi(reason)

    global _next_event_seq
    with _notify_lock:
        last_seen = _last_notified_at.get(subject)
        if last_seen is not None and (now - last_seen) < NOTIFY_COOLDOWN_SECONDS:
            return None
        _last_notified_at[subject] = now
        event: dict[str, object] = {
            "seq": _next_event_seq,
            "ts": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "domain": subject,
            "reason": reason,
            "reason_vi": reason_vi,
            "message_vi": (
                f"Trang {subject} đang tạm chặn ({reason_vi}). "
                "Nếu em nghĩ bị chặn nhầm, hãy nói với bố mẹ nhé."
            ),
            "policy_version": policy_version,
        }
        _next_event_seq += 1
        _block_events.append(event)
        if len(_block_events) > MAX_BLOCK_EVENTS:
            del _block_events[: len(_block_events) - MAX_BLOCK_EVENTS]
        listeners = list(_block_listeners)

    for listener in listeners:
        try:
            listener(event)
        except Exception as error:
            log(f"tray listener error ({error})")
    return event


def get_blocked_events_since(after_seq: int = 0) -> tuple[list[dict[str, object]], int]:
    with _notify_lock:
        latest = _next_event_seq - 1
        events = [dict(ev) for ev in _block_events if int(ev["seq"]) > after_seq]  # type: ignore[arg-type]
    return events, latest


def register_query_listener(listener: QueryEventListener) -> None:
    with _query_lock:
        if listener not in _query_listeners:
            _query_listeners.append(listener)


def unregister_query_listener(listener: QueryEventListener) -> None:
    with _query_lock:
        if listener in _query_listeners:
            _query_listeners.remove(listener)


def clear_query_notifications() -> None:
    with _query_lock:
        _last_queried_at.clear()


def record_domain_query(
    name: str,
    *,
    qtype: int = TYPE_A,
    now_monotonic: float | None = None,
) -> dict[str, object] | None:
    """Ghi nhận truy vấn tên miền cấp 2 được phép (NT2) với cửa sổ chống trùng 5 phút."""
    if qtype not in (TYPE_A, TYPE_AAAA):
        return None
    normalized = normalize_domain(name)
    if (
        not normalized
        or "." not in normalized
        or normalized.endswith(IGNORED_QUERY_SUFFIXES)
        or any(label.startswith("_") for label in normalized.split("."))
        or matches_domain(normalized, HELP_DOMAINS)
    ):
        return None
    subject = extract_registrable_domain(normalized)
    if not subject or len(subject) > 253 or not _VALID_DOMAIN_RE.fullmatch(subject):
        return None

    now = time.monotonic() if now_monotonic is None else now_monotonic
    with _query_lock:
        last_seen = _last_queried_at.get(subject)
        if last_seen is not None and (now - last_seen) < QUERY_COOLDOWN_SECONDS:
            return None
        if len(_last_queried_at) >= MAX_QUERY_CACHE:
            cutoff = now - QUERY_COOLDOWN_SECONDS
            expired = [dom for dom, ts in _last_queried_at.items() if ts <= cutoff]
            for dom in expired:
                del _last_queried_at[dom]
            if len(_last_queried_at) >= MAX_QUERY_CACHE:
                oldest = min(_last_queried_at, key=_last_queried_at.__getitem__)
                del _last_queried_at[oldest]
        _last_queried_at[subject] = now
        event: dict[str, object] = {
            "ts": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "domain": subject,
            "policy_version": policy_version,
        }
        listeners = list(_query_listeners)

    for listener in listeners:
        try:
            listener(event)
        except Exception as error:
            log(f"query listener error ({error})")
    return event


# F2: Phân loại tên miền 6 nhóm & chính sách mặc định cho trẻ 6–11 tuổi (docs/API.md mục 1.3)
CATEGORIES_FILE = Path(__file__).resolve().with_name("categories.csv")
VALID_CATEGORIES = frozenset({"education", "entertainment", "social", "game", "adult", "unknown"})
DEFAULT_BLOCKED_CATEGORIES = frozenset({"social", "game", "adult"})


def default_policy_cache_path() -> Path:
    override = os.environ.get("OGK_POLICY_CACHE")
    if override:
        return Path(override)
    program_data = os.environ.get("ProgramData")
    if program_data:
        return Path(program_data) / "OpenGuardKids" / "dns_policy_cache.json"
    return Path(__file__).resolve().with_name("dns_policy_cache.json")


def default_agent_db_path() -> Path:
    override = os.environ.get("OGK_AGENT_DB")
    if override:
        return Path(override)
    program_data = os.environ.get("ProgramData")
    if program_data:
        return Path(program_data) / "OpenGuardKids" / "agent.db"
    return Path(__file__).resolve().with_name("agent.db")


POLICY_CACHE_FILE = default_policy_cache_path()
AGENT_DB_FILE = default_agent_db_path()

allowed: set[str] = set()
blocked: set[str] = set()
blocked_categories: set[str] = set(DEFAULT_BLOCKED_CATEGORIES)
safesearch_enabled: bool = True
policy_version: int | None = None
suspended = False  # phụ huynh cho tạm nghỉ (F4), service bật tắt cờ này
policy_child_id: int | None = None
verified_paired_version: int | None = None
verified_paired_child_id: int | None = None
log_lock = threading.Lock()


def log(message):
    with log_lock:
        print(f"{datetime.now():%H:%M:%S} {message}", flush=True)


def normalize_domain(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


def load_categories(path: Path = CATEGORIES_FILE) -> dict[str, str]:
    catalog: dict[str, str] = {}
    try:
        with path.open(encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                domain = normalize_domain(row.get("domain") or "")
                category = (row.get("category") or "").strip().lower()
                if domain and category in VALID_CATEGORIES:
                    catalog[domain] = category
    except OSError as error:
        log(f"cannot read categories file {path} ({error})")
    return catalog


CATEGORY_MAP: dict[str, str] = load_categories()


def classify_domain(name: str, catalog: dict[str, str] | None = None) -> str:
    normalized = normalize_domain(name)
    if not normalized:
        return "unknown"
    lookup = CATEGORY_MAP if catalog is None else catalog
    labels = normalized.split(".")
    for i in range(len(labels)):
        category = lookup.get(".".join(labels[i:]))
        if category is not None:
            return category
    return "unknown"


def encode_dns_name(domain: str) -> bytes:
    normalized = normalize_domain(domain)
    if not normalized:
        return b"\x00"
    labels = (bytes([len(part)]) + part.encode("ascii") for part in normalized.split("."))
    return b"".join(labels) + b"\x00"


def matches_domain(name: str, domains: set[str] | frozenset[str]) -> bool:
    normalized = normalize_domain(name)
    if not normalized or not domains:
        return False
    labels = normalized.split(".")
    return any(".".join(labels[i:]) in domains for i in range(len(labels)))


def is_safe_whitelisted(name: str) -> bool:
    return matches_domain(name, SAFETY_WHITELIST)


def is_canary_domain(name: str) -> bool:
    return matches_domain(name, DOH_CANARY_DOMAINS)


def get_safesearch_target(name: str) -> tuple[str, str, str | None] | None:
    if suspended or not safesearch_enabled:
        return None
    return SAFESEARCH_TARGETS.get(normalize_domain(name))


def save_policy_cache(policy: dict, path: Path | None = None) -> bool:
    target = POLICY_CACHE_FILE if path is None else path
    tmp_path = target.with_suffix(target.suffix + ".tmp")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(policy, ensure_ascii=False, indent=2)
        with tmp_path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
        return True
    except OSError as error:
        log(f"cannot save policy cache to {target} ({error})")
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        return False


def _is_str_list(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def apply_policy(
    policy: dict,
    *,
    persist: bool = False,
    cache_path: Path | None = None,
    force: bool = False,
) -> bool:
    global allowed, blocked, blocked_categories, policy_child_id, policy_version, safesearch_enabled
    if not isinstance(policy, dict):
        return False
    version = policy.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 0:
        return False
    raw_child_id = policy.get("child_id")
    next_child_id = raw_child_id if type(raw_child_id) is int else None
    if not force and policy_version is not None:
        if policy_child_id is not None and next_child_id is None:
            # Không để luật legacy không rõ child_id ghi đè luật của bé đã ghép
            return False
        same_scope = (policy_child_id is None and next_child_id is None) or (
            policy_child_id is not None and next_child_id == policy_child_id
        )
        if same_scope and version <= policy_version:
            if version < policy_version:
                log(f"ignoring older policy v{version} (current v{policy_version})")
            return False
    web = policy.get("web")
    if web is None:
        web = {}
    elif not isinstance(web, dict):
        return False
    raw_blocked = web.get("blocked_domains")
    if raw_blocked is None:
        raw_blocked = policy.get("blocked_domains", [])
    raw_allowed = web.get("allowed_domains", [])
    if not _is_str_list(raw_blocked) or not _is_str_list(raw_allowed):
        return False
    raw_categories = web.get("blocked_categories")
    if raw_categories is None:
        raw_categories = policy.get("blocked_categories")
    if raw_categories is None:
        next_categories = set(DEFAULT_BLOCKED_CATEGORIES)
    else:
        if not _is_str_list(raw_categories):
            return False
        next_categories = {
            c.strip().lower() for c in raw_categories if c.strip().lower() in VALID_CATEGORIES
        }
    raw_safesearch = web.get("safesearch")
    if raw_safesearch is None:
        raw_safesearch = policy.get("safesearch", True)
    if not isinstance(raw_safesearch, bool):
        return False
    blocked = {normalize_domain(d) for d in raw_blocked if normalize_domain(d)}
    allowed = {normalize_domain(d) for d in raw_allowed if normalize_domain(d)}
    blocked_categories = next_categories
    safesearch_enabled = raw_safesearch
    policy_version = version
    policy_child_id = next_child_id
    if persist:
        save_policy_cache(policy, cache_path)
    log(
        f"policy v{policy_version}: blocking {sorted(blocked) or 'nothing'}, "
        f"categories={sorted(blocked_categories) or 'none'}, "
        f"safesearch={'on' if safesearch_enabled else 'off'}"
    )
    return True


def load_cached_policy(path: Path | None = None) -> bool:
    target = POLICY_CACHE_FILE if path is None else path
    if not target.exists():
        return False
    try:
        cached = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        log(f"cannot load policy cache from {target} ({error})")
        return False
    if apply_policy(cached, persist=False):
        log(f"restored cached policy v{policy_version} from {target}")
        return True
    return False


def read_agent_db_settings(db_path: Path | None = None) -> dict[str, object]:
    """Đọc các khóa cấu hình ghép đôi ('device', 'server', 'signed') từ SQLite agent.db."""
    target = default_agent_db_path() if db_path is None else db_path
    if not target.exists():
        return {}
    try:
        conn = sqlite3.connect(target, timeout=0.25)
        try:
            rows = conn.execute(
                "SELECT key, value FROM settings WHERE key IN ('device', 'server', 'signed')"
            ).fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        return {}
    parsed: dict[str, object] = {}
    for key, raw in rows:
        try:
            parsed[str(key)] = json.loads(raw)
        except (TypeError, ValueError):
            continue
    return parsed


def sync_paired_policy_from_agent_db(
    db_path: Path | None = None,
    *,
    pubkey_path: Path | None = None,
    persist: bool = True,
    cache_path: Path | None = None,
) -> tuple[bool, bool]:
    """Nạp và xác thực Ed25519 gói luật 'signed' của máy đã ghép từ SQLite agent.db.

    Trả về `(is_paired, applied)`:
    - `is_paired=True`: máy đã ghép đôi (`settings.device` tồn tại) -> KHÔNG lùi về `/policy` cũ.
    - `applied=True`: vừa xác thực chữ ký Ed25519 thành công và cập nhật luật DNS mới.
    """
    global verified_paired_child_id, verified_paired_version
    saved = read_agent_db_settings(db_path)
    device_info = saved.get("device")
    if not isinstance(device_info, dict):
        return False, False

    envelope = saved.get("signed")
    child_id = device_info.get("child_id")
    if not isinstance(envelope, dict) or type(child_id) is not int:
        return True, False

    key_file = (
        Path(__file__).resolve().with_name("server_pub.pem") if pubkey_path is None else pubkey_path
    )
    if not key_file.exists():
        log(f"paired device found in agent.db but missing public key {key_file}")
        return True, False

    try:
        pubkey_pem = key_file.read_text(encoding="utf-8")
    except OSError as error:
        log(f"cannot read public key {key_file} ({error})")
        return True, False

    if __package__:
        from .dns_service import verify_signed_policy_envelope
    else:
        from dns_service import verify_signed_policy_envelope

    baseline = (
        verified_paired_version
        if verified_paired_child_id is not None and verified_paired_child_id == child_id
        else None
    )
    verdict, verified_policy = verify_signed_policy_envelope(
        envelope,
        public_key_pem=pubkey_pem,
        expected_child_id=child_id,
        current_version=baseline,
    )
    if verdict == "accept" and verified_policy is not None:
        applied = apply_policy(verified_policy, persist=persist, cache_path=cache_path, force=True)
        if applied:
            verified_paired_child_id = child_id
            verified_paired_version = verified_policy["version"]
            return True, True
    elif verdict not in ("unchanged",):
        log(f"rejected signed policy in agent.db ({verdict})")
    return True, False


def poll_policy(
    *,
    persist: bool = False,
    use_agent_db: bool = False,
    agent_db_path: Path | None = None,
    pubkey_path: Path | None = None,
):
    while True:
        try:
            if use_agent_db:
                is_paired, _ = sync_paired_policy_from_agent_db(
                    agent_db_path, pubkey_path=pubkey_path, persist=persist
                )
                if is_paired:
                    time.sleep(POLL_SECONDS)
                    continue
            # SERVER comes from our own config (http/https only); replaced in G2
            with urllib.request.urlopen(f"{SERVER}/policy", timeout=5) as response:  # noqa: S310
                policy = json.loads(response.read().decode("utf-8"))
            apply_policy(policy, persist=persist)
        except (OSError, ValueError) as error:
            log(f"cannot reach server ({error}), keeping last policy")
        time.sleep(POLL_SECONDS)


def parse_question(packet):
    labels = []
    offset = 12
    while packet[offset] != 0:
        length = packet[offset]
        labels.append(packet[offset + 1 : offset + 1 + length].decode("ascii", "replace"))
        offset += 1 + length
    offset += 1
    qtype, _ = struct.unpack("!HH", packet[offset : offset + 4])
    return ".".join(labels).lower(), qtype, offset + 4


def block_reason(name: str) -> str | None:
    # Thứ tự ưu tiên 5 bậc theo docs/API.md mục 1.3 (+ chặn điểm cuối DoH D11):
    # 1. Whitelist an toàn NT6 (luôn cho qua, server không thể ghi đè)
    if is_safe_whitelisted(name):
        return None
    # 2. allowed_domains của phụ huynh (thắng cả blocked_domains và blocked_categories)
    if matches_domain(name, allowed):
        return None
    # 3. blocked_domains của phụ huynh & điểm cuối DoH công cộng (D11)
    if not suspended and matches_domain(name, blocked):
        return "blocked_domains"
    # DoH vẫn chặn cả khi tạm nghỉ, nếu không trình duyệt sẽ né được bộ lọc sau đó
    if matches_domain(name, DOH_ENDPOINTS):
        return "doh_endpoint"
    # 4. Nhóm của tên miền (tra bảng categories.csv) nằm trong blocked_categories
    category = classify_domain(name)
    if not suspended and category in blocked_categories:
        return f"category:{category}"
    # 5. Còn lại (kể cả unknown khi không bị chọn chặn) -> cho qua
    return None


def is_blocked(name: str) -> bool:
    return block_reason(name) is not None


def build_nxdomain_reply(query: bytes, question_end: int) -> bytes:
    query_id, flags = struct.unpack("!HH", query[:4])
    flags = 0x8000 | (flags & 0x7900) | 0x0080 | RCODE_NXDOMAIN
    return struct.pack("!HHHHHH", query_id, flags, 1, 0, 0, 0) + query[12:question_end]


def build_block_reply(query, question_end, qtype):
    query_id, flags = struct.unpack("!HH", query[:4])
    flags = 0x8000 | (flags & 0x7900) | 0x0080
    answers = 1 if qtype == TYPE_A else 0
    reply = struct.pack("!HHHHHH", query_id, flags, 1, answers, 0, 0) + query[12:question_end]
    if answers:
        reply += struct.pack("!HHHIH", 0xC00C, TYPE_A, 1, TTL, 4) + socket.inet_aton(SINKHOLE)
    return reply


def build_rr(owner: bytes, rtype: int, rdata: bytes) -> bytes:
    return owner + struct.pack("!HHIH", rtype, 1, TTL, len(rdata)) + rdata


def build_safesearch_reply(
    query: bytes,
    question_end: int,
    qtype: int,
    name: str,
    target: tuple[str, str, str | None],
) -> bytes:
    query_id, flags = struct.unpack("!HH", query[:4])
    flags = 0x8000 | (flags & 0x7900) | 0x0080
    cname, ipv4, ipv6 = target
    cname_wire = encode_dns_name(cname)
    records: list[bytes] = []
    is_direct = normalize_domain(name) == cname
    if not is_direct and qtype in (TYPE_A, TYPE_AAAA, TYPE_CNAME):
        records.append(build_rr(b"\xc0\x0c", TYPE_CNAME, cname_wire))
    target_owner = b"\xc0\x0c" if is_direct else cname_wire
    if qtype == TYPE_A:
        records.append(build_rr(target_owner, TYPE_A, socket.inet_aton(ipv4)))
    elif qtype == TYPE_AAAA and ipv6 is not None:
        records.append(build_rr(target_owner, TYPE_AAAA, socket.inet_pton(socket.AF_INET6, ipv6)))
    header = struct.pack("!HHHHHH", query_id, flags, 1, len(records), 0, 0)
    return header + query[12:question_end] + b"".join(records)


def forward(query):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
        upstream.settimeout(3)
        upstream.sendto(query, UPSTREAM)
        reply, _ = upstream.recvfrom(4096)
        return reply


def handle(sock, query, client):
    try:
        name, qtype, question_end = parse_question(query)
    except (IndexError, struct.error):
        return
    if is_safe_whitelisted(name):
        try:
            sock.sendto(forward(query), client)
            record_domain_query(name, qtype=qtype)
            log(f"SAFE  {name} (NT6 whitelist, type {qtype})")
        except OSError as error:
            log(f"FAIL  {name} (type {qtype}): {error}")
        return
    if is_canary_domain(name):
        sock.sendto(build_nxdomain_reply(query, question_end), client)
        log(f"CANARY {name} -> NXDOMAIN (type {qtype})")
        return
    reason = block_reason(name)
    if reason is not None:
        sock.sendto(build_block_reply(query, question_end, qtype), client)
        record_block_notification(name, reason)
        log(f"BLOCK {name} ({reason}, type {qtype})")
        return
    safesearch_target = get_safesearch_target(name)
    if safesearch_target is not None:
        reply = build_safesearch_reply(query, question_end, qtype, name, safesearch_target)
        sock.sendto(reply, client)
        record_domain_query(name, qtype=qtype)
        log(f"SAFESEARCH {name} -> {safesearch_target[0]} (type {qtype})")
        return
    try:
        sock.sendto(forward(query), client)
        record_domain_query(name, qtype=qtype)
        log(f"ok    {name} (type {qtype})")
    except OSError as error:
        log(f"FAIL  {name} (type {qtype}): {error}")


class BlockPage(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == LOCAL_EVENTS_PATH:
            self._handle_blocked_events_ipc(parsed.query)
            return
        host = (self.headers.get("Host") or "").split(":")[0]
        body = PAGE.format(host=html.escape(host), version=policy_version).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle_blocked_events_ipc(self, raw_query: str) -> None:
        expected_token = os.environ.get("OGK_LOCAL_TOKEN", "")
        provided = self.headers.get("X-OGK-Local-Token", "")
        if not expected_token or not hmac.compare_digest(provided, expected_token):
            err = json.dumps({"error": "forbidden"}).encode("utf-8")
            self.send_response(403)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(err)))
            self.end_headers()
            self.wfile.write(err)
            return
        params = parse_qs(raw_query)
        try:
            after_seq = max(0, int(params.get("after", ["0"])[0]))
        except ValueError:
            after_seq = 0
        events, latest_seq = get_blocked_events_since(after_seq)
        payload = json.dumps(
            {"events": events, "latest_seq": latest_seq}, ensure_ascii=False
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


def create_udp_socket(family: int, address: tuple[str, int]) -> socket.socket:
    sock = socket.socket(family, socket.SOCK_DGRAM)
    if family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    if hasattr(socket, "SIO_UDP_CONNRESET"):
        sock.ioctl(socket.SIO_UDP_CONNRESET, False)
    sock.bind(address)
    sock.settimeout(1)
    return sock


def bind_dns_sockets(port: int | None = None) -> list[socket.socket]:
    listen_port = DNS_PORT if port is None else port
    sockets = [create_udp_socket(socket.AF_INET, ("127.0.0.1", listen_port))]
    try:
        sockets.append(create_udp_socket(socket.AF_INET6, ("::1", listen_port)))
    except OSError as error:
        log(f"IPv6 loopback [::1]:{listen_port} unavailable ({error}), continuing on IPv4")
    return sockets


def serve_udp_socket(sock: socket.socket, stop_event: threading.Event | None = None) -> None:
    while stop_event is None or not stop_event.is_set():
        try:
            # Gói lớn hơn bộ đệm gây OSError 10040 trên Windows và làm chết luồng DNS
            query, client = sock.recvfrom(65535)
        except (TimeoutError, ConnectionResetError):
            continue
        except OSError:
            if stop_event is not None and stop_event.is_set():
                break
            raise
        threading.Thread(target=handle, args=(sock, query, client), daemon=True).start()


def main():
    global UPSTREAM
    if not os.environ.get("OGK_UPSTREAM"):
        try:
            if __package__:
                from . import dns_guard
            else:
                import dns_guard

            resolved = dns_guard.resolve_upstream_dns(fallback=UPSTREAM[0])
            UPSTREAM = (resolved, UPSTREAM[1])
        except Exception as error:
            log(f"using default upstream {UPSTREAM[0]} ({error})")

    log(
        f"loaded {len(CATEGORY_MAP)} categorized domains, "
        f"default blocked categories={sorted(blocked_categories)}"
    )
    is_paired, applied_from_db = sync_paired_policy_from_agent_db(persist=True)
    if not applied_from_db:
        load_cached_policy()
    if is_paired and not applied_from_db:
        log("paired device detected in agent.db; waiting for signed policy from service")
    threading.Thread(
        target=poll_policy,
        kwargs={"persist": True, "use_agent_db": True},
        daemon=True,
    ).start()
    web = ThreadingHTTPServer((SINKHOLE, BLOCK_PAGE_PORT), BlockPage)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    sockets = bind_dns_sockets()
    bound_labels = [
        f"[{s.getsockname()[0]}]:{s.getsockname()[1]}"
        if s.family == socket.AF_INET6
        else f"{s.getsockname()[0]}:{s.getsockname()[1]}"
        for s in sockets
    ]
    log(
        f"DNS proxy on {', '.join(bound_labels)}, upstream {UPSTREAM[0]}, "
        f"block page on http://{SINKHOLE}:{BLOCK_PAGE_PORT}"
    )
    for extra_sock in sockets[1:]:
        threading.Thread(target=serve_udp_socket, args=(extra_sock,), daemon=True).start()
    serve_udp_socket(sockets[0])


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log("stopped")
