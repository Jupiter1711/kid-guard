import html
import json
import os
import socket
import struct
import threading
import time
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVER = os.environ.get("OGK_SERVER", "http://10.0.2.2:8000")
UPSTREAM = (os.environ.get("OGK_UPSTREAM", "10.0.2.3"), 53)
LISTEN = ("127.0.0.1", int(os.environ.get("OGK_DNS_PORT", "53")))
SINKHOLE = os.environ.get("OGK_SINKHOLE", "127.0.0.2")
BLOCK_PAGE_PORT = int(os.environ.get("OGK_BLOCK_PAGE_PORT", "80"))
POLL_SECONDS = 10
TTL = 60
TYPE_A = 1
TYPE_CNAME = 5
TYPE_AAAA = 28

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

allowed: set[str] = set()
blocked: set[str] = set()
safesearch_enabled: bool = True
policy_version = None
log_lock = threading.Lock()


def log(message):
    with log_lock:
        print(f"{datetime.now():%H:%M:%S} {message}", flush=True)


def normalize_domain(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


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


def get_safesearch_target(name: str) -> tuple[str, str, str | None] | None:
    if not safesearch_enabled:
        return None
    return SAFESEARCH_TARGETS.get(normalize_domain(name))


def apply_policy(policy: dict) -> bool:
    global allowed, blocked, policy_version, safesearch_enabled
    if policy.get("version") == policy_version:
        return False
    web = policy.get("web") or {}
    raw_blocked = web.get("blocked_domains")
    if raw_blocked is None:
        raw_blocked = policy.get("blocked_domains", [])
    raw_allowed = web.get("allowed_domains", [])
    raw_safesearch = web.get("safesearch")
    if raw_safesearch is None:
        raw_safesearch = policy.get("safesearch", True)
    blocked = {normalize_domain(d) for d in raw_blocked if normalize_domain(d)}
    allowed = {normalize_domain(d) for d in raw_allowed if normalize_domain(d)}
    safesearch_enabled = bool(raw_safesearch)
    policy_version = policy.get("version")
    log(
        f"policy v{policy_version}: blocking {sorted(blocked) or 'nothing'}, "
        f"safesearch={'on' if safesearch_enabled else 'off'}"
    )
    return True


def poll_policy():
    while True:
        try:
            # SERVER comes from our own config (http/https only); replaced in G2
            with urllib.request.urlopen(f"{SERVER}/policy", timeout=5) as response:  # noqa: S310
                policy = json.loads(response.read().decode("utf-8"))
            apply_policy(policy)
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


def is_blocked(name):
    # Thứ tự ưu tiên theo docs/API.md mục 1.3:
    # 1. Whitelist an toàn NT6 (luôn cho qua, server không thể ghi đè)
    if is_safe_whitelisted(name):
        return False
    # 2. allowed_domains của phụ huynh
    if matches_domain(name, allowed):
        return False
    # 3. blocked_domains của phụ huynh
    return matches_domain(name, blocked)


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
            log(f"SAFE  {name} (NT6 whitelist, type {qtype})")
        except OSError as error:
            log(f"FAIL  {name} (type {qtype}): {error}")
        return
    if is_blocked(name):
        sock.sendto(build_block_reply(query, question_end, qtype), client)
        log(f"BLOCK {name} (type {qtype})")
        return
    safesearch_target = get_safesearch_target(name)
    if safesearch_target is not None:
        reply = build_safesearch_reply(query, question_end, qtype, name, safesearch_target)
        sock.sendto(reply, client)
        log(f"SAFESEARCH {name} -> {safesearch_target[0]} (type {qtype})")
        return
    try:
        sock.sendto(forward(query), client)
        log(f"ok    {name} (type {qtype})")
    except OSError as error:
        log(f"FAIL  {name} (type {qtype}): {error}")


class BlockPage(BaseHTTPRequestHandler):
    def do_GET(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        body = PAGE.format(host=html.escape(host), version=policy_version).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def main():
    threading.Thread(target=poll_policy, daemon=True).start()
    web = ThreadingHTTPServer((SINKHOLE, BLOCK_PAGE_PORT), BlockPage)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if hasattr(socket, "SIO_UDP_CONNRESET"):
        sock.ioctl(socket.SIO_UDP_CONNRESET, False)
    sock.bind(LISTEN)
    sock.settimeout(1)
    log(
        f"DNS proxy on {LISTEN[0]}:{LISTEN[1]}, upstream {UPSTREAM[0]}, block page on http://{SINKHOLE}:{BLOCK_PAGE_PORT}"
    )
    while True:
        try:
            query, client = sock.recvfrom(4096)
        except (TimeoutError, ConnectionResetError):
            continue
        threading.Thread(target=handle, args=(sock, query, client), daemon=True).start()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log("stopped")
