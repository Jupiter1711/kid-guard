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

PAGE = """<!DOCTYPE html>
<html lang="vi"><head><meta charset="utf-8"><title>Trang bị chặn</title></head>
<body style="font-family: system-ui, sans-serif; max-width: 560px; margin: 64px auto; padding: 0 16px; color: #222">
<h1 style="color: #b3261e">Trang {host} đang bị chặn</h1>
<p>Bố mẹ đã đặt luật chặn trang này (luật v{version}).</p>
<p>Nếu em nghĩ trang này bị chặn nhầm, hãy nói với bố mẹ nhé.</p>
<p style="color: #666; font-size: 14px">OpenGuard Kids</p>
</body></html>"""

blocked = set()
policy_version = None
log_lock = threading.Lock()


def log(message):
    with log_lock:
        print(f"{datetime.now():%H:%M:%S} {message}", flush=True)


def poll_policy():
    global blocked, policy_version
    while True:
        try:
            # SERVER comes from our own config (http/https only); replaced in G2
            with urllib.request.urlopen(f"{SERVER}/policy", timeout=5) as response:  # noqa: S310
                policy = json.loads(response.read().decode("utf-8"))
            if policy.get("version") != policy_version:
                web = policy.get("web", policy)
                domains = web.get("blocked_domains", []) if isinstance(web, dict) else None
                if not isinstance(domains, list) or not all(isinstance(d, str) for d in domains):
                    raise ValueError("invalid blocked_domains")
                blocked = {d.lower().rstrip(".") for d in domains}
                policy_version = policy.get("version")
                log(f"policy v{policy_version}: blocking {sorted(blocked) or 'nothing'}")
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
    return any(name == domain or name.endswith("." + domain) for domain in blocked)


def build_block_reply(query, question_end, qtype):
    query_id, flags = struct.unpack("!HH", query[:4])
    flags = 0x8000 | (flags & 0x7900) | 0x0080
    answers = 1 if qtype == TYPE_A else 0
    reply = struct.pack("!HHHHHH", query_id, flags, 1, answers, 0, 0) + query[12:question_end]
    if answers:
        reply += struct.pack("!HHHIH", 0xC00C, TYPE_A, 1, TTL, 4) + socket.inet_aton(SINKHOLE)
    return reply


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
    if is_blocked(name):
        sock.sendto(build_block_reply(query, question_end, qtype), client)
        log(f"BLOCK {name} (type {qtype})")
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
