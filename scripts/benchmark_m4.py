"""Script đo hiệu năng thực tế Phụ lục M4 (OpenGuard Kids — DNS Proxy & Agent Service).

Đo lường đầy đủ 3 nhóm chỉ số bắt buộc (N >= 50 mẫu/phép đo, vượt ngưỡng tối thiểu 30 mẫu):
1. Tài nguyên CPU (%) và RAM RSS (MB) của tiến trình Agent + DNSProxyRuntime ở trạng thái
   Rảnh (Idle) và Cao điểm (Peak Burst Load, đa luồng gửi truy vấn DNS liên tục).
2. Độ trễ phân giải DNS (p50, p95, mean, min, max tính bằng ms bằng bộ đếm perf_counter_ns):
   so sánh Không có Agent (truy vấn thẳng Upstream) với Có Agent (Chuyển tiếp Allowed,
   Chặn Sinkhole 127.0.0.2, và Cưỡng chế SafeSearch CNAME).
3. Độ trễ áp dụng chính sách mới (p50, p95, mean): từ lúc Server ký gói Ed25519 mới
   tới khi Agent tải/xác thực chữ ký + ghi nguyên tử xuống đĩa + UDP trả Sinkhole cho miền mới.

Chạy lại để tái lập số liệu:
    python scripts/benchmark_m4.py
"""

from __future__ import annotations

import argparse
import base64
import json
import math
import platform
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import psutil
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agent import dns_proxy, dns_service  # noqa: E402
from agent.cache import Store  # noqa: E402

SAMPLE_COUNT = 50


def build_dns_query(domain: str, qtype: int = 1, query_id: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    qname = dns_proxy.encode_dns_name(domain)
    return header + qname + struct.pack("!HH", qtype, 1)


def percentile(values: list[float], pct: float) -> float:
    """Tính phân vị (p50, p95...) bằng phép nội suy tuyến tính chuẩn."""
    ordered = sorted(values)
    if not ordered:
        return 0.0
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return ordered[low]
    weight = rank - low
    return ordered[low] * (1.0 - weight) + ordered[high] * weight


def summarize(values: list[float]) -> dict[str, float | int]:
    return {
        "n": len(values),
        "min": round(min(values), 3),
        "mean": round(statistics.mean(values), 3),
        "p50": round(percentile(values, 50), 3),
        "p95": round(percentile(values, 95), 3),
        "max": round(max(values), 3),
    }


def sign_policy(priv: Ed25519PrivateKey, policy: dict) -> dict:
    raw = json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return {
        "policy": policy,
        "sig": base64.b64encode(priv.sign(raw)).decode("ascii"),
        "kid": "k1",
    }


class MockUpstreamDNS:
    """Máy chủ Upstream DNS cục bộ có thể điều chỉnh độ trễ giả lập RTT mạng NAT."""

    def __init__(self, delay_ms: float = 0.0) -> None:
        self.delay_ms = delay_ms
        self.stop_event = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if hasattr(socket, "SIO_UDP_CONNRESET"):
            self.sock.ioctl(socket.SIO_UDP_CONNRESET, False)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, name="mock-upstream-dns", daemon=True)

    def _build_reply(self, query: bytes) -> bytes:
        _, _, question_end = dns_proxy.parse_question(query)
        query_id, flags = struct.unpack("!HH", query[:4])
        resp_flags = 0x8000 | (flags & 0x7900) | 0x0080
        header = struct.pack("!HHHHHH", query_id, resp_flags, 1, 1, 0, 0)
        answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton("93.184.216.34")
        return header + query[12:question_end] + answer

    def _reply_after_delay(self, query: bytes, client: tuple[str, int]) -> None:
        if self.delay_ms > 0:
            time.sleep(self.delay_ms / 1000.0)
        try:
            self.sock.sendto(self._build_reply(query), client)
        except OSError:
            pass

    def _serve(self) -> None:
        while not self.stop_event.is_set():
            try:
                query, client = self.sock.recvfrom(4096)
            except (TimeoutError, ConnectionResetError):
                continue
            except OSError:
                break
            if self.delay_ms > 0:
                threading.Thread(
                    target=self._reply_after_delay, args=(query, client), daemon=True
                ).start()
            else:
                try:
                    self.sock.sendto(self._build_reply(query), client)
                except OSError:
                    break

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


def run_worker(upstream_port: int, cache_path: Path, db_path: Path, ready_file: Path) -> None:
    """Tiến trình con độc lập mô phỏng Agent Service + DNSProxyRuntime để đo CPU/RAM chuẩn xác."""
    dns_proxy.UPSTREAM = ("127.0.0.1", upstream_port)
    dns_proxy.log = lambda _msg: None
    store = Store(db_path)
    store.put("usage", {"day": "2026-12-28", "used_seconds": 120})

    runtime = dns_service.DNSProxyRuntime(
        dns_port=0,
        sinkhole_ip="127.0.0.1",
        block_page_port=0,
        cache_path=cache_path,
        sync_mode="external",
        manage_os_protection=False,
    )
    runtime.start()
    dns_proxy.apply_policy(
        {
            "version": 1,
            "web": {
                "blocked_domains": ["blocked-bench.example"],
                "allowed_domains": [],
                "blocked_categories": ["social", "game", "adult"],
                "safesearch": True,
            },
        },
        persist=True,
        cache_path=cache_path,
    )

    v4_sock = next(s for s in runtime.sockets if s.family == socket.AF_INET)
    ready_file.write_text(
        json.dumps({"dns_port": v4_sock.getsockname()[1]}),
        encoding="utf-8",
    )

    # Nhịp vòng lặp 1 giây giống agent/service.py đang giám sát phiên trẻ
    try:
        while True:
            _ = store.get("usage")
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        runtime.stop()


def measure_udp_latencies(
    target_port: int,
    domains: list[str],
    *,
    samples: int = SAMPLE_COUNT,
    expected_ip: str | None = None,
) -> list[float]:
    latencies_ms: list[float] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3.0)
        # Warmup 5 gói đầu để ổn định socket/cache hệ điều hành
        for i in range(5):
            q = build_dns_query(domains[i % len(domains)], query_id=0x2000 + i)
            client.sendto(q, ("127.0.0.1", target_port))
            client.recvfrom(4096)

        for i in range(samples):
            domain = domains[i % len(domains)]
            qid = (0x3000 + i) & 0xFFFF
            query = build_dns_query(domain, query_id=qid)
            t0 = time.perf_counter_ns()
            client.sendto(query, ("127.0.0.1", target_port))
            reply, _ = client.recvfrom(4096)
            t1 = time.perf_counter_ns()
            if struct.unpack("!H", reply[:2])[0] != qid:
                raise RuntimeError("DNS Transaction ID mismatch during benchmark")
            if expected_ip is not None and reply[-4:] != socket.inet_aton(expected_ip):
                raise RuntimeError(
                    f"Unexpected IP for {domain}: got {socket.inet_ntoa(reply[-4:])}, expected {expected_ip}"
                )
            latencies_ms.append((t1 - t0) / 1_000_000.0)
    return latencies_ms


def measure_cpu_ram(upstream_port: int, tmp_dir: Path) -> dict[str, object]:
    """Đo CPU (%) và RAM RSS (MB) của tiến trình Agent Worker ở trạng thái Idle & Peak (N=50)."""
    cache_path = tmp_dir / "worker_cache.json"
    db_path = tmp_dir / "worker_agent.db"
    ready_file = tmp_dir / "worker_ready.json"

    proc = subprocess.Popen(  # noqa: S603
        [
            sys.executable,
            str(Path(__file__).resolve()),
            "--worker",
            "--upstream-port",
            str(upstream_port),
            "--cache-path",
            str(cache_path),
            "--db-path",
            str(db_path),
            "--ready-file",
            str(ready_file),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 10.0
        while not ready_file.exists():
            if time.monotonic() > deadline:
                raise RuntimeError("Worker subprocess failed to start within 10s")
            time.sleep(0.05)
        info = json.loads(ready_file.read_text(encoding="utf-8"))
        dns_port = int(info["dns_port"])

        ps_proc = psutil.Process(proc.pid)
        # Warmup 10 truy vấn để nạp đủ bảng phân loại & luồng socket
        measure_udp_latencies(dns_port, ["hcmus.edu.vn", "blocked-bench.example"], samples=10)
        ps_proc.cpu_percent(interval=None)
        time.sleep(0.3)

        # 1. Trạng thái Rảnh (Idle): N = 50 mẫu cách nhau 100ms
        idle_cpu: list[float] = []
        idle_ram: list[float] = []
        for _ in range(SAMPLE_COUNT):
            idle_cpu.append(ps_proc.cpu_percent(interval=0.1))
            idle_ram.append(ps_proc.memory_info().rss / (1024.0 * 1024.0))

        # 2. Trạng thái Cao điểm (Peak): 8 luồng bắn DNS hỗn hợp liên tục trong khi lấy N = 50 mẫu
        stop_load = threading.Event()
        query_counter = {"ok": 0}
        counter_lock = threading.Lock()
        mixed_domains = [
            "hcmus.edu.vn",
            "tongdai111.vn",
            "blocked-bench.example",
            "tiktok.com",
            "www.google.com",
            "www.youtube.com",
            "roblox.com",
            "khanacademy.org",
        ]

        def load_generator(worker_idx: int) -> None:
            local_ok = 0
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(1.0)
                idx = worker_idx
                while not stop_load.is_set():
                    domain = mixed_domains[idx % len(mixed_domains)]
                    idx += 1
                    q = build_dns_query(domain, query_id=(0x4000 + idx) & 0xFFFF)
                    try:
                        sock.sendto(q, ("127.0.0.1", dns_port))
                        sock.recvfrom(4096)
                        local_ok += 1
                    except OSError:
                        pass
            with counter_lock:
                query_counter["ok"] += local_ok

        threads = [
            threading.Thread(target=load_generator, args=(i,), daemon=True) for i in range(8)
        ]
        load_t0 = time.perf_counter()
        for t in threads:
            t.start()

        peak_cpu: list[float] = []
        peak_ram: list[float] = []
        ps_proc.cpu_percent(interval=None)
        for _ in range(SAMPLE_COUNT):
            peak_cpu.append(ps_proc.cpu_percent(interval=0.1))
            peak_ram.append(ps_proc.memory_info().rss / (1024.0 * 1024.0))

        stop_load.set()
        for t in threads:
            t.join(timeout=3)
        elapsed_peak = time.perf_counter() - load_t0
        qps = query_counter["ok"] / max(elapsed_peak, 0.001)

        return {
            "idle_cpu_pct": summarize(idle_cpu),
            "idle_ram_mb": summarize(idle_ram),
            "peak_cpu_pct": summarize(peak_cpu),
            "peak_ram_mb": summarize(peak_ram),
            "peak_total_queries": query_counter["ok"],
            "peak_duration_sec": round(elapsed_peak, 2),
            "peak_qps": round(qps, 1),
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def measure_dns_comparison(
    delay_ms: float, tmp_dir: Path, label: str
) -> dict[str, dict[str, float | int]]:
    """So sánh độ trễ DNS Không Agent vs Có Agent (Allowed / Blocked / SafeSearch), N=50 mẫu."""
    upstream = MockUpstreamDNS(delay_ms=delay_ms)
    upstream.start()
    dns_proxy.UPSTREAM = ("127.0.0.1", upstream.port)
    dns_proxy.log = lambda _msg: None
    dns_proxy.allowed = set()
    dns_proxy.blocked = set()
    dns_proxy.blocked_categories = set(dns_proxy.DEFAULT_BLOCKED_CATEGORIES)
    dns_proxy.safesearch_enabled = True
    dns_proxy.policy_version = None
    dns_proxy.clear_block_notifications()

    runtime = dns_service.DNSProxyRuntime(
        dns_port=0,
        sinkhole_ip="127.0.0.1",
        block_page_port=0,
        cache_path=tmp_dir / f"dns_cmp_{label}.json",
        sync_mode="external",
        manage_os_protection=False,
    )
    runtime.start()
    try:
        dns_proxy.apply_policy(
            {
                "version": 1,
                "web": {
                    "blocked_domains": ["blocked-m4.example"],
                    "allowed_domains": [],
                    "blocked_categories": ["social", "game", "adult"],
                    "safesearch": True,
                },
            },
            persist=False,
        )
        v4_sock = next(s for s in runtime.sockets if s.family == socket.AF_INET)
        proxy_port = v4_sock.getsockname()[1]

        no_agent = measure_udp_latencies(
            upstream.port,
            ["hcmus.edu.vn", "tongdai111.vn", "khanacademy.org"],
            samples=SAMPLE_COUNT,
            expected_ip="93.184.216.34",
        )
        with_agent_forward = measure_udp_latencies(
            proxy_port,
            ["hcmus.edu.vn", "tongdai111.vn", "khanacademy.org"],
            samples=SAMPLE_COUNT,
            expected_ip="93.184.216.34",
        )
        with_agent_blocked = measure_udp_latencies(
            proxy_port,
            ["blocked-m4.example", "sub.blocked-m4.example", "tiktok.com"],
            samples=SAMPLE_COUNT,
            expected_ip=dns_proxy.SINKHOLE,
        )
        with_agent_safesearch = measure_udp_latencies(
            proxy_port,
            ["www.google.com", "www.youtube.com", "www.bing.com"],
            samples=SAMPLE_COUNT,
        )

        no_sum = summarize(no_agent)
        fwd_sum = summarize(with_agent_forward)
        return {
            "no_agent_direct": no_sum,
            "with_agent_forward": fwd_sum,
            "with_agent_blocked": summarize(with_agent_blocked),
            "with_agent_safesearch": summarize(with_agent_safesearch),
            "overhead_forward_ms": {
                "delta_p50": round(float(fwd_sum["p50"]) - float(no_sum["p50"]), 3),
                "delta_p95": round(float(fwd_sum["p95"]) - float(no_sum["p95"]), 3),
                "delta_mean": round(float(fwd_sum["mean"]) - float(no_sum["mean"]), 3),
            },
        }
    finally:
        runtime.stop()
        upstream.stop()


def measure_policy_apply_latency(tmp_dir: Path) -> dict[str, dict[str, float | int]]:
    """Đo độ trễ áp dụng luật mới (N=50 mẫu): Ed25519 verify + ghi đĩa + chặn UDP thực tế."""
    priv = Ed25519PrivateKey.generate()
    pub_pem = (
        priv.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("utf-8")
    )

    dns_proxy.log = lambda _msg: None
    dns_proxy.allowed = set()
    dns_proxy.blocked = set()
    dns_proxy.blocked_categories = set(dns_proxy.DEFAULT_BLOCKED_CATEGORIES)
    dns_proxy.safesearch_enabled = True
    dns_proxy.policy_version = None
    dns_proxy.clear_block_notifications()

    cache_file = tmp_dir / "policy_apply_cache.json"
    runtime = dns_service.DNSProxyRuntime(
        dns_port=0,
        sinkhole_ip="127.0.0.1",
        block_page_port=0,
        cache_path=cache_file,
        sync_mode="external",
        manage_os_protection=False,
    )
    runtime.start()

    latest_envelope: dict[str, object] = {}

    class MockPolicyHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/api/v1/policy":
                body = json.dumps(latest_envelope).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, *_args: object) -> None:
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), MockPolicyHandler)
    http_port = httpd.server_address[1]
    http_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    http_thread.start()

    try:
        v4_sock = next(s for s in runtime.sockets if s.family == socket.AF_INET)
        proxy_port = v4_sock.getsockname()[1]

        direct_apply_ms: list[float] = []
        http_sync_apply_ms: list[float] = []

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(2.0)

            # 3a. Ký Ed25519 -> apply_signed_envelope (verify + RAM + atomic os.replace) -> UDP chặn
            for ver in range(1, SAMPLE_COUNT + 1):
                target_domain = f"policy-v{ver}.example"
                policy = {
                    "child_id": 1,
                    "version": ver,
                    "quota_minutes": 90,
                    "web": {
                        "blocked_domains": [target_domain],
                        "allowed_domains": [],
                        "blocked_categories": ["social", "game", "adult"],
                        "safesearch": True,
                    },
                }
                envelope = sign_policy(priv, policy)
                t0 = time.perf_counter_ns()
                verdict, applied = runtime.apply_signed_envelope(
                    envelope, public_key_pem=pub_pem, expected_child_id=1
                )
                if verdict != "accept" or not applied:
                    raise RuntimeError(f"Policy v{ver} failed to apply: {verdict}")
                client.sendto(
                    build_dns_query(target_domain, query_id=0x5000 + ver),
                    ("127.0.0.1", proxy_port),
                )
                reply, _ = client.recvfrom(4096)
                t1 = time.perf_counter_ns()
                if reply[-4:] != socket.inet_aton(dns_proxy.SINKHOLE):
                    raise RuntimeError(f"Domain {target_domain} was not sinkholed after apply")
                direct_apply_ms.append((t1 - t0) / 1_000_000.0)

            # 3b. Toàn trình qua HTTP GET /api/v1/policy -> verify Ed25519 -> đĩa -> UDP chặn
            for idx in range(1, SAMPLE_COUNT + 1):
                ver = SAMPLE_COUNT + idx
                target_domain = f"policy-http-v{ver}.example"
                policy = {
                    "child_id": 1,
                    "version": ver,
                    "quota_minutes": 90,
                    "web": {
                        "blocked_domains": [target_domain],
                        "allowed_domains": [],
                        "blocked_categories": ["social", "game", "adult"],
                        "safesearch": True,
                    },
                }
                latest_envelope.clear()
                latest_envelope.update(sign_policy(priv, policy))

                t0 = time.perf_counter_ns()
                url = f"http://127.0.0.1:{http_port}/api/v1/policy"
                with urllib.request.urlopen(url, timeout=3) as resp:  # noqa: S310
                    fetched = json.loads(resp.read().decode("utf-8"))
                verdict, applied = runtime.apply_signed_envelope(
                    fetched, public_key_pem=pub_pem, expected_child_id=1
                )
                if verdict != "accept" or not applied:
                    raise RuntimeError(f"HTTP policy v{ver} failed to apply: {verdict}")
                client.sendto(
                    build_dns_query(target_domain, query_id=0x6000 + idx),
                    ("127.0.0.1", proxy_port),
                )
                reply, _ = client.recvfrom(4096)
                t1 = time.perf_counter_ns()
                if reply[-4:] != socket.inet_aton(dns_proxy.SINKHOLE):
                    raise RuntimeError(f"Domain {target_domain} was not sinkholed after HTTP sync")
                http_sync_apply_ms.append((t1 - t0) / 1_000_000.0)

        return {
            "local_verify_disk_enforce_ms": summarize(direct_apply_ms),
            "http_fetch_verify_disk_enforce_ms": summarize(http_sync_apply_ms),
        }
    finally:
        httpd.shutdown()
        httpd.server_close()
        http_thread.join(timeout=2)
        runtime.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="OpenGuard Kids M4 Performance Benchmark")
    parser.add_argument("--worker", action="store_true", help="Run isolated Agent worker process")
    parser.add_argument("--upstream-port", type=int, default=0)
    parser.add_argument("--cache-path", type=Path, default=None)
    parser.add_argument("--db-path", type=Path, default=None)
    parser.add_argument("--ready-file", type=Path, default=None)
    args = parser.parse_args()

    if args.worker:
        if args.cache_path is None or args.db_path is None or args.ready_file is None:
            raise SystemExit("Worker mode requires --cache-path, --db-path, and --ready-file")
        run_worker(args.upstream_port, args.cache_path, args.db_path, args.ready_file)
        return

    with tempfile.TemporaryDirectory(prefix="ogk_m4_") as tmp:
        tmp_dir = Path(tmp)
        upstream_fast = MockUpstreamDNS(delay_ms=0.0)
        upstream_fast.start()
        try:
            cpu_ram = measure_cpu_ram(upstream_fast.port, tmp_dir)
        finally:
            upstream_fast.stop()

        dns_local = measure_dns_comparison(delay_ms=0.0, tmp_dir=tmp_dir, label="local0ms")
        dns_nat10 = measure_dns_comparison(delay_ms=10.0, tmp_dir=tmp_dir, label="nat10ms")
        policy_apply = measure_policy_apply_latency(tmp_dir)

    report = {
        "environment": {
            "os": f"{platform.system()} {platform.release()} ({platform.version()})",
            "machine": platform.machine(),
            "python": platform.python_version(),
            "cpu_logical_cores": psutil.cpu_count(logical=True),
            "total_ram_gb": round(psutil.virtual_memory().total / (1024**3), 2),
            "samples_per_metric": SAMPLE_COUNT,
        },
        "cpu_ram": cpu_ram,
        "dns_latency_local_0ms_upstream": dns_local,
        "dns_latency_nat_10ms_upstream": dns_nat10,
        "policy_application_latency": policy_apply,
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
