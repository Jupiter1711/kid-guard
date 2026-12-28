# Sử dụng AI trong Sprint 3

## Ngô Quang Minh — Windows Agent

- Codex hỗ trợ đối chiếu bảng công việc với Git, triển khai sự kiện ứng dụng, ghim chứng chỉ TLS, phân biệt card bị vô hiệu hóa với mất kết nối, viết kiểm thử và hướng dẫn đo M5/M6.
- Antigravity (`agy -p`) đọc diff. Lần đầu phát hiện bỏ sót ứng dụng khi policy thiếu mục `apps` và ghi sai cặp đóng/mở lúc đổi luật. Đã sửa và bổ sung kiểm thử hồi quy.
- Kiểm tra bằng Ruff và pytest, gồm TLS localhost đổi chứng chỉ, SQLite tạm, mô phỏng phiên trẻ, trạng thái thiết bị mạng và thời gian monotonic. Thử nghiệm Windows cần ghi kết quả riêng trong [M5 và M6](docs/M5-M6-Windows-Agent.md).
- Các quyết định của nhóm gồm dùng luật đã lưu khi mất mạng, mốc cảnh báo 7 ngày và ngắt phiên khi card mạng bị vô hiệu hóa. Cần kiểm chứng trên máy Windows cách WMI báo trạng thái của từng loại card.
- Khi đo M5, Codex phát hiện WTS trả 0. Antigravity chỉ ra nguy cơ giả thời gian nghỉ qua IPC. Bản sửa đo trực tiếp trong phiên trẻ và đã được thử với ngưỡng nghỉ 6 giây trên Windows 11.
- Codex hỗ trợ nhận lệnh qua WebSocket và đo từ thao tác trên dashboard đến xác nhận của Agent. Đã thử bằng server thật trên localhost với phiên Windows mô phỏng, kiểm tra cả trường hợp đổi chứng chỉ TLS.
- Codex hỗ trợ xóa lịch sử và xác nhận lệnh trong cùng giao dịch SQLite. Đã thử nút xóa trên dashboard với dữ liệu tạm, kiểm tra khóa SQLite, lệnh trùng và việc giữ quota.

## Đặng Lê Hưng Thịnh — Lọc Web, DNS Proxy & Phụ lục Mạng (M1–M4) / Threat Model

- Sử dụng trợ lý AI lập trình trong IDE (Antigravity / Gemini) theo phương pháp **học sâu trên nền vibe coding (không học vẹt)**: yêu cầu giảng giải lý thuyết từ gốc đến ngọn trước khi viết mã (cấu trúc gói tin DNS RFC 1035, bản ghi `CNAME` & `HTTPS RR QTYPE=65`, rò rỉ IPv6 RDNSS, ghi đĩa nguyên tử `fsync + os.replace`, luật tường lửa bù trừ CIDR, chữ ký số Ed25519 RFC 8032, phân vị `p50/p95`, mô hình STRIDE & OWASP ASVS), triển khai từng bước nhỏ và tự đọc hiểu lại từng khối lệnh.
- AI hỗ trợ cài đặt phân hệ `agent/dns_proxy.py`, `agent/dns_guard.py`, `agent/dns_service.py`, `agent/tray_notifier.py`, `agent/categories.csv` (225 miền trung tính theo RFC 2606), tích hợp `DNSProxyRuntime(sync_mode="external")` vào `agent/service.py`, viết `scripts/benchmark_m4.py` và rà soát trình bày các tài liệu `docs/M1_DNS_Packet_Flow.md` → `docs/M4_Performance_Report.md`, `docs/THREATMODEL.md`.
- Phần tự thực nghiệm và kiểm chứng trực tiếp: dựng và vận hành máy ảo VirtualBox `OGK-Win11` (`phuhuynh` / `be`), tự chạy `nslookup` và bắt gói Wireshark phát hiện rò rỉ DNS qua IPv6 NAT `fd17:625c:f037:2::3` (từ đó nâng cấp lên Dual-Stack `127.0.0.1` + `[::1]`), tự chạy đo hiệu năng thực tế `scripts/benchmark_m4.py` (`N = 50` mẫu/phép đo), kiểm chứng bằng `ruff` (gồm nhóm quy tắc bảo mật `S`) và toàn bộ bộ test `pytest` (gồm 5 vector chữ ký Ed25519 chuẩn và các ca hồi quy theo review chéo của Thắng & Minh).
