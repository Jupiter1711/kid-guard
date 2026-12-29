# Khai báo sử dụng AI

## Hồ Trần Quốc Thắng — Server và dashboard

Công cụ: Claude (Anthropic). Từ Sprint 2 dùng Claude Code, chạy ngay trong thư mục repo.

- **Sprint 1** (CI, database, đăng nhập, ghép đôi, ký luật, heartbeat): Claude viết một phần code, tôi ghép và sửa lại. Tôi cũng nhờ Claude Code giải thích các tệp của bản khung.
- **Sprint 2 và 3, code server và dashboard:** Claude Code viết phần lớn code và kiểm thử theo từng task tôi giao: nhận sự kiện theo lô, duyệt yêu cầu của trẻ, WebSocket, trang luật, báo cáo, TLS, xóa dữ liệu, migration, vai trò admin, CSV, TOTP và mã QR, gợi ý nghỉ mắt. Mỗi task một nhánh. Tôi chọn thứ tự làm, tự commit, push, mở PR và merge.
- **Phần agent tôi nhận thêm:** Claude Code viết phần lớn code và kiểm thử cho hạn mức theo nhóm ứng dụng, gỡ cài đặt bằng mật khẩu, việc có thưởng và tạm nghỉ 2 giờ. Claude Code cũng sửa sáu lỗi agent tìm ra khi thử máy ảo (PR 53, 54, 77 đến 80) và bốn chỗ chưa đúng đề tìm ra khi đọc lại code (PR 68, 69, 72, 73).
- **Thử trên máy ảo:** Claude Code viết script gửi lệnh, đo thời gian và chụp màn hình rồi tổng hợp kết quả. Tôi đăng nhập hai tài khoản Windows khi cần.
- **Tài liệu:** Claude Code soạn `API.md`, `PRIVACY.md`, `PRIVACY_CHO_TRE.md`, `THU_MAY_AO.md` và báo cáo chính, trừ phần của Minh và Thịnh, gồm cả sơ đồ và ảnh chụp dashboard.
- **Review PR:** Claude Code đọc diff, chạy thử PR của Minh và Thịnh rồi soạn nhận xét. Tôi quyết định merge hay yêu cầu sửa. Hai lỗi còn lại của PR phần DNS do Claude Code sửa theo yêu cầu của tôi: ghi tên miền bị chặn khi trẻ chưa đăng nhập, và gói UDP quá lớn làm dừng DNS.

Đã kiểm chứng:

- CI chạy ruff và pytest trên từng PR. Năm kịch bản tích hợp chạy với server thật và agent giả (`tests/test_integration.py`).
- Chạy mã agent trên `main` với server thật trên cùng laptop, phiên Windows giả lập, để đo lệnh khẩn và thử xóa dữ liệu.
- Với lỗi lệnh xóa dữ liệu và hai lỗi DNS, chạy kiểm thử mới trên code cũ để chắc là kiểm thử bắt được lỗi.
- Tôi tự mở dashboard bấm thử, đọc lại code trước khi commit hoặc merge, chạy kiểm thử ở máy mình và chạy thử agent trong máy ảo VirtualBox.
- Cài agent thật trên máy ảo Windows 11: lệnh khẩn, khóa máy, lịch, hạn mức, gỡ cài đặt, tạm nghỉ, việc có thưởng. Kết quả ở mục 9.4 của báo cáo.
- Đăng nhập hai bước thử bằng ứng dụng xác thực trên iPhone.

AI đã làm sai và cách phát hiện:

- Bản đầu của lệnh `wipe_data` hết hạn sau 24 giờ như lệnh khóa, nên máy tắt lâu hơn thì không xóa dữ liệu. Lỗi lộ ra khi chạy agent của Minh với server, đã sửa và thêm kiểm thử.
- Một kiểm thử cho phần DNS xem nhầm ngày nên lúc nào cũng đạt. Đã sửa, rồi bỏ thử từng điều kiện trong code để chắc là kiểm thử báo lỗi.
- Hai kiểm thử của tính năng tạm nghỉ so đúng từng giây, đạt trên Windows nhưng hỏng trên CI chạy Ubuntu vì đồng hồ hai hệ khác độ mịn. Đã sửa kiểm thử, code tính năng không đổi (PR 71).
- Kiểm thử tự động đạt hết mà agent cài trên máy ảo vẫn có lỗi, ví dụ hộp “Xin thêm giờ” không nhận chuột và bàn phím. Những lỗi này chỉ lộ ra khi thử trên máy ảo.

Chưa kiểm chứng: bốn bản sửa ở PR 77 đến 80 mới qua kiểm thử tự động, chưa thử lại trên máy ảo.

## Ngô Quang Minh — Windows Agent

- Codex hỗ trợ đối chiếu bảng công việc với Git, triển khai sự kiện ứng dụng, ghim chứng chỉ TLS, phân biệt card bị vô hiệu hóa với mất kết nối, viết kiểm thử và hướng dẫn đo M5/M6.
- Antigravity (`agy -p`) đọc diff. Lần đầu phát hiện bỏ sót ứng dụng khi policy thiếu mục `apps` và ghi sai cặp đóng/mở lúc đổi luật. Đã sửa và bổ sung kiểm thử hồi quy.
- Kiểm tra bằng Ruff và pytest, gồm TLS localhost đổi chứng chỉ, SQLite tạm, mô phỏng phiên trẻ, trạng thái thiết bị mạng và thời gian monotonic. Thử nghiệm Windows cần ghi kết quả riêng trong [M5 và M6](M5-M6-Windows-Agent.md).
- Các quyết định của nhóm gồm dùng luật đã lưu khi mất mạng, mốc cảnh báo 7 ngày và ngắt phiên khi card mạng bị vô hiệu hóa. Cần kiểm chứng trên máy Windows cách WMI báo trạng thái của từng loại card.
- Khi đo M5, Codex phát hiện WTS trả 0. Antigravity chỉ ra nguy cơ giả thời gian nghỉ qua IPC. Bản sửa đo trực tiếp trong phiên trẻ và đã được thử với ngưỡng nghỉ 6 giây trên Windows 11.
- Codex hỗ trợ nhận lệnh qua WebSocket và đo từ thao tác trên dashboard đến xác nhận của Agent. Đã thử bằng server thật trên localhost với phiên Windows mô phỏng, kiểm tra cả trường hợp đổi chứng chỉ TLS.
- Codex hỗ trợ xóa lịch sử và xác nhận lệnh trong cùng giao dịch SQLite. Đã thử nút xóa trên dashboard với dữ liệu tạm, kiểm tra khóa SQLite, lệnh trùng và việc giữ quota.

## Đặng Lê Hưng Thịnh — Lọc Web, DNS Proxy & Phụ lục Mạng (M1–M4) / Threat Model

- Sử dụng trợ lý AI lập trình trong IDE (Antigravity / Gemini) theo phương pháp **học sâu trên nền vibe coding (không học vẹt)**: yêu cầu giảng giải lý thuyết từ gốc đến ngọn trước khi viết mã (cấu trúc gói tin DNS RFC 1035, bản ghi `CNAME` & `HTTPS RR QTYPE=65`, rò rỉ IPv6 RDNSS, ghi đĩa nguyên tử `fsync + os.replace`, luật tường lửa bù trừ CIDR, chữ ký số Ed25519 RFC 8032, phân vị `p50/p95`, mô hình STRIDE & OWASP ASVS), triển khai từng bước nhỏ và tự đọc hiểu lại từng khối lệnh.
- AI hỗ trợ cài đặt phân hệ `agent/dns_proxy.py`, `agent/dns_guard.py`, `agent/dns_service.py`, `agent/tray_notifier.py`, `agent/categories.csv` (225 miền trung tính theo RFC 2606), tích hợp `DNSProxyRuntime(sync_mode="external")` vào `agent/service.py`, viết `scripts/benchmark_m4.py` và rà soát trình bày các tài liệu `docs/M1_DNS_Packet_Flow.md` → `docs/M4_Performance_Report.md`, `docs/THREATMODEL.md`.
- Phần tự thực nghiệm và kiểm chứng trực tiếp: dựng và vận hành máy ảo VirtualBox `OGK-Win11` (`phuhuynh` / `be`), tự chạy `nslookup` và bắt gói Wireshark phát hiện rò rỉ DNS qua IPv6 NAT `fd17:625c:f037:2::3` (từ đó nâng cấp lên Dual-Stack `127.0.0.1` + `[::1]`), tự chạy đo hiệu năng thực tế `scripts/benchmark_m4.py` (`N = 50` mẫu/phép đo), kiểm chứng bằng `ruff` (gồm nhóm quy tắc bảo mật `S`) và toàn bộ bộ test `pytest` (gồm 5 vector chữ ký Ed25519 chuẩn và các ca hồi quy theo review chéo của Thắng & Minh).
