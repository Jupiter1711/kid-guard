# Khai báo Sử dụng Công cụ AI & Quy trình Kiểm chứng (`AI_USAGE.md`)

> **Đồ án môn học**: OpenGuard Kids — Ứng dụng hỗ trợ quản lý việc sử dụng máy tính của trẻ em (Khoa CNTT, Trường ĐH Khoa học Tự nhiên, ĐHQG-HCM).
> **Người tổng hợp & giám sát (`Supervisor`)**: Đặng Lê Hưng Thịnh
> **Thành viên nhóm**: Hồ Trần Quốc Thắng (Server / DB / API), Ngô Quang Minh (Windows Agent / Service / Tray), Đặng Lê Hưng Thịnh (Lọc Web / DNS Proxy / Phụ lục Kỹ thuật Mạng & Threat Model).

---

## 1. Quan điểm sử dụng AI của nhóm — "Học sâu trên nền Vibe Coding, tuyệt đối không học vẹt"

Trong quá trình thực hiện đồ án, chúng em sử dụng công cụ AI hỗ trợ lập trình (**Vibe Coding có kiểm soát**) **như một người trợ giảng kỹ thuật kèm cặp 1-1**, tuyệt đối **không** dùng AI theo kiểu ra lệnh sinh cả cục mã nguồn rồi copy-paste mù quáng mà không hiểu bản chất kiến thức.

Cụ thể, trong suốt quá trình thực hiện phân hệ **Lọc Web & DNS Proxy** và các **Phụ lục Mạng M1–M4 / Threat Model**, Đặng Lê Hưng Thịnh đã thiết lập quy tắc làm việc bắt buộc ngay trong tệp cấu hình phiên làm việc (`AGENTS.md` mục 8.1 — *"Phương pháp giảng giải từ gốc đến ngọn & làm từng bước"*):

1. **Học lý thuyết từ con số 0 TRƯỚC khi viết bất kỳ dòng code nào**:
   - Trước mỗi hạng mục mới (cấu trúc nhị phân gói tin DNS RFC 1035, bản ghi `CNAME` & `HTTPS RR QTYPE=65` trong SafeSearch, bộ đệm ghi nguyên tử `tmp + fsync + os.replace`, cơ chế tường lửa bù trừ dải CIDR, chữ ký số đường cong Edwards Ed25519 RFC 8032, cơ chế Refresh Token Rotation, phân vị thống kê `p50/p95`, mô hình mối đe dọa STRIDE & OWASP ASVS), sinh viên đều yêu cầu AI giảng giải từ gốc đến ngọn kèm ví dụ trực quan, giải thích rõ *tại sao phải thiết kế như vậy* và *liên kết ra sao với mã nguồn của hai thành viên còn lại*.
   - Chỉ sau khi đọc kỹ, đặt câu hỏi làm rõ và thật sự hiểu bản chất kỹ thuật, sinh viên mới chuyển sang bước lập trình.
2. **Chia nhỏ từng bước (Step-by-step) & Giải phẫu lại toàn bộ mã nguồn**:
   - Không bao giờ gộp nhiều chức năng lớn vào một lần sinh mã. Sau mỗi bước nhỏ, sinh viên đọc soát lại từng khối lệnh, nắm rõ lý do chọn cấu trúc dữ liệu (ví dụ `frozenset` cho danh sách miễn chặn bất biến NT6, thuật toán khớp hậu tố `O(k)` cho cây tên miền con, vòng đệm giới hạn `200` sự kiện kèm cooldown `60s` chống bão thông báo) và tự chuẩn bị trả lời phản biện cho buổi **vấn đáp cá nhân**.
3. **Tự tay thực nghiệm, gặp lỗi thật và tự học từ lỗi thật trên máy ảo**:
   - Những bài học kỹ thuật giá trị nhất của đồ án đến từ việc sinh viên tự vận hành thực tế trên máy ảo VirtualBox `OGK-Win11` (`phuhuynh` / `be`), tự dùng **Wireshark** bắt gói và phát hiện sự cố ngoài thực địa:
     - *Ví dụ thực tế 1:* Khi thử chặn `example.com` trên Windows 11, ảnh chụp Wireshark do sinh viên tự bắt đã phơi bày lỗ hổng trình duyệt gửi song song truy vấn DNS qua nhánh IPv6 NAT `fd17:625c:f037:2::3` để vượt qua proxy IPv4 `127.0.0.1:53`. Từ phát hiện thực tế này, sinh viên hiểu sâu cơ chế Multi-homed DNS/Happy Eyeballs và nâng cấp toàn bộ `dns_proxy.py` + `dns_guard.py` sang kiến trúc Dual-Stack (`127.0.0.1:53` & `[::1]:53`).
     - *Ví dụ thực tế 2:* Khi chạy thử `pytest` ở thư mục sai hoặc gặp xung đột merge giữa nhánh `feature/dns-sprint2` và `feature/tray-recovery`, sinh viên trực tiếp tìm hiểu nguyên nhân, kiểm soát từng lệnh Git (`fetch`, `merge`, `reset`, `push -u`) và hiểu rõ cơ chế hoạt động thay vì bấm chấp nhận mù quáng.

---

## 2. Danh mục Công cụ AI & Phạm vi Hỗ trợ theo Hạng mục

| STT | Công cụ AI | Phạm vi hỗ trợ | Phần sinh viên tự thiết kế, thực nghiệm & làm chủ |
| :-: | :--- | :--- | :--- |
| 1 | **Trợ lý AI lập trình trong IDE (Antigravity / Gemini)** | • Giảng giải lý thuyết mạng máy tính, mật mã học, bảo mật Windows trước khi cài đặt.<br>• Hỗ trợ triển khai theo từng bước nhỏ phân hệ DNS Proxy (`agent/dns_proxy.py`, `agent/dns_guard.py`, `agent/dns_service.py`, `agent/tray_notifier.py`), nhúng `DNSProxyRuntime(sync_mode="external")` vào `agent/service.py`, và viết script đo hiệu năng `scripts/benchmark_m4.py`.<br>• Gợi ý các ca kiểm thử biên (*edge cases*) cho bộ test `tests/test_dns_*.py` và `tests/test_service_dns_integration.py`.<br>• Rà soát cấu trúc trình bày, sơ đồ Mermaid và đối chiếu bảng kiểm cho các tài liệu `M1`–`M4`, `THREATMODEL.md`, `AI_USAGE.md`. | • Tự thiết lập và vận hành môi trường lab VirtualBox `OGK-Win11` (NAT, Shared Folder, tách tài khoản Admin `phuhuynh` & Standard User `be`).<br>• Tự chạy thử nghiệm `nslookup`, trình duyệt Edge/Chrome và bắt gói **Wireshark** thật để lấy bằng chứng `TxID`, độ trễ, rò rỉ IPv6.<br>• Tự đọc hiểu toàn bộ code của hai thành viên còn lại để thống nhất giao diện ghép nối `sync_mode="external"` và quyết định `N = 7 ngày` (`Fail-Safe Baseline`).<br>• Tự chạy đo hiệu năng thực tế `benchmark_m4.py` (`N = 50` mẫu) trên phần cứng máy mình. |
| 2 | **Codex & Antigravity (`agy -p`)** *(Ngô Quang Minh — Windows Agent)* | • Đối chiếu bảng công việc với Git, hỗ trợ triển khai sự kiện ứng dụng, ghim chứng chỉ TLS (`agent/transport.py`), phát hiện vô hiệu hóa card mạng (`agent/network.py`), viết kiểm thử và hướng dẫn đo M5/M6.<br>• Rà soát diff phát hiện bỏ sót ứng dụng khi policy thiếu mục `apps` và lỗi cặp đóng/mở khi đổi luật (đã sửa kèm kiểm thử hồi quy). | • Tự thiết kế mô hình dịch vụ LocalSystem, kiểm chứng bằng Ruff và pytest (TLS localhost đổi chứng chỉ, SQLite tạm, mô phỏng phiên trẻ, đồng hồ monotonic) và đo thực nghiệm M5/M6 trên máy ảo Windows (`docs/M5-M6-Windows-Agent.md`). |
| 3 | **Trợ lý AI lập trình** *(Hồ Trần Quốc Thắng — Server / DB / API)* | • Tham khảo cú pháp FastAPI, SQLAlchemy WAL & migration, `argon2-cffi`, AES-GCM + DPAPI, WebSocket lệnh khẩn, TOTP 2FA và xuất báo cáo CSV. | • Thiết kế hợp đồng chung `docs/API.md`, 5 vector chữ ký Ed25519 (`docs/policy_signing_vectors.json`), bộ 5 kịch bản tích hợp chạy thật (`tests/test_integration.py`), tài liệu `docs/PRIVACY.md` và trực tiếp review PR chéo (phát hiện 3 lỗi thực tế trên PR #21). |

---

## 3. Quy trình Kiểm chứng 4 Lớp đối với Mọi Sản phẩm có AI Hỗ trợ

Nhóm áp dụng nguyên tắc **"Không tin bất kỳ đoạn mã hay nhận định nào của AI nếu chưa tự kiểm chứng bằng công cụ và thực nghiệm"**:

1. **Lớp 1 — Kiểm tra chuẩn mực đặc tả & đạo đức (NT1–NT6 & Danh mục Cấm)**:
   - Đối chiếu thủ công mọi tệp dữ liệu và kiểm thử (đặc biệt bộ 225 tên miền trong `agent/categories.csv` và các kịch bản test) để đảm bảo **0 tên miền nội dung người lớn thật** (100% nhóm `adult` dùng miền dự phòng trung tính theo chuẩn RFC 2606 `.example` / `.test`), **0 dương tính giả** trên 20 tên miền giáo dục, và không chứa bất kỳ tính năng theo dõi lén nào.
2. **Lớp 2 — Phân tích tĩnh & Bảo mật mã nguồn tự động (`Ruff` + Bandit `S`)**:
   - Mọi nhánh đều phải vượt qua `ruff check .` (gồm nhóm quy tắc bảo mật `S` kiểm tra tiêm lệnh, lỗ hổng HTTP/SQL, hardcode mật khẩu) và `ruff format --check .` ở cả máy cục bộ lẫn GitHub Actions CI (`.github/workflows/ci.yml`).
3. **Lớp 3 — Kiểm thử tự động & Thực nghiệm định lượng (`Pytest` + `benchmark_m4.py`)**:
   - Toàn bộ thay đổi đều được bảo vệ bằng bộ kiểm thử tự động `pytest` (hơn 190 test case phủ kín DNS NT6, SafeSearch, 6 danh mục 50/20 miền, bộ đệm đĩa nguyên tử, bảo vệ D11, thông báo khay D2, 5 vector chữ ký Ed25519 chuẩn, vòng đời Service tích hợp, thời gian, ứng dụng SHA-256 và DB).
   - Mọi con số trong báo cáo hiệu năng `docs/M4_Performance_Report.md` đều là **số liệu đo thực tế** sinh trực tiếp từ `python scripts/benchmark_m4.py` (`N = 50` mẫu/phép đo), tuyệt đối không ước lượng hay bịa số liệu.
4. **Lớp 4 — Kiểm thử thực tế trên Windows 11 sạch & Review PR chéo**:
   - Thực nghiệm trực tiếp trên máy ảo Windows 11 (`OGK-Win11`) dưới tài khoản không có quyền quản trị `be`, kết hợp bắt gói Wireshark kiểm chứng luồng gói tin thật trên giao diện Loopback và Ethernet.
   - Mọi nhánh tính năng đều đẩy lên GitHub qua Pull Request để các thành viên có vai trò giám sát (`Supervisor`) đọc soát trước khi hợp nhất vào nhánh chính.

---

## 4. Cam kết Liêm chính Học thuật

Mỗi thành viên trong nhóm chịu trách nhiệm hoàn toàn về mọi dòng mã nguồn, cấu hình và tài liệu kỹ thuật trong phân hệ mình phụ trách; hiểu rõ nguyên lý mạng, hệ điều hành và bảo mật đằng sau từng thiết kế; và sẵn sàng giải thích, chứng minh cũng như sửa đổi trực tiếp mã nguồn trong buổi bảo vệ và vấn đáp cá nhân trước giảng viên.
