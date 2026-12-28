# Sử dụng AI trong Sprint 3

## Ngô Quang Minh — Windows Agent

- Codex hỗ trợ đối chiếu bảng công việc với Git, triển khai sự kiện ứng dụng, ghim chứng chỉ TLS, phân biệt card bị vô hiệu hóa với mất kết nối, viết kiểm thử và hướng dẫn đo M5/M6.
- Antigravity (`agy -p`) đọc diff. Lần đầu phát hiện bỏ sót ứng dụng khi policy thiếu mục `apps` và ghi sai cặp đóng/mở lúc đổi luật. Đã sửa và bổ sung kiểm thử hồi quy.
- Kiểm tra bằng Ruff và pytest, gồm TLS localhost đổi chứng chỉ, SQLite tạm, mô phỏng phiên trẻ, trạng thái thiết bị mạng và thời gian monotonic. Thử nghiệm Windows cần ghi kết quả riêng trong [M5 và M6](docs/M5-M6-Windows-Agent.md).
- Các quyết định của nhóm gồm dùng luật đã lưu khi mất mạng, mốc cảnh báo 7 ngày và ngắt phiên khi card mạng bị vô hiệu hóa. Cần kiểm chứng trên máy Windows cách WMI báo trạng thái của từng loại card.
- Khi đo M5, Codex phát hiện WTS trả 0. Antigravity chỉ ra nguy cơ giả thời gian nghỉ qua IPC. Bản sửa đo trực tiếp trong phiên trẻ và đã được thử với ngưỡng nghỉ 6 giây trên Windows 11.
- Codex hỗ trợ nhận lệnh qua WebSocket và đo từ thao tác trên dashboard đến xác nhận của Agent. Đã thử bằng server thật trên localhost với phiên Windows mô phỏng, kiểm tra cả trường hợp đổi chứng chỉ TLS.
- Codex hỗ trợ xóa lịch sử và xác nhận lệnh trong cùng giao dịch SQLite. Đã thử nút xóa trên dashboard với dữ liệu tạm, kiểm tra khóa SQLite, lệnh trùng và việc giữ quota.
