# M5 và M6 trên Windows Agent

## M5. Khả năng chịu lỗi

Dùng VM Windows 11 với NAT, bản cài service trong README và dữ liệu thử. Giữ nguyên thiết bị, không reset SQLite giữa các ca. Chạy server riêng trên host, cổng 8000, xác nhận `http://10.0.2.2:8000/policy` truy cập được từ Windows. Đo trên VM có snapshot, không thử tắt tiến trình trên máy đang sử dụng.

Trên host, kiểm tra `VBoxManage showvminfo OGK_Sprint3 --machinereadable` có `VMState="running"` và `cableconnected1="on"`. Chỉ thao tác trên VM thử có ổ đĩa riêng. Nếu giao diện bị đóng, kiểm tra trạng thái trước khi mở lại. Khi máy đã chạy headless, chọn **Show** trong VirtualBox Manager.

Trong PowerShell quản trị ở Windows, chạy trực tiếp để nhìn thấy từng lời nhắc, sau đó chép ba dòng JSON vào tệp kết quả.

```powershell
python -u \\VBoxSvr\ogk\docs\measure_recovery.py
```

Script chỉ đọc IPC `/today` để tránh phát nhịp giả cho tray. Mỗi 250 ms kiểm tra trạng thái do service công bố, tối đa 90 giây. Ghi ngày, số giây đã dùng trước và sau, thời gian phục hồi. Với hai ca mạng, bấm Enter ngay khi khôi phục để giảm sai số thao tác. Giá trị đo bắt đầu từ lần bấm Enter, nên có thể thấp hơn thời gian thực. Kết quả cần có ba dòng JSON tương ứng với `network`, `server` và `agent`.

| Ca | Tác động | Dự kiến | Cách đo |
|---|---|---|---|
| Mất mạng | Trên host chạy `VBoxManage controlvm OGK_Sprint3 setlinkstate1 off`, sau đó `VBoxManage controlvm OGK_Sprint3 setlinkstate1 on` | Service còn chạy, tiếp tục dùng luật, nhận lại kết nối | Từ bật lại liên kết tới IPC báo online |
| Server dừng | Dừng đúng server thử, giữ NIC hoạt động rồi chạy lại cùng URL và dữ liệu | Luật và quota còn hiệu lực khi không nhận được phản hồi | Từ lúc server sẵn sàng tới IPC báo online |
| Tiến trình dừng đột ngột | Xác nhận trong script để dừng PID của chính service OpenGuardKids | SCM khởi động lại, đọc SQLite và kết nối lại | Từ lúc kết thúc tiến trình tới IPC online ở tiến trình mới |

SCM được cấu hình chờ 5, 15, rồi 60 giây cho các lần lỗi liên tiếp. Đây là thời gian chờ trước khi khởi động, không phải số đo phục hồi. Dừng bằng `sc.exe stop` là thao tác quản trị bình thường nên không thay cho ca lỗi. Agent lưu quota định kỳ 5 giây. Nếu ổ đĩa bận hoặc service bị dừng đột ngột, phần chưa ghi có thể mất.

Khi dùng server demo chưa ghép, IPC online dựa vào `GET /policy` mỗi 10 giây. Ca này không chứng minh server nhận sự kiện hoặc xử lý lệnh. Với API v1, kiểm tra thêm hàng đợi, xác nhận từng `event_id` và đối chiếu không tạo bản ghi trùng sau khi kết nối lại.

### Kết quả M5 ngày 28/12/2026

Windows 11 build 26200.8037, VirtualBox NAT, service và tray, server demo chưa ghép, quota 90 phút. Hai vòng đo trước khi sửa idle đều trở lại online.

| Ca | Vòng 1, idle 300 giây | Vòng 2, idle 0 giây | Quota đã dùng vòng 2 (giây) |
|---|---:|---:|---:|
| Nối lại mạng | 10,67 s | 6,59 s | 14 → 110 |
| Bật lại server | 7,86 s | 5,83 s | 110 → 165 |
| Dừng đột ngột service | 6,58 s | 16,34 s | 165 → 194 |

PID service đổi từ 5152 sang 5528 rồi 8016. Vòng 2 cho thấy quota không về 0 sau sự cố. Chênh lệch quota bao gồm thời gian thao tác trước khi bắt đầu đo phục hồi. Phép đo không xác nhận bảo toàn từng giây.

Vòng 1 ghi 0 giây ở cả ba ca. WTS trả LastInputTime bằng 0 dù GetLastInputInfo trong phiên trẻ báo mới thao tác cách đó 0,234 giây. Agent cũ dùng giờ đăng nhập thay thế nên dừng đếm nhầm.

Sau sửa, đặt ngưỡng 6 giây và đọc `/today` mỗi 2 giây. Khi WTS vẫn trả 0, số giây đã dùng tăng từ 550 lên 556, giữ ở 556 qua bốn mẫu liên tiếp rồi tăng lên 557 và 559 sau khi nhấn Shift. Đã trả luật demo về ngưỡng 300 giây.

### Phân biệt mất mạng với vô hiệu hóa thiết bị

N = 7 ngày bao phủ một tuần lịch. Agent cảnh báo khi không liên lạc được trong khoảng này và vẫn dùng luật gần nhất. Tắt card mạng trong Device Manager khác với rút cáp. Nếu tất cả card Ethernet/Wi-Fi vật lý báo mã 22, Agent ngắt phiên trẻ ở vòng kiểm tra kế tiếp. WMI không chỉ ra người đã tắt card. Không thử vô hiệu hóa card khi thiếu cách đăng nhập quản trị để phục hồi. Cảnh báo dùng monotonic trong phiên chạy và ước tính thời gian máy đã tắt từ đồng hồ hệ thống, không dùng ước tính đó để cấp lại quota.

## M6. Đồng bộ thời gian

Khi đã ghép, service gửi heartbeat mỗi 60 giây nếu không ở D7. Sau lỗi heartbeat, lần thử tiếp theo được lên lịch sau 10 giây. Cặp mốc gồm `server_time` chuyển về giờ Việt Nam (UTC+7) và `time.monotonic()` khi nhận phản hồi. Tại mỗi nhịp, giờ ước tính bằng giờ server tại mốc cộng số giây monotonic đã trôi qua. Không dùng giờ Windows để cấp thêm phút.

Ví dụ, nhận 08:00:00 rồi chạy 90 giây. Dù chỉnh Windows lùi ba giờ, Agent tính 08:01:30. Sau lần đồng bộ đầu của phiên chạy, chênh lệch tuyệt đối **lớn hơn 120 giây** tạo một `clock_changed`. Đúng 120 giây chưa báo. Khi máy vẫn đang lệch, Agent chỉ báo thêm nếu độ lệch đổi hơn 120 giây so với lần đã báo. Khi độ lệch trở về trong ngưỡng, lần vượt tiếp theo lại được báo. Ngưỡng bằng hai chu kỳ heartbeat, tránh báo lặp do sai lệch nhỏ.

- Khi mất mạng trong cùng lần chạy, Agent tiếp tục cộng thời gian monotonic. Lịch và quota cũ còn hiệu lực.
- Khi khởi động lại chưa nhận heartbeat mới, Agent dùng mốc đã lưu, chặn sang ngày mới ở 23:59:59. Trẻ đã hết quota có thể cần đợi kết nối để được cấp ngày mới. Chưa có luật đã xác minh sau khi ghép thì vẫn ngắt phiên trẻ.
- D7 dừng heartbeat và sự kiện hoạt động. Khi khôi phục, nhận lại giờ và lệnh. Các lệnh đã xử lý không cộng thưởng lần thứ hai.
- Chế độ demo chưa ghép chỉ dùng đồng hồ máy. Không dùng chế độ này để kết luận về đồng bộ server.

Kiểm tra lặp lại bằng `python -m pytest -q tests/test_agent_heartbeat.py tests/test_service.py`. Các ca mô phỏng gồm lùi ba giờ, lệch 119/120/121 giây, reboot khi offline qua nửa đêm, nhận luật đầu tiên và khôi phục D7. Khi thử trực tiếp với thiết bị ghép, ghi mốc heartbeat, số phút trước và sau khi lùi giờ, số sự kiện và thời gian phục hồi. Trả đồng hồ VM về đúng giờ ngay sau phép thử.

### Kết quả M6 ngày 29/12/2026

Trên Linux, chạy server Uvicorn và dashboard trên localhost với SQLite tạm. Agent ghép bằng mã của dashboard, kiểm tra chữ ký luật và nhận giờ qua API v1. Mô phỏng phiên Windows đang mở, tín hiệu tray và thao tác ngắt phiên. Chỉ thay giá trị giờ hệ thống truyền vào vòng lặp service, giữ nguyên đồng hồ monotonic.

Khi lùi giờ 3 tiếng qua nửa đêm, ngày tính quota vẫn là 29/12. Thời gian đã dùng tăng từ 130,01 lên 133,01 giây sau ba nhịp. Hàng đợi ghi một sự kiện `clock_changed` với độ lệch −10.799 giây sau khi lấy phần nguyên. Khi trả giờ về bình thường, Agent không cấp lại quota. Kiểm thử tự động xác nhận độ lệch 119 và 120 giây không cảnh báo, 121 giây có cảnh báo.

Cùng lượt chạy, từ khi gửi yêu cầu trên dashboard đến khi server ghi xác nhận mất 0,96 giây cho khóa ngay, 2,02 giây cho mở khóa và 2,02 giây cho cộng 15 phút. Đây là một lần đo mỗi lệnh trên localhost. Thời gian ngắt phiên Windows thực tế cần đo riêng.
