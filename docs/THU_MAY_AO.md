# Kết quả thử agent trên máy ảo

Tài liệu này ghi đầy đủ các việc đã thử, bổ sung cho mục 9.4 của `BaoCao.docx`. Tất cả thử ngày 29/12/2026.

Máy ảo VirtualBox chạy Windows 11, ra mạng qua NAT. Tài khoản quản trị là `phuhuynh`, tài khoản thường của trẻ là `be`. Server chạy trên laptop.

| Bản agent | Dùng để thử |
| --- | --- |
| `41e8770` | Các việc ở mục 1 và 2, trừ những việc ghi bên dưới |
| `79f9911` | Từ “Khởi động khay” tới “Khay bị tắt” ở mục 2 |
| `15cb428` | Hai việc gỡ agent ở mục 1, “Hạn mức theo nhóm” ở mục 2 |
| `db950d1` | Mục 4 |

## 1. Chạy từ tài khoản quản trị

| Việc thử | Cách thử | Kết quả |
| --- | --- | --- |
| Chặn theo nhóm | Hỏi facebook.com và roblox.com bằng nslookup | Cả hai trỏ về 127.0.0.2. wikipedia.org, hcmus.edu.vn, moet.gov.vn và tongdai111.vn vẫn ra địa chỉ thật |
| Trang giải thích | Mở http://facebook.com bằng curl | Hiện “Trang facebook.com đang bị chặn” và version luật |
| SafeSearch | Hỏi tên miền của Google, Bing, YouTube | Được đổi sang forcesafesearch.google.com, strict.bing.com và restrict.youtube.com |
| Né bộ lọc | Hỏi thẳng 8.8.8.8, hỏi dns.google và use-application-dns.net | 8.8.8.8 hết giờ chờ, dns.google bị chặn, tên còn lại trả lời không tồn tại |
| Mất server | Tắt server rồi hỏi lại các tên miền trên | Agent báo online: false và vẫn chặn như cũ |
| Dừng service | sc.exe stop OpenGuardKids | DNS trở về địa chỉ do DHCP cấp, facebook.com và web HTTPS vào được. Chạy lại service thì máy dùng lại DNS của agent |
| Lùi đồng hồ 3 giờ | Đặt giờ Windows lùi 3 giờ | Số phút còn lại không đổi. Server nhận clock_changed lệch -10797 giây |
| 30 lệnh khẩn | Gửi từ dashboard, lệnh trước xong mới gửi lệnh sau | 30/30 trong 5 giây, trung vị 1,13 giây, p95 1,57 giây |
| Gỡ, sai mật khẩu | Chạy uninstall.py, nhập sai mật khẩu phụ huynh | Báo “Chưa gỡ. Email hoặc mật khẩu không đúng”. Service, DNS và tường lửa vẫn như cũ |
| Gỡ, đúng mật khẩu | Script thử điền mật khẩu đúng cho uninstall.py, lúc be đang dùng máy | Xong sau 10,5 giây. Service, khay, hai thư mục và sáu luật tường lửa đều hết, DNS về tự động, web vào được. Báo cáo của phụ huynh hiện “Đã gỡ cài đặt OpenGuard” |

Lần lùi giờ đầu tiên không sinh cảnh báo mới, vì đồng hồ máy ảo đã lệch sẵn hơn 7 phút và agent lúc đó chỉ báo khi độ lệch vừa vượt 2 phút. Kết quả trong bảng là của lần thử thứ hai, sau khi chỉnh đồng hồ cho khớp. Sau khi sửa ([PR 54](https://github.com/Jupiter1711/kid-guard/pull/54)), nhóm lùi 8 phút rồi 5 giây sau lùi thành 3 giờ: server nhận đủ hai cảnh báo, lệch −516 và −10836 giây.

## 2. Khi trẻ đang dùng máy

| Việc thử | Cách thử | Kết quả |
| --- | --- | --- |
| Hết hạn mức | Đặt hạn mức 3 phút, ân hạn 0 giây, rồi dùng máy bằng be | Cảnh báo còn 1 phút lúc 08:01:07, máy khóa lúc 08:02:07 |
| Ngoài lịch | Cấm khung 08:30 đến 09:00 khi be đang dùng máy | Màn hình khóa lúc 08:30:01, sau mốc 1,12 giây |
| Khóa ngay | Gửi lệnh khóa khi be đang dùng máy | Màn hình khóa sau 0,70 giây |
| Cộng giờ | Gửi 10 lệnh cộng giờ, lệnh trước xong mới gửi lệnh sau | 10/10 trong 5 giây, trung vị 0,95 giây, lâu nhất 1,68 giây |
| Ứng dụng đổi tên | Chặn curl.exe theo SHA-256, chép thành hoctoan.exe rồi mở | Bị chặn ngay khi mở. Trẻ thấy thông báo, server nhận blocked_app |
| Trang bị chặn | Mở http://roblox.com trong Edge | Edge tự đổi sang HTTPS và báo không kết nối được. Trẻ thấy lý do ở thông báo |
| Khởi động khay | Đăng nhập be | Khay tự chạy và báo OpenGuard Kids đang chạy, kèm việc máy có đang ghi hoạt động hay không |
| Cho phép theo SHA-256 | Chặn hoctoan.exe theo tên, thêm luật cho phép riêng tệp đó, rồi bỏ luật cho phép | Có luật cho phép thì tệp mở được. Bỏ luật đó thì tệp bị chặn, server nhận blocked_app |
| Tên trang web | Vào Wikipedia, VnExpress, hcmus.edu.vn và tongdai111.vn bằng Edge | Server nhận tên miền của ba trang đầu, không có sự kiện nào về tongdai111.vn |
| Trẻ xem báo cáo | Chọn “Xem báo cáo của em” ở khay | Edge mở trang của trẻ, không hỏi mật khẩu |
| Khay bị tắt | Tắt khay bằng taskkill từ be | Biểu tượng hiện lại sau khoảng 52 giây, kèm thông báo khởi động |
| Hạn mức theo nhóm | Mở cùng lúc một ứng dụng nhóm Trò chơi (2 phút) và một ứng dụng nhóm Học tập (không giới hạn) | Còn 1 phút thì trẻ được báo trước. Hết 120 giây thì chỉ ứng dụng nhóm Trò chơi bị đóng, mở lại thì bị đóng tiếp kèm lý do |

- Thời điểm khóa ở “Ngoài lịch” và “Khóa ngay” lấy từ ảnh màn hình chụp liên tục, sai số dưới 0,2 giây. Giờ ở “Hết hạn mức” lấy từ sự kiện agent gửi về server.
- Trang tongdai111.vn không phản hồi lúc thử, kể cả khi mở từ laptop. Bài này chỉ cho thấy tên miền không bị ghi lại.
- Với bản `79f9911`, ổ đĩa máy ảo nhiều lần ngừng đáp ứng. Có một lần đủ ba lỗi khay trong 120 giây, nên agent tạm dừng ghi hoạt động và gửi `tray_failure` dù trẻ không tắt gì. Khay ổn định lại thì agent ghi tiếp.

## 3. Đếm giờ

Bài “Ngoài lịch” làm lộ một lỗi. `be` đăng nhập lại lúc 08:20 và gõ phím lúc 08:21, nhưng tới 08:24:53 agent đã coi là không có ai dùng máy, dù ngưỡng là 5 phút. Nguyên nhân là agent lấy mốc thao tác cuối từ `WTSQuerySessionInformation`. Sau khi phiên bị ngắt rồi nối lại, mốc này đứng yên ở lúc ngắt.

Nhóm đổi sang `GetLastInputInfo` ([PR 53](https://github.com/Jupiter1711/kid-guard/pull/53)) rồi thử lại:

| Việc thử | Kết quả |
| --- | --- |
| Đăng nhập lại, bấm phím 15 giây một lần trong hơn 6 phút | Từ 10:32:01 tới 10:37:01, 300 giây thật được tính 303 giây |
| Ngừng bấm phím | Agent ngừng đếm sau phím cuối 301 giây |
| Bấm phím 30 giây một lần trong 58 phút 4 giây (3484 giây) | Đếm 3478 giây, lệch 5,7 giây. Lúc nhiều nhất lệch 8,9 giây |

Nhóm định đo đủ 60 phút nhưng laptop bị gập nắp ở phút 58. Laptop ngủ 72 phút, và từ nhịp cuối trước khi ngủ tới nhịp đầu sau khi thức agent chỉ đếm thêm 51 giây. Ở một lần khác, ổ đĩa máy ảo treo và khoảng 55 giây không được tính, vì agent bỏ qua mọi nhịp dài hơn 5 giây.

## 4. Lần thử với bản `db950d1`

Laptop chạy pin nên máy ảo chậm hơn các lần trước.

| Việc thử | Kết quả |
| --- | --- |
| Ghép và nối qua HTTPS | Đạt |
| Đổi server sang chứng chỉ khác khi đang chạy | Agent từ chối kết nối, vẫn chặn bằng luật đã lưu, nối lại khi trả chứng chỉ đúng |
| Dọn dữ liệu 90 ngày, với sự kiện tuổi 120, 91, 90, 89 và 88 ngày | Chỉ còn sự kiện 88 ngày |
| `be` chép ứng dụng vào `C:\Windows\Temp` rồi chạy | Bị đóng, có thông báo |
| Chặn `charmap.exe` gốc của Windows theo tên | Không bị đóng |
| Tạm nghỉ 2 giờ | Có tác dụng sau 0,8 giây. Ứng dụng và trang bị chặn mở được, giờ đứng yên ở 65 giây |
| Kết thúc tạm nghỉ sớm | Ứng dụng bị đóng lại sau 1,8 giây, roblox.com bị chặn lại |
| Thưởng 2 phút cho một việc | Cộng trong vòng 3 giây |
| Xin thêm giờ bằng khay của bản này | Hỏng, xem lỗi 1 |
| Xin thêm giờ bằng khay sửa thử | Yêu cầu lên server sau khoảng 10 giây. Phụ huynh duyệt 3 phút thì tới máy của trẻ sau 1,3 giây |
| Cảnh báo 10, 5 và 1 phút | Service báo đúng mốc |
| Hết giờ, ân hạn 60 giây | Phiên bị ngắt đúng 60 giây sau |
| Gỡ agent | Không còn service, thư mục, luật tường lửa, DNS và chứng chỉ thử |

Lần này tìm ra bốn lỗi:

| Lỗi | Sửa ở |
| --- | --- |
| 1. Hộp thoại mở từ khay (“Xin thêm giờ”, “Phản hồi”) không nhận chuột và bàn phím | [PR 79](https://github.com/Jupiter1711/kid-guard/pull/79) |
| 2. Agent chờ phần DNS khởi động xong, đo được từ 20 tới 94 giây, rồi mới tính giờ và khóa | [PR 77](https://github.com/Jupiter1711/kid-guard/pull/77) |
| 3. Được cộng giờ rồi mà dòng nhắc vẫn ghi “Còn 5 phút” | [PR 78](https://github.com/Jupiter1711/kid-guard/pull/78) |
| 4. Trong 60 giây ân hạn, thông báo đếm ngược hiện mới mỗi 2 giây | [PR 80](https://github.com/Jupiter1711/kid-guard/pull/80) |

Cả bốn bản sửa đã qua kiểm thử tự động nhưng **chưa thử lại trên máy ảo**.
