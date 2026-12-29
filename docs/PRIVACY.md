# Quyền riêng tư: OpenGuard Kids

OpenGuard Kids giúp cha mẹ đặt giờ dùng máy và chặn nội dung không phù hợp cho con. Tài liệu này ghi rõ **mỗi trường dữ liệu dùng để làm gì, lưu bao lâu và ai xem được**.

Bản viết cho trẻ đọc: [PRIVACY_CHO_TRE.md](PRIVACY_CHO_TRE.md).

## 1. Phạm vi sử dụng

- Chỉ dành cho **cha mẹ hoặc người giám hộ**, trên máy của con mình, và con phải được biết.
- **Không dùng để theo dõi người lớn** (vợ chồng, nhân viên, bạn bè). Ứng dụng không có chế độ ẩn: biểu tượng OpenGuard luôn hiện ở góc màn hình.
- Cha mẹ đồng ý bằng cách tạo mã và ghép máy của con. Thời điểm đó được lưu ở `devices.enrolled_at` và trong nhật ký thay đổi. Muốn rút lại đồng ý thì bấm **Gỡ** máy, rồi bấm **Xóa toàn bộ dữ liệu của con tôi**.
- Căn cứ: Nghị định 13/2023/NĐ-CP (đề bài dẫn) và Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15, có hiệu lực từ 01/01/2026.
- Đây là đồ án môn học, chỉ chạy trong phòng lab. Không thử trên trẻ em thật.

## 2. Những thứ không bao giờ ghi

- Nội dung tin nhắn, email, tài liệu.
- Phím đã gõ, ảnh chụp màn hình, âm thanh, camera, vị trí.
- Tiêu đề cửa sổ, đường dẫn tệp.
- Địa chỉ đầy đủ của trang web. Chỉ giữ tên miền cấp hai: `vi.wikipedia.org/wiki/Meo` thành `wikipedia.org`.
- Năm sinh, ảnh, trường lớp của trẻ.

Dữ liệu ghi được không gửi cho bên thứ ba, agent chỉ gửi về server của gia đình. Khi con mở một trang được phép, phần DNS hỏi địa chỉ trang đó ở máy chủ DNS của mạng đang dùng, giống như khi máy không cài OpenGuard.

## 3. Dữ liệu trên server

Cột **Ai xem được**:
- **Phụ huynh**: người đã đăng nhập, chỉ thấy con của mình.
- **Trẻ**: trang "Hôm nay em đã dùng gì" và "Bố mẹ đã đổi luật gì".
- **Admin**: người quản lý tài khoản trên server, dùng trang `/admin`. Chỉ thấy những trường có ghi "admin", cộng với số con và số máy của mỗi tài khoản. Không thấy tên, báo cáo, yêu cầu hay luật của trẻ nhà khác.
- **Không hiện cho ai**: chỉ server dùng để chạy.

Người giữ máy chạy server mở được tệp database, nên máy đó phải do chính phụ huynh quản lý.

Server dọn dữ liệu quá hạn lúc khởi động và mỗi 6 giờ. "Theo tài khoản" nghĩa là giữ chừng nào tài khoản còn dùng.

### 3.1. Hoạt động của trẻ

#### `events`

Đúng 7 trường của đề, thêm `id` làm khóa chính.

| Trường | Mục đích | Lưu | Ai xem được |
| --- | --- | --- | --- |
| `id` | Phân biệt các dòng | 90 ngày | Không hiện cho ai |
| `ts` | Xếp sự kiện vào đúng ngày trong báo cáo | 90 ngày | Phụ huynh, trẻ |
| `device_id` | Biết sự kiện từ máy nào | 90 ngày | Không hiện cho ai |
| `child_id` | Biết sự kiện của trẻ nào, chống xem nhầm nhà khác | 90 ngày | Không hiện cho ai |
| `type` | Phân loại: mở ứng dụng, bị chặn, bị khóa... | 90 ngày | Phụ huynh, trẻ |
| `subject` | Tên ứng dụng hoặc tên miền cấp hai, để lập top 10 | 90 ngày | Phụ huynh, trẻ |
| `duration_sec` | Tính thời gian dùng từng ứng dụng | 90 ngày | Phụ huynh, trẻ |
| `policy_id` | Biết lúc đó đang áp dụng luật nào, để giải thích vì sao bị chặn | 90 ngày | Không hiện cho ai |

Ứng dụng và tên miền chỉ được ghi vào đây khi con đang đăng nhập và máy đã ghép. DNS lọc cho cả máy, nên phụ huynh dùng tài khoản khác trên máy đó cũng bị chặn, nhưng không bị ghi vào báo cáo của con.

Top 10 ứng dụng trên báo cáo bỏ qua vài chương trình Windows tự chạy nền (như `onedrive.exe`, `widgets.exe`), nhưng bảng này vẫn ghi chúng.

#### `daily_usage`

| Trường | Mục đích | Lưu | Ai xem được |
| --- | --- | --- | --- |
| `device_id` | Cộng đúng khi trẻ dùng nhiều máy | 90 ngày | Không hiện cho ai |
| `day` | Vẽ biểu đồ theo ngày và tuần | 90 ngày | Phụ huynh, trẻ |
| `child_id` | Biết số liệu của trẻ nào | 90 ngày | Không hiện cho ai |
| `used_sec` | Tổng thời gian dùng máy trong ngày | 90 ngày | Phụ huynh, trẻ |

#### `child_requests`

Yêu cầu xin thêm giờ hoặc báo chặn nhầm. Lời nhắn hai phía được mã hóa AES-GCM.

| Trường | Mục đích | Lưu | Ai xem được |
| --- | --- | --- | --- |
| `id` | Phân biệt các yêu cầu | 90 ngày | Không hiện cho ai |
| `device_id` | Cộng giờ đúng máy đã xin | 90 ngày | Không hiện cho ai |
| `child_id` | Biết yêu cầu của trẻ nào | 90 ngày | Phụ huynh |
| `client_id` | Gửi lại khi mất mạng mà không tạo yêu cầu trùng | 90 ngày | Không hiện cho ai |
| `kind` | Xin thêm giờ hay báo chặn nhầm | 90 ngày | Phụ huynh, trẻ |
| `minutes` | Số phút trẻ xin | 90 ngày | Phụ huynh, trẻ |
| `subject` | Ứng dụng hoặc tên miền trẻ cho là bị chặn nhầm | 90 ngày | Phụ huynh, trẻ |
| `reason_enc` | Lời của trẻ (đã mã hóa) | 90 ngày | Phụ huynh, trẻ |
| `state` | Đang chờ, đồng ý hay từ chối | 90 ngày | Phụ huynh, trẻ |
| `granted_minutes` | Số phút phụ huynh cho thật | 90 ngày | Phụ huynh, trẻ |
| `message_enc` | Lời trả lời của phụ huynh (đã mã hóa) | 90 ngày | Phụ huynh, trẻ |
| `created_at` | Yêu cầu xin giờ chỉ có nghĩa trong ngày | 90 ngày | Phụ huynh |
| `decided_at` | Biết yêu cầu được trả lời lúc nào | 90 ngày | Phụ huynh |

#### `chores`

Việc phụ huynh giao, con làm xong thì được cộng giờ. Tên việc được mã hóa AES-GCM.

| Trường | Mục đích | Lưu | Ai xem được |
| --- | --- | --- | --- |
| `id` | Phân biệt các việc | 90 ngày | Không hiện cho ai |
| `child_id` | Biết việc giao cho trẻ nào | 90 ngày | Phụ huynh |
| `title_enc` | Tên việc (đã mã hóa) | 90 ngày | Phụ huynh, trẻ |
| `minutes` | Số phút thưởng | 90 ngày | Phụ huynh, trẻ |
| `created_at` | Tính hạn xóa 90 ngày | 90 ngày | Không hiện cho ai |
| `done_at` | Biết việc đã xong, không cộng giờ hai lần | 90 ngày | Phụ huynh |

#### `device_security_log`

Cảnh báo an ninh, tách khỏi `events` để giữ đúng 7 trường của đề.

| Trường | Mục đích | Lưu | Ai xem được |
| --- | --- | --- | --- |
| `id` | Phân biệt các dòng | 90 ngày | Không hiện cho ai |
| `ts` | Biết cảnh báo xảy ra lúc nào | 90 ngày | Phụ huynh, trẻ |
| `device_id` | Biết máy nào | 90 ngày | Phụ huynh, trẻ (hiện tên máy) |
| `child_id` | Biết cảnh báo của trẻ nào | 90 ngày | Không hiện cho ai |
| `type` | Đồng hồ bị chỉnh, biểu tượng bị tắt, ứng dụng bị gỡ | 90 ngày | Phụ huynh, trẻ |
| `value` | Đồng hồ bị chỉnh lệch bao nhiêu giây | 90 ngày | Phụ huynh, trẻ |

#### `device_status`

Trạng thái mới nhất của máy, mỗi máy một dòng, ghi đè mỗi 60 giây.

| Trường | Mục đích | Lưu | Ai xem được |
| --- | --- | --- | --- |
| `device_id` | Biết trạng thái của máy nào | 90 ngày từ lần kết nối cuối | Không hiện cho ai |
| `state` | Máy đang dùng, đang nghỉ hay đang khóa | 90 ngày từ lần kết nối cuối | Phụ huynh |
| `policy_version` | Biết máy đã nhận luật mới chưa | 90 ngày từ lần kết nối cuối | Không hiện cho ai |
| `clock_skew_sec` | Phát hiện đồng hồ bị chỉnh | 90 ngày từ lần kết nối cuối | Không hiện cho ai |
| `updated_at` | Biết máy còn kết nối không | 90 ngày từ lần kết nối cuối | Phụ huynh |

#### `event_receipts`

| Trường | Mục đích | Lưu | Ai xem được |
| --- | --- | --- | --- |
| `device_id` | Mã chống trùng là của máy nào | 90 ngày | Không hiện cho ai |
| `event_id` | Mã ngẫu nhiên, để gửi lại không bị đếm hai lần | 90 ngày | Không hiện cho ai |
| `received_at` | Biết khi nào được xóa | 90 ngày | Không hiện cho ai |

### 3.2. Luật và lệnh của phụ huynh

#### `policies`

| Trường | Mục đích | Lưu | Ai xem được |
| --- | --- | --- | --- |
| `id` | Phân biệt các phiên bản | Theo tài khoản | Không hiện cho ai |
| `child_id` | Luật của trẻ nào | Theo tài khoản | Không hiện cho ai |
| `version` | Agent biết có luật mới và từ chối luật cũ | Theo tài khoản | Phụ huynh |
| `body_json` | Nội dung luật: giờ, lịch, ứng dụng, trang web | Theo tài khoản | Phụ huynh, trẻ (qua nhật ký) |
| `created_at` | Ngày phát hành, nằm trong phần được ký | Theo tài khoản | Không hiện cho ai |
| `created_by` | Ai đặt luật này | Theo tài khoản | Không hiện cho ai |

#### `commands`

| Trường | Mục đích | Lưu | Ai xem được |
| --- | --- | --- | --- |
| `id` | Máy của trẻ báo lại đã làm lệnh nào | 90 ngày | Không hiện cho ai |
| `device_id` | Gửi lệnh đúng máy | 90 ngày | Không hiện cho ai |
| `type` | Khóa ngay, mở khóa, thêm giờ, tạm nghỉ, tiếp tục, xóa dữ liệu | 90 ngày | Phụ huynh, trẻ (qua nhật ký) |
| `value` | Số phút được thêm | 90 ngày | Phụ huynh, trẻ (qua nhật ký) |
| `created_at` | Bỏ lệnh quá 24 giờ chưa làm, trừ lệnh xóa dữ liệu | 90 ngày | Không hiện cho ai |
| `acked_at` | Ngừng gửi lại lệnh đã làm xong | 90 ngày | Không hiện cho ai |

#### `audit_log`

Nhật ký thay đổi: ai, lúc nào, từ đâu, giá trị cũ và mới. Các dòng về đăng nhập và về admin (đặt admin, mở khóa, tắt đăng nhập hai bước, xóa tài khoản) chưa hiện trên trang nào. Khi admin làm một trong ba việc sau với một tài khoản, `old_value` giữ email của tài khoản đó 90 ngày để biết admin đã làm gì với ai.

| Trường | Mục đích | Lưu | Ai xem được |
| --- | --- | --- | --- |
| `id` | Xếp thứ tự | 90 ngày | Không hiện cho ai |
| `ts` | Lúc thay đổi | 90 ngày | Phụ huynh, trẻ |
| `parent_id` | Ai thay đổi | 90 ngày | Phụ huynh (thấy email), trẻ (chỉ thấy "Bố mẹ") |
| `child_id` | Thay đổi của trẻ nào | 90 ngày | Không hiện cho ai |
| `ip` | Phát hiện người lạ dùng tài khoản | 90 ngày | Phụ huynh |
| `action` | Đã làm gì | 90 ngày | Phụ huynh, trẻ |
| `old_value` | Giá trị trước khi đổi | 90 ngày | Phụ huynh, trẻ |
| `new_value` | Giá trị sau khi đổi | 90 ngày | Phụ huynh, trẻ |

### 3.3. Tài khoản, máy và đăng nhập

Mọi mã bí mật chỉ lưu bản băm, không lưu bản gốc. Riêng khóa đăng nhập hai bước thì mã hóa, vì server cần đọc lại nó để tính mã 6 số.

#### `parents`

| Trường | Mục đích | Lưu | Ai xem được |
| --- | --- | --- | --- |
| `id` | Phân biệt tài khoản | Theo tài khoản | Không hiện cho ai |
| `email` | Đăng nhập, ghi tên người đổi luật | Theo tài khoản | Phụ huynh, admin |
| `password_hash` | Kiểm tra mật khẩu, băm Argon2id | Theo tài khoản | Không hiện cho ai |
| `role` | Phân quyền: phụ huynh hay admin | Theo tài khoản | Admin |
| `failed_logins` | Đếm số lần sai để khóa tạm | Theo tài khoản | Không hiện cho ai |
| `locked_until` | Khóa 15 phút sau 5 lần sai | Theo tài khoản | Admin |
| `totp_secret` | Kiểm tra mã 6 số khi đăng nhập hai bước, mã hóa AES-GCM. Trống là chưa bật | Đến khi tắt hai bước | Phụ huynh, chỉ lúc bật. Admin chỉ thấy đang bật hay tắt |
| `totp_last_step` | Mã đã dùng thì không dùng lại được | Đến khi tắt hai bước | Không hiện cho ai |
| `created_at` | Đối chiếu khi có sự cố tài khoản | Theo tài khoản | Admin |

#### `children`

| Trường | Mục đích | Lưu | Ai xem được |
| --- | --- | --- | --- |
| `id` | Phân biệt các con | Theo tài khoản | Không hiện cho ai |
| `parent_id` | Con của ai, để chặn nhà khác xem | Theo tài khoản | Không hiện cho ai |
| `name` | Tên gọi trên màn hình, có thể dùng biệt danh | Theo tài khoản | Phụ huynh, trẻ |
| `created_at` | Đối chiếu khi có sự cố tài khoản | Theo tài khoản | Không hiện cho ai |

#### `devices`

| Trường | Mục đích | Lưu | Ai xem được |
| --- | --- | --- | --- |
| `id` | Mã ngẫu nhiên của máy | Đến 90 ngày sau khi gỡ máy | Không hiện cho ai |
| `child_id` | Máy của trẻ nào | Đến 90 ngày sau khi gỡ máy | Không hiện cho ai |
| `name` | Phân biệt các máy trên màn hình | Đến 90 ngày sau khi gỡ máy | Phụ huynh, trẻ |
| `fingerprint_hash` | Nhận ra cùng một máy ghép lại, chỉ lưu bản băm | Đến 90 ngày sau khi gỡ máy | Không hiện cho ai |
| `enrolled_at` | Thời điểm cha mẹ đồng ý ghép máy | Đến 90 ngày sau khi gỡ máy | Không hiện cho ai |
| `revoked_at` | Máy đã gỡ thì từ chối mọi kết nối | Đến 90 ngày sau khi gỡ máy | Không hiện cho ai |

#### `device_tokens`

| Trường | Mục đích | Lưu | Ai xem được |
| --- | --- | --- | --- |
| `id` | Phân biệt các token | 90 ngày sau khi hết hạn | Không hiện cho ai |
| `device_id` | Token của máy nào | 90 ngày sau khi hết hạn | Không hiện cho ai |
| `kind` | Token truy cập hay token đổi mới | 90 ngày sau khi hết hạn | Không hiện cho ai |
| `token_hash` | Kiểm tra token, chỉ lưu bản băm | 90 ngày sau khi hết hạn | Không hiện cho ai |
| `expires_at` | Hạn 15 phút hoặc 30 ngày | 90 ngày sau khi hết hạn | Không hiện cho ai |
| `revoked_at` | Phát hiện token cũ bị dùng lại | 90 ngày sau khi hết hạn | Không hiện cho ai |

#### `pairing_codes`

| Trường | Mục đích | Lưu | Ai xem được |
| --- | --- | --- | --- |
| `code_hash` | Kiểm tra mã ghép, chỉ lưu bản băm | 10 phút, dọn trong 6 giờ | Không hiện cho ai |
| `child_id` | Ghép máy cho trẻ nào | 10 phút, dọn trong 6 giờ | Không hiện cho ai |
| `expires_at` | Mã chỉ dùng được 10 phút | 10 phút, dọn trong 6 giờ | Phụ huynh |
| `used_at` | Mã chỉ dùng được một lần | 10 phút, dọn trong 6 giờ | Không hiện cho ai |

#### `web_sessions`

Phiên đăng nhập của phụ huynh. Bấm **Đăng xuất** thì xóa ngay.

| Trường | Mục đích | Lưu | Ai xem được |
| --- | --- | --- | --- |
| `token_hash` | Nhận ra phiên đăng nhập, chỉ lưu bản băm | 12 giờ, dọn trong 6 giờ | Không hiện cho ai |
| `parent_id` | Phiên của ai | 12 giờ, dọn trong 6 giờ | Không hiện cho ai |
| `csrf_token` | Chống trang lạ gửi lệnh thay phụ huynh | 12 giờ, dọn trong 6 giờ | Không hiện cho ai |
| `created_at` | Đối chiếu với lần đăng nhập trong nhật ký | 12 giờ, dọn trong 6 giờ | Không hiện cho ai |
| `expires_at` | Tự đăng xuất sau 12 giờ | 12 giờ, dọn trong 6 giờ | Không hiện cho ai |

#### `child_view_tokens`

Vé vào trang của trẻ, chỉ xem được, không sửa được.

| Trường | Mục đích | Lưu | Ai xem được |
| --- | --- | --- | --- |
| `token_hash` | Kiểm tra vé, chỉ lưu bản băm | 30 phút, dọn trong 6 giờ | Không hiện cho ai |
| `child_id` | Mở đúng trang của trẻ | 30 phút, dọn trong 6 giờ | Không hiện cho ai |
| `kind` | Mã mở trang (60 giây) hay phiên xem (30 phút) | 30 phút, dọn trong 6 giờ | Không hiện cho ai |
| `expires_at` | Vé tự hết hạn | 30 phút, dọn trong 6 giờ | Không hiện cho ai |

## 4. Dữ liệu trên máy của trẻ

Nằm trong `C:\ProgramData\OpenGuardKids`, chỉ SYSTEM và Administrators mở được.

| Dữ liệu | Mục đích | Lưu | Ai xem được |
| --- | --- | --- | --- |
| Số giây đã dùng hôm nay, của cả máy và của từng nhóm ứng dụng | Tính hết giờ, kể cả khi mất mạng | Đếm lại từ đầu mỗi ngày | Trẻ, phụ huynh |
| Số lần bị chặn | Màn hình "Hôm nay em đã dùng gì" | Hôm nay và hôm qua | Trẻ |
| Sự kiện chờ gửi | Không mất số liệu khi mất mạng | Đến khi server nhận | Không hiện cho ai |
| Yêu cầu của trẻ và câu trả lời | Trẻ xem lại phản hồi | Chưa có hạn (xem mục 7) | Trẻ, phụ huynh |
| Luật đã ký và bản sao cho phần DNS | Vẫn áp dụng đúng luật khi mất mạng | Đến khi có luật mới | Trẻ (qua nhật ký), phụ huynh |
| Token của máy | Kết nối với server | Đến khi gỡ máy | Không hiện cho ai |
| Địa chỉ máy chủ DNS của mạng | Hỏi địa chỉ những trang được phép | Đến khi tìm thấy địa chỉ mới | Không hiện cho ai |
| 100 tên miền vừa bị chặn gần nhất và bộ chống lặp truy vấn 5 phút | Hiện thông báo lý do và gộp truy vấn trùng | Trong bộ nhớ, xóa ngay khi bấm xóa dữ liệu hoặc tắt máy | Không hiện cho ai qua mạng nội bộ (chỉ mở khi chạy riêng có `OGK_LOCAL_TOKEN`) |

## 5. Bảo vệ dữ liệu

- Mật khẩu băm Argon2id. Token, mã ghép và phiên chỉ lưu bản băm SHA-256.
- Phụ huynh có thể bật đăng nhập hai bước: cần thêm mã trên điện thoại ngoài mật khẩu.
- Lời nhắn của trẻ, của phụ huynh, tên việc có thưởng và khóa đăng nhập hai bước mã hóa AES-GCM, khóa cất bằng DPAPI hoặc biến môi trường.
- Server hỗ trợ TLS 1.2 trở lên. Luật gửi xuống máy của trẻ có chữ ký Ed25519.
- Mọi truy vấn lọc theo phụ huynh đang đăng nhập, đoán mã số của nhà khác cũng không xem được. Admin cũng bị lọc như vậy.

## 6. Quyền xem và xóa

| Muốn | Làm ở đâu |
| --- | --- |
| Xem dữ liệu của con | Trang chính → **Báo cáo** |
| Tải số liệu 7 ngày qua ra tệp CSV | Báo cáo → **Tải tệp CSV** |
| Xem ai đã đổi luật | Trang chính → **Nhật ký thay đổi** |
| Trẻ xem dữ liệu của mình | Biểu tượng OpenGuard → **Hôm nay em đã dùng gì** |
| Xóa toàn bộ dữ liệu của con | Báo cáo → **Xóa toàn bộ dữ liệu của con tôi** |
| Ngừng thu thập | Trang chính → **Gỡ** máy |
| Gỡ hẳn OpenGuard và xóa mọi dữ liệu trên máy của con | Chạy `uninstall.py` trên máy đó, nhập mật khẩu phụ huynh (README) |
| Xóa tài khoản và mọi dữ liệu của gia đình | Nhờ admin của server xóa ở trang `/admin` |

Nút xóa bỏ ngay mọi thứ trong `events`, `daily_usage`, `child_requests`, `chores`, `device_security_log` và `device_status`, rồi ra lệnh cho máy của con xóa bộ đệm. Sự kiện cũ gửi lên muộn cũng bị từ chối. Hồ sơ, luật, máy đã ghép và nhật ký thay đổi được giữ lại. Máy của con cũng giữ số giây đã dùng hôm nay để tính tiếp hạn mức, nên tổng thời gian của hôm nay sẽ hiện lại trên báo cáo.

Tệp CSV chứa đúng số liệu trên trang báo cáo, không có lời nhắn, email hay địa chỉ IP. Tệp nằm trên máy của phụ huynh nên nút xóa và hạn 90 ngày không áp dụng cho nó, phụ huynh tự xóa.

Xóa tài khoản thì bỏ ngay mọi thứ ở mục 3 của gia đình đó: tài khoản, phiên đăng nhập, hồ sơ các con, máy, luật, báo cáo, yêu cầu và nhật ký về các con. Chỉ còn nhật ký đăng nhập (giờ, IP), không còn gắn với tài khoản nào, và nhật ký của admin có ghi email (xem `audit_log`). Cả hai tự xóa sau 90 ngày.

## 7. Giới hạn hiện tại

- Phụ huynh chưa tự xóa được tài khoản của mình, phải nhờ admin.
- Xóa tài khoản chỉ xóa dữ liệu trên server. Máy của con ngừng kết nối nhưng vẫn giữ luật cũ và bộ đệm, đến khi được ghép lại hoặc gỡ ứng dụng.
- Máy của con đang tắt thì khi bật lại và có mạng mới xóa bộ đệm. Máy tắt quá 30 ngày thì token hết hạn, không nhận được lệnh xóa, nên yêu cầu cũ của trẻ còn nằm trên máy đó.
- Agent chưa tự xóa yêu cầu cũ của trẻ trên máy theo thời gian, chỉ xóa khi phụ huynh bấm nút xóa.
- Agent đã ghim chứng chỉ TLS, nhưng chỉ kết nối được khi Windows trên máy của con cũng tin chứng chỉ đó. Chưa có tệp `server_tls.pem` thì agent chỉ dùng HTTP với `127.0.0.1`, `localhost` và `10.0.2.2`, tức bản demo trong máy ảo.
- Danh sách tên miền vừa bị chặn và bộ đệm chống lặp truy vấn 5 phút trong bộ nhớ tiến trình dịch vụ `LocalSystem` có thể ghi nhận ngắn hạn tên miền khi phụ huynh dùng máy, nhưng **không** gửi lên server khi phiên của trẻ không hoạt động, bị chặn truy cập HTTP nếu không đặt `OGK_LOCAL_TOKEN`, và được xóa ngay khi phụ huynh bấm nút xóa dữ liệu hoặc khởi động lại máy.

Thêm, đổi hoặc bỏ cột trong `server/models.py` thì phải sửa mục 3. `tests/test_privacy_doc.py` sẽ báo lỗi nếu quên.
