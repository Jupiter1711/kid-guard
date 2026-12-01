# API contract v0 (walking skeleton)

Bản tối thiểu để agent và server nói chuyện được với nhau. Các bản sau sẽ thêm đăng nhập, ghép đôi thiết bị, chữ ký policy và heartbeat 60 giây theo đúng đề.

## GET /policy

Agent gọi để lấy luật hiện tại.

Phản hồi `200 OK`:

```json
{
  "version": 3,
  "quota_minutes": 2,
  "blocked_domains": ["example.com"]
}
```

| Trường | Kiểu | Ý nghĩa |
| --- | --- | --- |
| `version` | int | Tăng 1 mỗi lần phụ huynh lưu luật. Agent thấy số này đổi thì áp luật mới |
| `quota_minutes` | int (1–1440) | Số phút con được dùng máy mỗi ngày |
| `blocked_domains` | list[str] | Tên miền bị chặn, chữ thường, chặn luôn cả tên miền con |

## GET /

Trang dashboard cho phụ huynh.

## POST /

Form của dashboard gửi lên, dạng `application/x-www-form-urlencoded`:

| Trường | Ý nghĩa |
| --- | --- |
| `quota_minutes` | Số phút mỗi ngày (1–1440) |
| `blocked_domains` | Danh sách tên miền, mỗi dòng một tên miền |

Lưu xong server tăng `version` và chuyển về trang `/`.

## Chưa có trong v0

- Đăng nhập phụ huynh, phiên làm việc, CSRF
- Ghép đôi thiết bị, token
- Ký policy, kiểm tra toàn vẹn
- Heartbeat gửi trạng thái từ agent lên, lệnh khẩn qua WebSocket
- Nhiều trẻ, nhiều thiết bị
