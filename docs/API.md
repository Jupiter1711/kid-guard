# Hợp đồng API — OpenGuard Kids 

Tài liệu này là "hợp đồng" giữa server, agent và DNS proxy.
Nếu ai muốn đổi tên trường hay thêm trường thì **báo cả nhóm trước**, đổi xong ghi vào mục *Lịch sử thay đổi* cuối file.

- Mọi API mới nằm dưới tiền tố `/api/v1`.
- `GET /policy` cũ **giữ nguyên đến hết Sprint 1** để agent và DNS proxy hiện tại vẫn chạy (xem mục 6). Bỏ ở Sprint 2.
- Thời gian trao đổi qua mạng luôn là **UTC, ISO 8601** (`2026-12-09T03:00:00Z`). "Ngày" để tính quota là ngày theo giờ Việt Nam (`Asia/Ho_Chi_Minh`).
- Lỗi luôn trả dạng `{"error": "<mã>", "detail": "<giải thích>"}`. Dữ liệu gửi lên sai kiểu/thiếu trường → `422 invalid_request`.

---

## 1. Dữ liệu chính sách (policy)

Mỗi **trẻ** có một policy. Mọi thiết bị của trẻ đó dùng chung policy này.
Mỗi lần phụ huynh lưu, `version` tăng 1.

```json
{
  "child_id": 1,
  "version": 7,
  "issued_at": "2026-12-09T03:00:00Z",
  "time": {
    "quota_weekday_min": 90,
    "quota_weekend_min": 120,
    "schedule": [
      "000000000000000011111111111111111111111111000000",
      "000000000000000011111111111111111111111111000000",
      "000000000000000011111111111111111111111111000000",
      "000000000000000011111111111111111111111111000000",
      "000000000000000011111111111111111111111111000000",
      "000000000000000000111111111111111111111111110000",
      "000000000000000000111111111111111111111111110000"
    ],
    "warn_before_min": [10, 5, 1],
    "grace_sec": 60,
    "idle_limit_sec": 300
  },
  "apps": {
    "rules": [
      {"name": "game.exe", "sha256": "9f86d08...", "action": "block", "label": "Trò chơi X"}
    ]
  },
  "web": {
    "blocked_categories": ["social", "game", "adult"],
    "blocked_domains": ["example.com"],
    "allowed_domains": ["khanacademy.org"],
    "safesearch": true
  }
}
```

### 1.1. `time` (Minh)

| Trường | Kiểu | Ý nghĩa |
| --- | --- | --- |
| `quota_weekday_min` | int 0–1440 | Phút được dùng mỗi ngày thứ Hai–thứ Sáu |
| `quota_weekend_min` | int 0–1440 | Phút được dùng thứ Bảy, Chủ nhật |
| `schedule` | 7 chuỗi × 48 ký tự | Ma trận 7×48. Chuỗi 0 = **thứ Hai**, chuỗi 6 = Chủ nhật. Ký tự thứ `i` là khung `i*30` phút tính từ 00:00 (giờ VN). `1` = được dùng, `0` = khóa |
| `warn_before_min` | list[int] | Cảnh báo trước khi hết giờ |
| `grace_sec` | int | Thời gian ân hạn để lưu bài |
| `idle_limit_sec` | int | Không thao tác quá chừng này thì ngừng đếm |

Máy bị khóa khi **hết quota HOẶC** đang ở khung `0` của lịch.

### 1.2. `apps` (Minh)

| Trường | Kiểu | Ý nghĩa |
| --- | --- | --- |
| `name` | str, chữ thường | Tên tệp thực thi, ví dụ `notepad.exe` |
| `sha256` | str hex 64 ký tự, hoặc `null` | Băm của tệp thực thi. Có băm thì khớp băm là chặn dù đã đổi tên |
| `action` | `"block"` \| `"allow"` | Sprint 1 chỉ cần `block` |
| `label` | str | Tên hiển thị trong cửa sổ giải thích lý do |

### 1.3. `web` (Thịnh)

| Trường | Kiểu | Ý nghĩa |
| --- | --- | --- |
| `blocked_categories` | list | Mã nhóm bị chặn, lấy từ bảng 6 nhóm bên dưới |
| `blocked_domains` | list[str] | Chặn thêm, chặn cả tên miền con |
| `allowed_domains` | list[str] | Phụ huynh cho phép riêng, thắng `blocked_*` |
| `safesearch` | bool | Bật ép SafeSearch Google/YouTube/Bing |

**Thứ tự ưu tiên** khi DNS proxy quyết định một tên miền:
1. Whitelist an toàn NT6 (trường học, 111, cứu hộ) — **cố định trong agent**, không đến từ server, luôn cho qua.
2. `allowed_domains` → cho qua.
3. `blocked_domains` → chặn.
4. Nhóm của tên miền (tra bảng phân loại) nằm trong `blocked_categories` → chặn.
5. Còn lại → cho qua (nhóm `unknown` không chặn, trừ khi phụ huynh chọn chặn).

**Bảng phân loại** (Thịnh) là tệp `agent/categories.csv` đi kèm agent, cột `domain,category,source`. Server **không** gửi cả bảng, chỉ gửi tên nhóm bị chặn. Mã nhóm cố định:

| Mã | Nhóm | Mặc định cho trẻ 6–11 tuổi |
| --- | --- | --- |
| `education` | Giáo dục | cho phép |
| `entertainment` | Giải trí | cho phép |
| `social` | Mạng xã hội | chặn |
| `game` | Trò chơi | chặn |
| `adult` | Không phù hợp lứa tuổi | chặn |
| `unknown` | Chưa phân loại | cho phép |

---

## 2. Chữ ký policy (Ed25519)

Server ký, agent kiểm. Agent **từ chối** policy khi chữ ký sai, sai `child_id`, hoặc `version` nhỏ hơn bản đang có.

Agent nhận policy dưới dạng "đóng gói":

```json
{
  "policy": { "...": "đúng như mục 1" },
  "sig": "base64 của chữ ký 64 byte",
  "kid": "k1"
}
```

**Cách tạo chuỗi để ký (cả hai bên phải làm y hệt):**

```python
payload = json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

- Server: `sig = private_key.sign(payload)` (thư viện `cryptography`).
- Agent: `public_key.verify(sig, payload)`. Khóa công khai được **cài sẵn** vào agent (tệp `agent/server_pub.pem`) chứ không tải qua mạng.
- `kid` để sau này đổi khóa. Sprint 1 chỉ có `k1`.
- **Bộ mẫu kiểm thử** cho agent: [`docs/policy_signing_vectors.json`](policy_signing_vectors.json). Gồm khóa công khai (khóa giả, chỉ để test), chuỗi chuẩn hóa mẫu và 5 trường hợp agent phải xử lý đúng:

| Trường hợp | Agent phải |
| --- | --- |
| `valid` | Nhận |
| `tampered_quota` (sửa quota sau khi ký) | Từ chối: sai chữ ký |
| `signed_by_other_key` | Từ chối: sai chữ ký |
| `other_child` (chữ ký đúng nhưng của trẻ khác) | Từ chối: sai `child_id` |
| `older_version` (chữ ký đúng nhưng version cũ hơn bản đang giữ) | Từ chối: version cũ |

  Cùng `version` với bản đang giữ thì bỏ qua, không cần áp lại.

**Quản lý khóa (phía server):**
- `python -m server.signing init` tạo khóa bí mật ở `server/data/signing_key.pem` (nằm trong `.gitignore`, không commit) và xuất khóa công khai ra `agent/server_pub.pem` (được commit cùng agent).
- Đổi chỗ để khóa bằng biến môi trường `OGK_SIGNING_KEY_FILE`.
- Server chưa có khóa thì `GET /api/v1/policy` trả `503 signing_key_missing`.
- Khóa công khai trong repo là của **máy chạy server demo (laptop Thắng)**. Ai tự chạy server ở máy mình thì lệnh `init` sẽ ghi đè `agent/server_pub.pem`: đừng commit thay đổi đó.

---

## 2b. Đăng nhập phụ huynh (F5)

Các API ghi "cần đăng nhập" dùng **cookie phiên** do trang web đặt khi phụ huynh đăng nhập. Agent không dùng cookie (agent dùng Bearer token, mục 3).

| Đường dẫn | Việc |
| --- | --- |
| `GET/POST /login` | Trang đăng nhập (email + mật khẩu) |
| `GET/POST /register` | Tạo tài khoản, mật khẩu ≥ 10 ký tự |
| `POST /logout` | Đăng xuất: **xóa phiên phía server** rồi xóa cookie |
| `GET /api/v1/me` | `{"parent_id", "email", "csrf_token"}` của phụ huynh đang đăng nhập |

- Cookie `ogk_session`: `HttpOnly`, `SameSite=Lax`, hạn 12 giờ, có `Secure` khi chạy HTTPS (Sprint 2 bật TLS). Server chỉ lưu bản băm của cookie.
- Mật khẩu băm **Argon2id**. Sai 5 lần liên tiếp → tài khoản khóa 15 phút (`423`). Mỗi IP tối đa 20 lần đăng nhập / 15 phút (`429`).
- **CSRF:** mọi request ghi (`POST/PUT/PATCH/DELETE`) của phụ huynh phải gửi header `X-CSRF-Token` = `csrf_token` lấy từ `GET /api/v1/me`. Thiếu hoặc sai → `403 csrf_failed`. Form trên dashboard gửi sẵn trường ẩn `csrf_token`.
- Chưa đăng nhập hoặc phiên hết hạn → `401 not_authenticated` (API) hoặc chuyển về `/login` (trang web).

## 3. Ghép đôi thiết bị (enrollment)

### 3.1. `POST /api/v1/pairing-codes` — phụ huynh tạo mã (cần đăng nhập)

Gửi: `{"child_id": 1}`
Trả `201`: `{"code": "K7M2Q9XA", "expires_at": "2026-12-09T03:10:00Z"}`

- 8 ký tự từ bảng `ABCDEFGHJKLMNPQRSTUVWXYZ23456789` (bỏ 0/O, 1/I cho dễ đọc), hạn 10 phút, dùng 1 lần.

### 3.2. `POST /api/v1/enroll` — agent gửi mã

Gửi:
```json
{"code": "K7M2Q9XA", "device_name": "PC-cua-Be", "fingerprint": "sha256 của MachineGuid"}
```
Trả `201`:
```json
{
  "device_id": "dev_3f9a...",
  "child_id": 1,
  "access_token": "...",
  "access_expires_in": 900,
  "refresh_token": "...",
  "heartbeat_sec": 60
}
```
Lỗi: `400 invalid_code` (sai, hết hạn hoặc đã dùng), `429 rate_limited` (quá 10 lần / 10 phút / IP).

- `fingerprint` dài 16–128 ký tự. Server chỉ lưu bản băm.
- Cùng một máy (cùng `fingerprint`) ghép lại cho cùng một trẻ thì bản ghi thiết bị cũ bị gỡ, máy nhận `device_id` mới.

### 3.3. `POST /api/v1/token/refresh`

Gửi: `{"device_id": "dev_...", "refresh_token": "..."}`
Trả `200`: cùng dạng với `/enroll`, cặp token **mới**. Mọi token cũ của máy hết hiệu lực ngay.
Lỗi:
- `401 revoked`: thiết bị đã bị gỡ → agent về trạng thái "chưa ghép", **vẫn giữ policy cũ để chặn**.
- `401 invalid_token`: refresh token sai, hoặc **dùng lại refresh token cũ**. Trường hợp dùng lại, server coi như token bị đánh cắp và hủy mọi token của máy → agent phải ghép lại.
- `401 token_expired`: refresh token quá 30 ngày → ghép lại.

| Token | Hạn |
| --- | --- |
| Mã ghép | 10 phút, dùng 1 lần |
| Access token | 15 phút |
| Refresh token | 30 ngày, đổi mới mỗi lần refresh |

Mọi API của thiết bị gửi header `Authorization: Bearer <access_token>`.
Access token hết hạn → `401 token_expired` → agent gọi refresh rồi thử lại 1 lần.

### 3.4. `DELETE /api/v1/devices/{device_id}` — phụ huynh gỡ thiết bị (cần đăng nhập)

Trả `204`. Mọi token của máy bị thu hồi ngay; lần gọi kế tiếp của agent nhận `401 revoked`.
Lỗi: `404 not_found` khi thiết bị không thuộc phụ huynh đang đăng nhập (chống IDOR) hoặc đã gỡ.


---

## 4. Heartbeat 60 giây

### `POST /api/v1/heartbeat` (Bearer)

Gửi:
```json
{
  "policy_version": 6,
  "used_sec_today": 2710,
  "state": "active",
  "agent_time": "2026-12-09T03:00:05Z",
  "acked_commands": ["cmd_12"]
}
```
| Trường | Kiểu | Ý nghĩa |
| --- | --- | --- |
| `policy_version` | int ≥ 0 | Version policy agent đang áp (0 = chưa có) |
| `used_sec_today` | int 0–86400 | Số giây đã dùng hôm nay theo bộ đếm của agent |
| `state` | `active \| idle \| locked` | Trạng thái máy lúc gửi |
| `agent_time` | ISO 8601 | Giờ trên máy trẻ. Server lưu độ lệch so với giờ server để phát hiện chỉnh đồng hồ |
| `acked_commands` | list[str], tối đa 100 | `id` các lệnh đã làm xong. `id` sai hoặc của máy khác thì server bỏ qua |

Trả `200`:
```json
{
  "server_time": "2026-12-09T03:00:04Z",
  "policy_version": 7,
  "commands": [
    {"id": "cmd_13", "type": "add_minutes", "value": 15, "created_at": "2026-12-09T02:59:50Z"}
  ],
  "next_heartbeat_sec": 60
}
```

- `server_time`: agent dùng để chống chỉnh đồng hồ (D3, Minh làm ở Sprint 2).
- `policy_version` khác bản agent đang có → agent gọi `GET /api/v1/policy`.
- `commands[].type` ∈ `lock_now | unlock | add_minutes`. Agent làm xong thì gửi `id` trong `acked_commands` ở lần heartbeat sau. Server gửi lại lệnh chưa được xác nhận.
- Agent có thể nhận lại một lệnh đã làm (nếu heartbeat chứa ack bị mất), nên agent phải **nhớ `id` đã làm** để không cộng giờ hai lần.
- Lệnh quá **24 giờ** chưa được xác nhận thì server không gửi nữa (tránh "khóa ngay" của hôm qua).
- Không có policy nào cho trẻ thì `policy_version` = 0.
- Lỗi: `401 invalid_token | token_expired | revoked` (như mục 3), `422 invalid_request`.
- Sprint 2 có thêm WebSocket cho lệnh khẩn dưới 5 giây; heartbeat vẫn là đường dự phòng.

### `POST /api/v1/devices/{device_id}/commands` — phụ huynh gửi lệnh (cần đăng nhập)

Gửi: `{"type": "add_minutes", "value": 15}` hoặc `{"type": "lock_now"}` / `{"type": "unlock"}`.
Trả `201`: `{"id": "cmd_13", "type": "add_minutes", "value": 15}`.

- Chỉ `add_minutes` có `value` (1–240 phút); hai lệnh còn lại không gửi `value`.
- Lỗi: `404 not_found` (máy không thuộc phụ huynh hoặc đã gỡ), `422 invalid_request`.
- Lệnh được ghi audit log. Sprint 2 sẽ đẩy thêm qua WebSocket; endpoint này giữ nguyên.

### `GET /api/v1/policy` (Bearer)

Trả `200`: phần "đóng gói" đã ký ở mục 2, của trẻ gắn với thiết bị đang gọi.

Lỗi: `401 invalid_token | token_expired | revoked` (như mục 3), `404 not_found` (trẻ chưa có policy), `503 signing_key_missing`.

---

## 5. Vai trò của mỗi người trong hợp đồng này

| Người | Việc |
| --- | --- |
| Thắng | Làm server đúng hợp đồng; gửi bộ mẫu chữ ký; cập nhật file này khi có đổi |
| Minh | Đọc `time`, `apps`; Sprint 2: ghép đôi, heartbeat, kiểm chữ ký |
| Thịnh | Đọc `web`, dùng đúng 6 mã nhóm; Sprint 2: nhận luật qua heartbeat |

## 6. Đường dẫn cũ, bỏ ở G2

Agent (`agent/agent.py`) và DNS proxy (`agent/dns_proxy.py`) trong bộ khung đang dùng các đường dẫn này. Không có đăng nhập, không có chữ ký.

| Đường dẫn | Việc |
| --- | --- |
| `GET /policy` | Trả `{"version", "quota_minutes", "blocked_domains"}`. Agent hỏi mỗi 10 giây |
| `GET /` | Trang dashboard tối thiểu |
| `POST /` | Form dashboard gửi `quota_minutes`, `blocked_domains` (mỗi dòng một miền); server tăng `version` |

Khi agent và DNS proxy đã chuyển sang heartbeat + `GET /api/v1/policy` (Sprint 2) thì xóa mục này và các đường dẫn trên.

## Lịch sử thay đổi

- 02/12 — bản bộ khung: chỉ có `GET /policy`, `GET /`, `POST /` (Thắng).
- 05/12 — thêm policy theo trẻ, chữ ký Ed25519, ghép đôi, heartbeat dưới `/api/v1` (Thắng).
- 06/12 — ghép đôi chạy thật: thêm `DELETE /api/v1/devices/{id}`, hạn refresh 30 ngày, giới hạn tần suất, lỗi `422 invalid_request` (Thắng).
- 06/12 — chữ ký policy chạy thật: `GET /api/v1/policy`, bộ mẫu `docs/policy_signing_vectors.json`, lệnh `python -m server.signing init` (Thắng).
- 07/12 — heartbeat chạy thật: ràng buộc trường, lệnh hết hạn sau 24 giờ, thêm `POST /api/v1/devices/{id}/commands` (Thắng).
- 07/12 — đăng nhập phụ huynh F5 (mục 2b): bỏ chế độ tạm `OGK_DEV_PARENT_EMAIL`, thêm cookie phiên, CSRF, `GET /api/v1/me` (Thắng).
