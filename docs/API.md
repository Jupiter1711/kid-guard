# Hợp đồng API — OpenGuard Kids 

Tài liệu này là "hợp đồng" giữa server, agent và DNS proxy.
Nếu ai muốn đổi tên trường hay thêm trường thì **báo cả nhóm trước**, đổi xong ghi vào mục *Lịch sử thay đổi* cuối file.

- Mọi API mới nằm dưới tiền tố `/api/v1`.
- `GET /policy` cũ chỉ còn dùng cho máy **chưa ghép** (xem mục 6). Máy đã ghép chỉ nhận luật có chữ ký.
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
| `idle_limit_sec` | int | Ngưỡng dương: dừng đếm khi idle đạt ngưỡng. Giá trị 0: đếm suốt thời gian phiên mở khóa. Mặc định 300 giây |

Máy bị khóa khi **hết quota HOẶC** đang ở khung `0` của lịch.

### 1.2. `apps` (Minh)

| Trường | Kiểu | Ý nghĩa |
| --- | --- | --- |
| `name` | str, chữ thường | Tên tệp thực thi, ví dụ `notepad.exe` |
| `sha256` | str hex 64 ký tự, hoặc `null` | Băm của tệp thực thi. Luật chặn khớp tên hoặc mã băm. Luật cho phép bắt buộc có SHA-256 và chỉ khớp theo mã băm. Agent bỏ qua ngoại lệ thiếu mã |
| `action` | `"block"` \| `"allow"` | `allow` ưu tiên hơn `block` bất kể thứ tự. Không khớp luật nào thì cho chạy |
| `label` | str | Tên hiển thị trong cửa sổ giải thích lý do |

Bảng trên là từng dòng của `apps.rules`. Hạn mức theo nhóm nằm ở `apps.groups`, chỉ có mặt khi phụ huynh đã tạo nhóm:

```json
"groups": [
  {"name": "Học tập", "minutes": null, "apps": ["winword.exe"]},
  {"name": "Trò chơi", "minutes": 45, "apps": ["game.exe", "roblox.exe"]}
]
```

| Trường | Kiểu | Ý nghĩa |
| --- | --- | --- |
| `name` | str | Tên nhóm, không trùng nhau |
| `minutes` | int 1–1440, hoặc `null` | Số phút mỗi ngày của nhóm. `null` là không giới hạn riêng |
| `apps` | list[str], chữ thường | Tên tệp thực thi. Mỗi tệp chỉ nằm trong một nhóm |

- Mỗi nhóm có một bộ đếm riêng, về 0 khi sang ngày mới. Bộ đếm chạy khi có ít nhất một ứng dụng của nhóm đang mở (kể cả thu nhỏ) và trẻ đang dùng máy.
- Hết phút thì agent chỉ đóng ứng dụng của nhóm đó và gửi `blocked_app`. Máy không khóa, nhóm khác không bị ảnh hưởng. Luật `allow` không vượt được hạn mức nhóm.
- Hạn mức cả ngày và lịch ở 1.1 vẫn áp dụng cho mọi nhóm, kể cả nhóm không giới hạn. `add_minutes` chỉ cộng vào hạn mức cả ngày.
- Agent nhận nhóm theo tên tệp, nên đổi tên tệp thì thoát khỏi hạn mức nhóm nhưng vẫn tính vào hạn mức cả ngày.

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
3. `blocked_domains` → chặn. Các máy chủ DoH công khai ghi sẵn trong `agent/dns_proxy.py` cũng bị chặn ở bước này.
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
| `GET/POST /login/code` | Bước nhập mã 6 số, chỉ khi tài khoản bật đăng nhập hai bước |
| `GET /account/two-factor` | Trang bật và tắt đăng nhập hai bước |
| `GET/POST /register` | Tạo tài khoản, mật khẩu ≥ 10 ký tự |
| `POST /logout` | Đăng xuất: **xóa phiên phía server** rồi xóa cookie |
| `GET /api/v1/me` | `{"parent_id", "email", "csrf_token"}` của phụ huynh đang đăng nhập |

- Cookie `ogk_session`: `HttpOnly`, `SameSite=Lax`, hạn 12 giờ, có `Secure` khi chạy HTTPS (Sprint 2 bật TLS). Server chỉ lưu bản băm của cookie.
- Mật khẩu băm **Argon2id**. Sai 5 lần liên tiếp → tài khoản khóa 15 phút (`423`). Mỗi IP tối đa 20 lần đăng nhập / 15 phút (`429`).
- **Đăng nhập hai bước** (TOTP, RFC 6238, phụ huynh tự chọn bật): đúng mật khẩu thì chưa có `ogk_session`, chỉ có cookie `ogk_login` hạn 5 phút để vào `/login/code`. Mã đổi mỗi 30 giây, nhận lệch một mã trước hoặc sau, mỗi mã dùng một lần. Mã sai cộng chung bộ đếm 5 lần với mật khẩu sai.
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

### 3.5. `POST /api/v1/uninstall` — gỡ cài đặt bằng mật khẩu phụ huynh (F4)

`agent/uninstall.py` gọi khi phụ huynh gỡ OpenGuard ngay trên máy của trẻ. Không cần Bearer token, nên máy đã mất token vẫn gỡ được.

Gửi:
```json
{"email": "me@example.com", "password": "...", "code": "", "fingerprint": "sha256 của MachineGuid"}
```
Trả `200`: `{"approved": true}`. Lúc đó server đã ghi sự kiện `uninstalled`, ghi nhật ký và thu hồi máy. Agent chỉ được gỡ khi nhận đúng phản hồi này.

- Sai mật khẩu tính chung bộ đếm với trang đăng nhập: 5 lần thì khóa 15 phút.
- `code` là mã 6 số, chỉ cần khi tài khoản bật đăng nhập hai bước. Thiếu mã thì server trả `code_required`, agent hỏi thêm rồi gửi lại.
- Gọi lại sau khi đã gỡ thì vẫn trả `200` nhưng không ghi thêm sự kiện.
- Lỗi: `401 invalid_credentials | code_required | invalid_code`, `404 not_found` (tài khoản không quản lý máy này), `423 locked`, `429 rate_limited` (quá 20 lần / 15 phút / IP), `422 invalid_request`.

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
- `commands[].type` ∈ `lock_now | unlock | add_minutes | suspend | resume | wipe_data` (`wipe_data`: xem 4b, `suspend`: xem dưới). Agent làm xong thì gửi `id` trong `acked_commands` ở lần heartbeat sau. Server gửi lại lệnh chưa được xác nhận.
- Agent có thể nhận lại một lệnh đã làm (nếu heartbeat chứa ack bị mất), nên agent phải **nhớ `id` đã làm** để không cộng giờ hai lần.
- Lệnh quá **24 giờ** chưa được xác nhận thì server không gửi nữa (tránh "khóa ngay" của hôm qua). Riêng `wipe_data` không hết hạn, server gửi lại cho tới khi agent xác nhận.
- `suspend` là tạm nghỉ của phụ huynh: `value` phút tính từ `created_at` (không phải từ lúc máy nhận). Trong lúc đó agent không khóa, không tính giờ, không chặn ứng dụng và trang web, chỉ còn chặn DoH để hết tạm nghỉ thì bộ lọc vẫn chạy. Nhật ký hoạt động vẫn ghi. `resume` hoặc `lock_now` kết thúc sớm.
- Không có policy nào cho trẻ thì `policy_version` = 0.
- Lỗi: `401 invalid_token | token_expired | revoked` (như mục 3), `422 invalid_request`.
- Sprint 2 có thêm WebSocket cho lệnh khẩn dưới 5 giây (mục 4d); heartbeat vẫn là đường dự phòng.

### `POST /api/v1/devices/{device_id}/commands` — phụ huynh gửi lệnh (cần đăng nhập)

Gửi: `{"type": "add_minutes", "value": 15}` hoặc `{"type": "lock_now"}` / `{"type": "unlock"}` / `{"type": "suspend"}` / `{"type": "resume"}`.
Trả `201`: `{"id": "cmd_13", "type": "add_minutes", "value": 15}`.

- Chỉ `add_minutes` có `value` (1–240 phút), các lệnh còn lại không gửi `value`. `suspend` luôn dài 120 phút do server đặt.
- Lỗi: `404 not_found` (máy không thuộc phụ huynh hoặc đã gỡ), `422 invalid_request`.
- Lệnh được ghi audit log. Sprint 2 sẽ đẩy thêm qua WebSocket; endpoint này giữ nguyên.

### `GET /api/v1/policy` (Bearer)

Trả `200`: phần "đóng gói" đã ký ở mục 2, của trẻ gắn với thiết bị đang gọi.

Lỗi: `401 invalid_token | token_expired | revoked` (như mục 3), `404 not_found` (trẻ chưa có policy), `503 signing_key_missing`.

---

> **Từ mục 4b trở đi: server và agent trên `main` đã chạy, trừ những việc ở mục 4g.**
> Làm xong việc nào thì xóa dòng đó ở mục 4g.

## 4b. Sự kiện theo lô (F3, D8)

### `POST /api/v1/events/batch` (Bearer)

Agent lưu sự kiện vào hàng đợi cục bộ, có mạng thì gửi tối đa **100** sự kiện mỗi lô, cũ trước mới sau.

Gửi:
```json
{
  "events": [
    {
      "event_id": "6f1c2a50-3b1e-4c55-9a0e-0d6f6a1b7c01",
      "type": "app_stop",
      "ts": "2026-12-28T12:30:00Z",
      "subject": "game.exe",
      "duration_sec": 1260,
      "policy_version": 7
    },
    {
      "event_id": "0b7e9d1c-52f4-4a6b-8f43-2f6c1d9e8a02",
      "type": "clock_changed",
      "ts": "2026-12-28T12:31:00Z",
      "value": -10800
    }
  ]
}
```

| Trường | Kiểu | Ý nghĩa |
| --- | --- | --- |
| `event_id` | UUID | Khóa chống trùng, agent tạo một lần và giữ nguyên khi gửi lại |
| `type` | str | Một trong các loại ở hai bảng dưới |
| `ts` | ISO 8601 | Lúc xảy ra, tính theo **giờ tin cậy** (giờ server + đồng hồ đơn điệu), không lấy giờ Windows vì trẻ có thể chỉnh |
| `subject` | str ≤ 253 hoặc `null` | Tên tệp thực thi chữ thường (`game.exe`) hoặc tên miền cấp hai (`example.com`). Không có đường dẫn, URL hay tiêu đề cửa sổ (NT2). Lỡ gửi tên miền con thì server tự rút về cấp hai |
| `duration_sec` | int 0–86400 hoặc `null` | Chỉ `app_stop` có |
| `policy_version` | int ≥ 0 hoặc `null` | Version luật đang áp lúc đó. Server đổi sang `policy_id` |
| `value` | int hoặc `null` | Chỉ dùng cho sự kiện an ninh |

Trường lạ bị bỏ, không lưu. Agent **không gửi** `device_id` và `child_id`. Server lấy từ token nên máy này không ghi được sự kiện cho máy khác.

**Sự kiện hoạt động** → bảng `events`, đúng 7 trường của đề (`ts, device_id, child_id, type, subject, duration_sec, policy_id`):

| `type` | Ai ghi | `subject` | Ghi khi nào |
| --- | --- | --- | --- |
| `app_start` | Agent | tên tệp | Ứng dụng có cửa sổ được mở trong phiên của trẻ |
| `app_stop` | Agent | tên tệp | Ứng dụng đóng, phiên bị khóa, hoặc sang ngày mới. `duration_sec` = thời gian dùng thật, không tính lúc idle |
| `domain_query` | Agent (DNS) | tên miền cấp hai | Trong phiên của trẻ, tối đa 1 sự kiện / tên miền / 5 phút |
| `blocked_app` | Agent | tên tệp | Mỗi lần chặn |
| `blocked_domain` | Agent (DNS) | tên miền cấp hai | Trong phiên của trẻ, tối đa 1 sự kiện / tên miền / 60 giây |
| `quota_warning` | Agent | `null` | Mỗi mốc trong `warn_before_min` |
| `locked` | Agent | `null` | Phiên bị khóa vì hết quota, ngoài lịch hoặc `lock_now` |
| `unlock_request` | **Server** | ứng dụng hoặc miền trẻ báo chặn nhầm, hoặc `null` | Nhận một yêu cầu mới của trẻ |
| `override_granted` | **Server** | `null` | Phụ huynh duyệt thêm giờ, hoặc tự gửi `add_minutes` / `unlock` / `suspend` |

Hai loại cuối do server tự ghi để không bị đếm hai lần. Agent gửi lên thì bị từ chối (`bad_type`).

**Sự kiện an ninh** → bảng `device_security_log`, tách khỏi `events` để giữ đúng lược đồ của đề:

| `type` | `value` | Ghi khi nào |
| --- | --- | --- |
| `clock_changed` | Số giây giờ Windows lệch so với giờ tin cậy (âm = bị lùi) | Lệch quá 120 giây |
| `tray_failure` | `null` | Tray hỏng 3 lần trong 120 giây (D7) |
| `uninstalled` | `null` | Gỡ cài đặt hợp pháp bằng mật khẩu phụ huynh. **Server** tự ghi (mục 3.5) |

Trả `200`:
```json
{
  "accepted_ids": [
    "6f1c2a50-3b1e-4c55-9a0e-0d6f6a1b7c01",
    "0b7e9d1c-52f4-4a6b-8f43-2f6c1d9e8a02"
  ],
  "rejected": []
}
```
Mỗi phần tử của `rejected` có dạng `{"event_id": "...", "reason": "bad_ts"}`.

- **Chống trùng:** cặp (`device_id`, `event_id`) đã nhận thì server bỏ qua, nhưng **vẫn trả id trong `accepted_ids`**. Nhờ vậy khi phản hồi bị mất, agent gửi lại cũng không đếm hai lần. `event_id` lưu ở bảng riêng `event_receipts`, không nằm trong 7 trường.
- **Một sự kiện sai không làm hỏng cả lô.** `reason` ∈ `bad_type | bad_subject | bad_ts | bad_duration | bad_value | too_old | wiped`. `bad_ts`: sai định dạng, thiếu múi giờ hoặc ở tương lai quá 5 phút. `too_old`: quá 90 ngày. `wiped`: xảy ra trước lúc phụ huynh bấm xóa dữ liệu.
- Agent xóa khỏi hàng đợi **cả** id trong `accepted_ids` **lẫn** `rejected`. Id không có trong cả hai thì giữ lại để gửi sau.
- Lỗi cả lô (agent giữ nguyên hàng đợi): `401` (như mục 3), `422 invalid_request` (quá 100 sự kiện, hoặc `event_id` thiếu / không phải UUID), `429 rate_limited` (quá 120 lần / 10 phút / thiết bị).
- Server xóa mọi dữ liệu hoạt động sau 90 ngày, tác vụ chạy lúc khởi động và mỗi 6 giờ.
- **Nút "Xóa toàn bộ dữ liệu của con tôi"**: server xóa sự kiện, log an ninh, thời gian dùng, trạng thái máy và yêu cầu của trẻ, rồi gửi lệnh `wipe_data` tới mọi máy của trẻ. Agent xóa hàng đợi sự kiện, yêu cầu và thống kê cục bộ rồi mới ack. Luật, bộ đếm quota hôm nay và `id` lệnh đã làm thì giữ.
- Tổng thời gian mỗi ngày trên báo cáo lấy từ `used_sec_today` của heartbeat, không cộng từ `app_stop`.

---

## 4c. Yêu cầu của trẻ (NT3)

### `POST /api/v1/child-requests/sync` (Bearer)

Một đường dẫn cho cả hai việc: gửi yêu cầu mới và hỏi kết quả yêu cầu cũ. Agent gửi **mọi yêu cầu còn chờ**, tối đa 20.

Gửi:
```json
{
  "requests": [
    {
      "id": "c4b0a6b2-7f6d-4c0e-9f57-5a1e0c3d2b03",
      "kind": "extra_time",
      "minutes": 15,
      "subject": null,
      "reason": "Em làm nốt bài tập"
    }
  ]
}
```

| Trường | Kiểu | Ý nghĩa |
| --- | --- | --- |
| `id` | UUID | Agent tạo, giữ nguyên khi gửi lại |
| `kind` | `extra_time \| false_block` | Xin thêm giờ / báo chặn nhầm |
| `minutes` | int 1–240 hoặc `null` | Bắt buộc với `extra_time`, phải là `null` với `false_block` |
| `subject` | str hoặc `null` | Tên ứng dụng hoặc tên miền cấp hai bị chặn. Không bắt buộc, chỉ dùng cho `false_block`. Gửi cả URL thì server bỏ, lưu `null` |
| `reason` | str 1–300 ký tự | Lời của trẻ |

Trả `200`, mỗi yêu cầu trong lô có đúng một phản hồi:
```json
{
  "responses": [
    {
      "id": "c4b0a6b2-7f6d-4c0e-9f57-5a1e0c3d2b03",
      "state": "approved",
      "message": "Bố mẹ cho em thêm 15 phút."
    }
  ]
}
```

- `state` ∈ `pending | approved | rejected`. `message` ≤ 300 ký tự, đang chờ thì là chuỗi rỗng.
- Lần đầu thấy một `id`, server tạo yêu cầu và ghi sự kiện `unlock_request` (`subject` lấy từ yêu cầu). Gửi lại cùng `id` thì chỉ trả trạng thái, **không** sửa nội dung cũ.
- **Hết ngày:** `extra_time` chưa được trả lời khi sang ngày mới (giờ VN) thì server chuyển thành `rejected`, kèm lời nhắn mời em gửi lại. Nhờ vậy yêu cầu nào cũng có phản hồi và hàng đợi 20 chỗ không bị kẹt.
- `reason` và `message` là chữ tự do nên mã hóa AES-GCM khi lưu (F5), xóa sau 90 ngày và phải có trong PRIVACY.md.
- Lỗi: `401` (như mục 3), `422 invalid_request`, `429 rate_limited` (quá 120 lần / 10 phút / thiết bị).

### `GET /api/v1/child-requests?state=pending` — phụ huynh xem (cần đăng nhập)

Trả `200`: `{"requests": [...], "next_before": "req_12"}`, mới nhất trước, tối đa 50. Còn trang sau thì gọi tiếp với `&before=req_12`; hết thì `next_before` là `null`. Mỗi phần tử:
```json
{
  "request_id": "req_31",
  "child_id": 1,
  "device_id": "dev_3f9a...",
  "kind": "extra_time",
  "minutes": 15,
  "granted_minutes": null,
  "subject": null,
  "reason": "Em làm nốt bài tập",
  "state": "pending",
  "message": "",
  "created_at": "2026-12-28T12:35:00Z",
  "decided_at": null
}
```
Chỉ trả yêu cầu của con mình, lọc ngay trong câu truy vấn (chống IDOR). Bỏ `state` thì lấy tất cả.

### `POST /api/v1/child-requests/{request_id}/decision` — phụ huynh trả lời (cần đăng nhập)

Gửi: `{"decision": "approve", "minutes": 10, "message": "Xong bài rồi nghỉ nhé"}` hoặc `{"decision": "reject", "message": "Mai chơi tiếp con nhé"}`.
Trả `200`: `{"request_id": "req_31", "state": "approved"}`.

- `minutes` (1–240) chỉ dùng khi duyệt `extra_time`; bỏ trống thì lấy số phút trẻ xin. `message` không bắt buộc, bỏ trống thì server điền câu mặc định.
- Duyệt `extra_time`: trong **cùng một giao dịch**, server đổi trạng thái, tạo lệnh `add_minutes` cho máy đã gửi yêu cầu, ghi `override_granted` và audit log. Giờ được cộng nhờ **lệnh**; `approved` chỉ để hiển thị, agent không tự cộng.
- Duyệt `false_block`: server **không** tự sửa luật. Dashboard mở trang cấu hình để phụ huynh sửa rồi mới bấm duyệt, nên mọi thay đổi luật vẫn đi qua một chỗ có version và audit.
- Lỗi: `404 not_found` (không phải của con mình), `409 already_decided`, `422 invalid_request`.

---

## 4d. WebSocket lệnh khẩn (dưới 5 giây)

### `WS /api/v1/ws` (Bearer)

Agent mở kết nối sau khi ghép đôi và giữ suốt. Token gửi trong header `Authorization: Bearer <access_token>` lúc bắt tay, **không** để trên URL vì URL bị ghi vào log.

Server chỉ gửi một loại tin, **cùng dạng với phản hồi heartbeat** (bỏ `next_heartbeat_sec`), nên agent dùng lại đúng hàm xử lý heartbeat:
```json
{
  "server_time": "2026-12-28T12:40:00Z",
  "policy_version": 7,
  "commands": [
    {"id": "cmd_14", "type": "lock_now", "value": null, "created_at": "2026-12-28T12:40:00Z"}
  ]
}
```

- **Server gửi khi:** vừa kết nối (các lệnh còn chờ), phụ huynh gửi lệnh hoặc duyệt thêm giờ, phụ huynh lưu luật mới (`commands` rỗng, `policy_version` tăng).
- **Agent nhận tin thì:** làm các lệnh có `id` chưa làm → gửi heartbeat **ngay** để ack bằng `acked_commands` → gọi `GET /api/v1/policy` nếu `policy_version` khác.
- Agent không gửi gì qua WebSocket. Ack chỉ đi một đường là heartbeat.
- **Dự phòng:** lệnh luôn nằm trong hàng đợi trước khi đẩy. WebSocket đứt thì lệnh vẫn tới ở heartbeat kế tiếp (tối đa 60 giây). Nhận hai lần cũng không sao vì agent nhớ `id` đã làm.
- **Mỗi thiết bị một kết nối.** Kết nối mới thay kết nối cũ.

| Mã đóng | `reason` | Agent làm gì |
| --- | --- | --- |
| `4401` | `token_expired` | Gọi `/token/refresh` rồi nối lại |
| `4401` | `invalid_token \| revoked` | Ngừng nối lại, xử lý như mục 3.3 |
| `4409` | `replaced` | Không nối lại (đã có kết nối mới hơn) |
| Khác | | Nối lại sau 1, 2, 4… tối đa 30 giây |

- Token chỉ kiểm lúc bắt tay, nên access token hết hạn hay được đổi thì kết nối đang mở vẫn dùng tiếp. Phụ huynh gỡ thiết bị thì server đóng ngay bằng `4401 revoked`.
- Danh sách kết nối giữ trong bộ nhớ → server chạy **1 tiến trình** (`--workers 1`), giống rate limit hiện nay.
- Hai phía đều dùng thư viện `websockets`. Kết nối này ghim chứng chỉ như HTTPS.
- **Đo cho M4:** `acked_at - created_at` của từng lệnh, tối thiểu 30 mẫu, trên máy ảo có agent thật. Bấm lệnh trên dashboard rồi chạy `python scripts/measure_commands.py` trên máy đang chạy server.

---

## 4e. Trang cho trẻ xem (NT5)

### `POST /api/v1/child-view` (Bearer)

Trả `201`: `{"path": "/child/open?code=...", "expires_in": 60}`

- Khi trẻ bấm "Xem báo cáo của em", tray nhờ service gọi API này rồi mở trình duyệt ở `<địa chỉ server><path>`.
- Mã dùng **1 lần, hạn 60 giây**. Server đổi mã lấy cookie `ogk_child` (`HttpOnly`, `SameSite=Lax`, chỉ cho `/child`, hạn 30 phút) và chuyển hướng ngay.
- Vai trò `child-view` chỉ đọc: `/child` (cùng số liệu với báo cáo của phụ huynh) và `/child/audit` (nhật ký đổi luật, ẩn email và IP).
- Lỗi: `401` (như mục 3), `429 rate_limited` (quá 20 lần / 10 phút / thiết bị).

---

## 4f. TLS và ghim chứng chỉ (F5)

- `python -m server.tls init [IP hoặc tên máy...]` tạo chứng chỉ tự ký, có sẵn `localhost`, `127.0.0.1`, `10.0.2.2`. Khóa bí mật nằm trong `server/data/` (không commit).
- Lệnh đó xuất chứng chỉ công khai ra `agent/server_tls.pem`. Chỉ máy chạy server demo mới commit tệp này, giống `server_pub.pem`.
- Agent ghim bằng `ssl.create_default_context(cafile="server_tls.pem")`, dùng cho cả HTTPS và WebSocket. Chứng chỉ khác hoặc sai địa chỉ thì Python từ chối kết nối, agent giữ luật cũ.
- Server chỉ nhận TLS 1.2 trở lên.

---

## 4g. Phần còn lại ở agent

| Việc | Người làm | Hiện tại trên `main` |
| --- | --- | --- |
| Gửi `policy_version` trong từng sự kiện (4b) | Minh | `blocked_domain` và `domain_query` đã có. Các sự kiện khác chưa có nên cột `events.policy_id` để trống |
| Ghim bằng `cafile` (4f) | Minh | Agent so đúng chứng chỉ, nhưng còn đòi Windows tin nó. Chứng chỉ tự ký phải nạp vào Trusted Root của máy trẻ thì mới kết nối được |

**Cần cả nhóm chốt:** tray hỏng thì có dừng heartbeat không? Hiện D7 dừng heartbeat, còn WebSocket vẫn chạy. Lệnh khẩn vì vậy vẫn tới máy, nhưng chưa được xác nhận cho tới khi tray chạy lại, và số phút trên báo cáo đứng yên. Tray chạy bằng quyền của trẻ nên trẻ tự tắt được. Đề xuất: chỉ dừng gửi sự kiện hoạt động, heartbeat vẫn chạy và gửi `used_sec_today` đang có.

---

## 5. Vai trò của mỗi người trong hợp đồng này

| Người | Việc |
| --- | --- |
| Thắng | Làm server đúng hợp đồng; gửi bộ mẫu chữ ký; cập nhật file này khi có đổi |
| Minh | Đọc `time`, `apps`; Sprint 2: ghép đôi, heartbeat, kiểm chữ ký |
| Thịnh | Đọc `web`, dùng đúng 6 mã nhóm; Sprint 2: nhận luật qua heartbeat |

## 6. Đường dẫn cũ, bỏ ở G2

Chỉ còn máy chưa ghép dùng `GET /policy`: agent, và DNS proxy khi chạy riêng bằng `python dns_proxy.py`. Đường dẫn này không có đăng nhập, không có chữ ký.

| Đường dẫn | Việc |
| --- | --- |
| `GET /policy` | Trả policy hiện có, gồm dạng demo hoặc dạng có `time` và/hoặc `web`. Agent hỏi mỗi 10 giây |
| `GET /` | Trang dashboard tối thiểu |
| `POST /` | Form demo cần đăng nhập, CSRF, `quota_minutes` (1–1440) và `blocked_domains`. Chỉnh quota tuần của thiết bị đã ghép tại `/children/{id}/rules` |

Máy đã ghép dùng heartbeat và `GET /api/v1/policy`. Khi không cần chạy máy chưa ghép nữa thì xóa mục này và các đường dẫn trên.

## Lịch sử thay đổi

- 02/12 — bản bộ khung: chỉ có `GET /policy`, `GET /`, `POST /` (Thắng).
- 05/12 — thêm policy theo trẻ, chữ ký Ed25519, ghép đôi, heartbeat dưới `/api/v1` (Thắng).
- 06/12 — ghép đôi chạy thật: thêm `DELETE /api/v1/devices/{id}`, hạn refresh 30 ngày, giới hạn tần suất, lỗi `422 invalid_request` (Thắng).
- 06/12 — chữ ký policy chạy thật: `GET /api/v1/policy`, bộ mẫu `docs/policy_signing_vectors.json`, lệnh `python -m server.signing init` (Thắng).
- 07/12 — heartbeat chạy thật: ràng buộc trường, lệnh hết hạn sau 24 giờ, thêm `POST /api/v1/devices/{id}/commands` (Thắng).
- 07/12 — đăng nhập phụ huynh F5 (mục 2b): bỏ chế độ tạm `OGK_DEV_PARENT_EMAIL`, thêm cookie phiên, CSRF, `GET /api/v1/me` (Thắng).
- 28/12 — sự kiện theo lô (4b) chạy thật, việc agent cần sửa ở mục 4g (Thắng).
- 28/12 — yêu cầu của trẻ (4c) chạy thật (Thắng).
- 28/12 — WebSocket lệnh khẩn (4d) chạy thật (Thắng).
- 28/12 — trang cho trẻ xem (4e) chạy thật (Thắng).
- 28/12 — TLS (4f), xóa dữ liệu quá 90 ngày, lệnh `wipe_data` (Thắng).
- 28/12 — đăng nhập hai bước cho phụ huynh (2b). API của agent không đổi (Thắng).
- 29/12 — agent đã mở WebSocket và làm `wipe_data`; viết lại mục 4g theo `main`. API không đổi (Thắng).
- 29/12 — `wipe_data` không còn hết hạn sau 24 giờ. Agent không phải sửa (Thắng).
- 29/12 — phần DNS đã gửi `blocked_domain`, viết lại mục 4g và 6 theo `main`. API không đổi (Thắng).
- 29/12 — hạn mức theo nhóm ứng dụng: thêm `apps.groups` (1.2). Agent cũ bỏ qua trường này (Thắng).
- 29/12 — việc có thưởng: phụ huynh bấm **Đã xong** thì server gửi lệnh `add_minutes` có sẵn. API không đổi (Thắng).
- 29/12 — phần DNS đã gửi `domain_query` (rút gọn miền cấp 2, chống lặp 5 phút), xóa bộ đệm bộ nhớ DNS khi nhận `wipe_data` và khóa kín `/__ogk__/blocked-events` khi không cấu hình `OGK_LOCAL_TOKEN` (Thịnh).
- 29/12 — tạm nghỉ của phụ huynh: thêm lệnh `suspend` và `resume` (4). Agent cũ bỏ qua hai lệnh này (Thắng).
- 29/12 — gỡ cài đặt bằng mật khẩu phụ huynh: thêm `POST /api/v1/uninstall` (3.5) và `agent/uninstall.py` (Thắng).
