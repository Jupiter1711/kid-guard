# OpenGuard Kids

Ứng dụng hỗ trợ cha mẹ quản lý việc sử dụng máy tính của trẻ em. Đồ án môn Mạng máy tính, Khoa CNTT, HCMUS.

Trạng thái hiện tại: **walking skeleton**, bản tối thiểu chạy được từ đầu đến cuối.

## Cấu trúc

```
agent/       Agent chạy trên máy của con (Windows)
server/      Server FastAPI
dashboard/   Giao diện cho phụ huynh
tests/       Kiểm thử tự động
docs/        Báo cáo, đặc tả API, PRIVACY, THREATMODEL
demo/        Video demo
```

## Chạy server trên laptop

Yêu cầu: Python 3.11.

```
py -3.11 -m venv .venv
.venv\Scripts\activate
pip install -r server\requirements.txt
python -m server.seed
python -m server.signing init
python -m uvicorn server.main:app --host 127.0.0.1 --port 8000 --reload
```

`python -m server.seed` tạo database SQLite `server\data\ogk.db` và tài khoản demo `demo@openguard.test` / `demo-phuhuynh-2026` (2 trẻ, mỗi trẻ có chính sách mặc định cho 6–11 tuổi). Chạy lại nhiều lần cũng không sao. Muốn làm lại từ đầu thì xóa `server\data\ogk.db`.

`python -m server.signing init` tạo khóa ký policy `server\data\signing_key.pem` (bí mật, không commit) và xuất khóa công khai `agent\server_pub.pem` cho agent. Chỉ máy chạy server demo mới commit file `server_pub.pem` này.

- Dashboard phụ huynh: http://127.0.0.1:8000
- Luật dạng JSON: http://127.0.0.1:8000/policy
- Từ trong máy ảo VirtualBox (mạng NAT): http://10.0.2.2:8000/policy

## Thử ghép đôi thiết bị (tạm thời, khi chưa có đăng nhập)

Chạy server với tài khoản demo đóng vai phụ huynh đã đăng nhập:

```
set OGK_DEV_PARENT_EMAIL=demo@openguard.test
python -m uvicorn server.main:app --host 127.0.0.1 --port 8000 --reload
```

Mở http://127.0.0.1:8000/docs (Swagger), lần lượt gọi:

1. `POST /api/v1/pairing-codes` với `{"child_id": 1}` → nhận mã 8 ký tự.
2. `POST /api/v1/enroll` với mã đó, `device_name`, `fingerprint` (chuỗi ≥ 16 ký tự) → nhận `device_id` và cặp token.
3. `POST /api/v1/token/refresh` → nhận cặp token mới.
4. `POST /api/v1/devices/{device_id}/commands` với `{"type": "add_minutes", "value": 15}` → xếp lệnh cộng giờ.
5. Bấm **Authorize**, dán `access_token`, gọi `POST /api/v1/heartbeat` → thấy lệnh `cmd_…` trong `commands` và `policy_version` mới nhất. Gửi lại với `"acked_commands": ["cmd_…"]` thì lệnh biến mất.
6. Gọi `GET /api/v1/policy` → nhận policy đã ký.
7. `DELETE /api/v1/devices/{device_id}` → gỡ máy; refresh hoặc heartbeat lại sẽ nhận `401 revoked`.

## Chạy agent trong máy ảo

Agent hiện là script Python chạy bằng tài khoản của trẻ (`be`), chưa phải Windows Service. Không cần cài thêm thư viện.

1. Đăng nhập `phuhuynh`, chạy `\\VBoxSvr\ogk\agent\sync.bat` để chép agent vào `C:\ogk\agent`.
2. Đăng xuất, đăng nhập `be`, mở CMD:

```
python C:\ogk\agent\agent.py
```

Agent đọc luật từ `http://10.0.2.2:8000` mỗi 10 giây. Đổi địa chỉ server bằng biến môi trường `OGK_SERVER`.

## Chạy DNS proxy trong máy ảo

DNS proxy chặn tên miền theo luật của server, kể cả tên miền con. Tên miền bị chặn được trả về `127.0.0.2`, nơi proxy phục vụ một trang giải thích lý do chặn. Không cần cài thêm thư viện.

Làm bằng tài khoản `phuhuynh` (admin):

1. Mở CMD bằng **Run as administrator**, chạy `python C:\ogk\agent\dns_proxy.py` và để cửa sổ chạy.
2. Chuột phải `C:\ogk\agent\dns_on.bat` → **Run as administrator** để máy ảo dùng DNS `127.0.0.1`.
3. Thử: `nslookup example.com` ra `127.0.0.2`; mở `http://example.com` thấy trang báo chặn.
4. Xong thì chạy `dns_off.bat` bằng quyền admin để trả DNS về mặc định, rồi mới tắt proxy.

## Kiểm tra code trước khi push

CI trên GitHub kiểm tra ruff và pytest. Chạy trước ở máy mình cho chắc (`ruff format .` tự sửa định dạng):

```
pip install -r requirements-dev.txt
ruff format .
ruff check .
python -m pytest
```

Đặc tả API: [docs/API.md](docs/API.md)
