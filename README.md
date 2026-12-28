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

Database cũ tự được nâng cấp mỗi khi server khởi động, không cần xóa đi tạo lại. Cách thêm bảng hoặc cột: xem [Đổi cấu trúc database](#đổi-cấu-trúc-database).

Muốn xem thử báo cáo khi chưa có agent thì chạy thêm `python -m server.sample_data` (thêm máy "PC mẫu" với 8 tuần số liệu giả cho Bé An).

`python -m server.signing init` tạo khóa ký policy `server\data\signing_key.pem` (bí mật, không commit) và xuất khóa công khai `agent\server_pub.pem` cho agent. Chỉ máy chạy server demo mới commit file `server_pub.pem` này.

Lời nhắn của trẻ và phụ huynh được mã hóa AES-GCM. Trên Windows, server tự tạo khóa và cất bằng DPAPI (`server\data\data_key.dpapi`, chỉ tài khoản Windows đó mở được). Trên Linux hoặc khi chuyển máy, đặt biến môi trường `OGK_DATA_KEY` là 32 byte ngẫu nhiên dạng base64.

Server chỉ chạy **1 tiến trình** (không thêm `--workers`), vì danh sách kết nối WebSocket nằm trong bộ nhớ.

- Dashboard phụ huynh: http://127.0.0.1:8000
- Luật dạng JSON: http://127.0.0.1:8000/policy
- Từ trong máy ảo VirtualBox (mạng NAT): http://10.0.2.2:8000/policy

## Chạy server với TLS

```
python -m server.tls init
python -m uvicorn server.main:app --host 127.0.0.1 --port 8443 --ssl-keyfile server\data\tls_key.pem --ssl-certfile server\data\tls_cert.pem
```

Mở https://127.0.0.1:8443. Trình duyệt sẽ cảnh báo vì đây là chứng chỉ tự ký cho phòng lab. Muốn mở từ điện thoại cùng mạng thì thêm IP của laptop khi tạo chứng chỉ (`python -m server.tls init 192.168.1.10`) và chạy với `--host 0.0.0.0`.

Lệnh `init` xuất `agent\server_tls.pem` để agent ghim. Agent hiện chưa ghim chứng chỉ, nên khi chạy chung với agent thì vẫn dùng lệnh HTTP ở trên.

## Thử đăng nhập và ghép đôi thiết bị

1. Mở http://127.0.0.1:8000, đăng nhập `demo@openguard.test` / `demo-phuhuynh-2026` (hoặc tự đăng ký tài khoản mới).
2. Ở thẻ của một bé, bấm **Tạo mã ghép máy** → nhận mã 8 ký tự, hạn 10 phút.
3. Mở http://127.0.0.1:8000/docs (Swagger) và gọi `POST /api/v1/enroll` với mã đó, `device_name`, `fingerprint` (chuỗi ≥ 16 ký tự) → nhận `device_id` và cặp token. Quay lại dashboard sẽ thấy máy mới.
4. Bấm **Authorize**, dán `access_token` vào ô Bearer, gọi `POST /api/v1/heartbeat` và `GET /api/v1/policy`.
5. Muốn gọi API ghi của phụ huynh trên `/docs` (vd. `POST /api/v1/devices/{device_id}/commands` với `{"type": "add_minutes", "value": 15}`): gọi `GET /api/v1/me`, chép `csrf_token`, bấm **Authorize** và dán vào ô `X-CSRF-Token`.
6. Gọi `POST /api/v1/child-requests/sync` bằng token của máy để giả làm trẻ xin thêm giờ, rồi trả lời ngay trên trang chính.
7. Bấm **Cấu hình luật** để đổi quota, lịch tuần, ứng dụng và trang web bị chặn. Mỗi lần lưu tạo một phiên bản luật mới, xem lại ở **Nhật ký thay đổi**.
8. Bấm **Gỡ** cạnh máy trên dashboard → heartbeat lại sẽ nhận `401 revoked`.

## Tài khoản admin

Có ba vai trò:

| Vai trò | Làm được gì |
| --- | --- |
| Phụ huynh (`parent`) | Quản lý con của mình |
| Trẻ (`child-view`) | Chỉ xem trang của mình, mở từ biểu tượng OpenGuard |
| Admin (`admin`) | Như phụ huynh, thêm trang `/admin` để mở khóa đăng nhập và xóa tài khoản. Không xem được dữ liệu của trẻ nhà khác |

Trên web không có chỗ nào đổi vai trò. Muốn đặt admin thì đăng ký tài khoản như bình thường, rồi chạy trên máy có server:

```
python -m server.admin email-da-dang-ky@example.com
```

Đăng nhập tài khoản đó và bấm **Quản trị tài khoản** ở trang chính. Người không phải admin mở `/admin` sẽ nhận 404.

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

## Đổi cấu trúc database

1. Sửa `server/models.py`.
2. Thêm một tệp SQL mới vào `server/migrations/`, số tăng dần, ví dụ `0003_them_cot_x.sql`. Tệp chỉ cần câu lệnh thay đổi, ví dụ `ALTER TABLE children ADD COLUMN x INTEGER;`.
3. Chạy `python -m pytest tests/test_migrations.py`. Test sẽ báo nếu tệp SQL và `models.py` không khớp nhau.

Không sửa tệp SQL đã vào `main`, vì database của người khác đã chạy tệp đó rồi. Muốn sửa thì thêm tệp mới.

## Kiểm tra code trước khi push

CI trên GitHub kiểm tra ruff và pytest. Chạy trước ở máy mình cho chắc (`ruff format .` tự sửa định dạng):

```
pip install -r requirements-dev.txt
ruff format .
ruff check .
python -m pytest
```

Đặc tả API: [docs/API.md](docs/API.md)
