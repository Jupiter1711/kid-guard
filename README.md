# OpenGuard Kids

Ứng dụng hỗ trợ cha mẹ quản lý việc sử dụng máy tính của trẻ em. Đồ án môn Mạng máy tính, Khoa CNTT, HCMUS.

## Cài đặt từ đầu trong phòng thực hành

Làm bước 1–3 để thử nhanh, sau đó làm bước 4 để ghép máy với hồ sơ trẻ. FastAPI phục vụ luôn dashboard. Bạn không cần cài Node.js hay máy chủ cơ sở dữ liệu riêng.

Bài thử dùng **Ubuntu làm máy chủ** và **Windows 11 trong VirtualBox làm máy của trẻ**. Khi cài xong, phụ huynh đổi hạn mức trên Ubuntu và trẻ thấy thời gian mới trên biểu tượng đồng hồ ở Windows. Mục tiêu là 15 phút từ khi tạo môi trường Python trên Ubuntu đến khi khay nhận hạn mức mới.

### Chuẩn bị trước khi bấm giờ

1. Trên Ubuntu, cài Git và Python 3.11 có mô-đun `venv`. Kiểm tra bằng `python3.11 --version`. Nếu Ubuntu không cung cấp Python 3.11 qua APT, cài [uv](https://docs.astral.sh/uv/getting-started/installation/), chạy `uv python install 3.11` rồi mở lại Terminal và kiểm tra phiên bản. Nếu chưa có mã nguồn, chạy hai lệnh dưới. Nếu đã có, mở Terminal tại thư mục chứa README này.

   ```bash
   # Nếu Ubuntu chưa có Git, chạy sudo apt update && sudo apt install git
   git clone https://github.com/Jupiter1711/kid-guard.git
   cd kid-guard
   ```

2. Cài [VirtualBox](https://www.virtualbox.org/wiki/Downloads) trên Ubuntu, tải [ISO Windows 11](https://www.microsoft.com/software-download/windows11). Chọn **New**, chọn ISO và tạo VM Windows 11, ví dụ 2 CPU, RAM 4 GiB, ổ đĩa 80 GiB, EFI và TPM 2.0. Chọn **Settings → Network → Adapter 1 → NAT**. Trong cửa sổ VM, chọn **Devices → Insert Guest Additions CD image**, chạy `VBoxWindowsAdditions.exe` nếu chưa cài rồi khởi động lại Windows.
3. Đăng nhập tài khoản quản trị cục bộ `phuhuynh`. Vào **Settings → Accounts → Other users → Add account**, chọn tạo người dùng không có tài khoản Microsoft. Đặt tên chính xác là `be`, loại **Standard User**. Service chỉ quản lý phiên của tài khoản này.
4. Cài [Python 3.11 x64](https://www.python.org/downloads/release/python-3119/) (Windows installer 64-bit) trong Windows. Chọn **Add python.exe to PATH → Customize installation**, giữ pip và Tcl/Tk, chọn **Install for all users**. Đóng CMD cũ và mở lại **Command Prompt → Run as administrator**. Chạy `where python`, `python --version` và `net user be`. Dòng đầu của `where python` phải trỏ tới bản cài toàn máy, ví dụ `C:\Program Files\Python311\python.exe`.
5. Trong VirtualBox, mở **Settings → Shared Folders**. Chia sẻ **chỉ thư mục `agent`** trên Ubuntu với tên `ogk-agent`, chọn **Read-only** và **Make Permanent**. Cách này giữ khóa riêng, database và tài khoản của server ngoài phạm vi máy trẻ. Nếu đang dùng thư mục chia sẻ `ogk` chứa cả repo thử nghiệm, xem cách chọn đường dẫn ở bước 2. Không chia sẻ repo chứa dữ liệu thật, thư mục `server/data` hoặc khóa bí mật.
6. Lưu snapshot VM sạch. Service sẽ thay đổi DNS, thiết lập tường lửa và có thể ngắt phiên `be`. Bảo đảm không còn tài liệu chưa lưu và không chạy đồng thời Agent hoặc DNS proxy độc lập.

### Bước 1. Chạy server trên Ubuntu

**Bắt đầu bấm giờ.** Trong Terminal tại gốc repo, chạy lần lượt các lệnh sau. Nếu lệnh nào lỗi, dừng ở đó để xử lý.

```bash
python3.11 -m venv .venv
.venv/bin/python -m pip install -r server/requirements.txt
.venv/bin/python -m server.seed
.venv/bin/python -m server.signing init
mkdir -p -m 700 "$HOME/.config/openguard"
key="$HOME/.config/openguard/data.key"
if [ ! -e "$key" ]; then
    (umask 077 && .venv/bin/python -c 'import secrets, base64; print(base64.b64encode(secrets.token_bytes(32)).decode())' > "$key")
fi
```

Lệnh trên tạo cơ sở dữ liệu demo, xuất khóa công khai vào `agent/server_pub.pem` và tạo khóa mã hóa lời nhắn trên Ubuntu. Giữ kín và sao lưu `data.key` cùng với `server/data` ở nơi an toàn. Nếu dùng lại database cũ, hãy dùng đúng khóa cũ để đọc được lời nhắn. Chỉ chia sẻ thư mục Agent với VM.

**Khởi động lần đầu và mỗi lần mở lại** từ gốc repo. Dừng bằng Ctrl+C. Nếu tệp khóa trống hoặc bị mất, dừng lại và khôi phục từ bản sao lưu.

```bash
export OGK_DATA_KEY="$(cat "$HOME/.config/openguard/data.key")"
.venv/bin/python -m uvicorn server.main:app --host 127.0.0.1 --port 8000
```

Giữ Terminal mở. Trên Ubuntu, truy cập [luật demo](http://127.0.0.1:8000/policy). Máy mới trả JSON có `quota_minutes` bằng 90. Đây là bản demo chưa ghép đôi. Đừng mở cổng này ra Internet.

### Bước 2. Kiểm tra Windows và cài service

Dùng **CMD quản trị của phuhuynh**. Địa chỉ `10.0.2.2` trong mạng NAT của VirtualBox trỏ về máy Ubuntu. Trong Windows, `127.0.0.1` trỏ về chính Windows.

```bat
curl.exe --fail http://10.0.2.2:8000/policy
set "SRC=\\VBoxSvr\ogk-agent"
dir "%SRC%\requirements.txt"
```

Nếu đã chia sẻ bản sao repo thử nghiệm với tên `ogk`, dùng `set "SRC=\\VBoxSvr\ogk\agent"` thay dòng `set` trên. Chỉ tiếp tục khi thấy JSON giống bước 1 và tìm được tệp `requirements.txt`.

Trên **máy mới**, chạy trong cùng cửa sổ CMD, ngoài môi trường ảo. Nếu có service cũ, đừng chạy trình cài chồng lên bản đang hoạt động.

```bat
python -m pip install -r "%SRC%\requirements.txt"
mkdir "%ProgramFiles%\OpenGuardKids"
copy "%SRC%\*.py" "%ProgramFiles%\OpenGuardKids\"
copy "%SRC%\categories.csv" "%ProgramFiles%\OpenGuardKids\"
copy "%SRC%\server_pub.pem" "%ProgramFiles%\OpenGuardKids\"
copy "%SRC%\install-service.cmd" "%ProgramFiles%\OpenGuardKids\"
cd /d "%ProgramFiles%\OpenGuardKids"
install-service.cmd
sc.exe query OpenGuardKids
sc.exe qfailure OpenGuardKids
```

Chờ `STATE : 4 RUNNING`. Nếu thấy `START_PENDING`, đợi vài giây rồi chạy lại `sc.exe query OpenGuardKids`. Lệnh `qfailure` cho biết Windows sẽ thử mở lại service sau 5, 15 và 60 giây nếu service gặp sự cố.

### Bước 3. Kiểm tra từ tài khoản của trẻ

1. Trong Windows, chuyển sang tài khoản `be`. Nếu tài khoản này đã đăng nhập trước khi cài, hãy đăng xuất rồi đăng nhập lại. Mở dấu **^** cạnh đồng hồ Windows, di chuột lên biểu tượng OpenGuard Kids để xem thời gian còn lại.
2. Trên Ubuntu, mở [dashboard](http://127.0.0.1:8000). Đăng nhập bằng `demo@openguard.test` và mật khẩu `demo-phuhuynh-2026`. Mở **Luật bộ khung cho agent cũ**, đổi hạn mức từ 90 thành 120 phút rồi lưu.
3. Đợi khoảng 10 giây, di chuột lại lên biểu tượng. Số phút còn lại tăng khoảng 30 phút vì máy trừ thời gian đã dùng. **Dừng bấm giờ khi khay hiện giá trị mới.** Ghi thời lượng, phiên bản Windows, Python, VirtualBox và commit (`git rev-parse --short HEAD`).

Để thử luật có chữ ký, báo cáo trẻ, yêu cầu thêm giờ và lệnh từ xa, tiếp tục với bước 4. Khi đã ghép, dùng **Cấu hình luật** của đúng hồ sơ trẻ. Xem thêm [thử nghiệm M5 và M6](docs/M5-M6-Windows-Agent.md).

### Bước 4. Ghép máy với hồ sơ trẻ

1. Trên dashboard, mở **Cấu hình luật** của trẻ cần ghép. Kiểm tra lịch hiện tại theo giờ Việt Nam và hạn mức hôm nay để tránh ngắt phiên ngay sau khi ghép. Quay lại thẻ của trẻ và bấm **Tạo mã ghép máy**. Mã gồm 8 ký tự, dùng một lần trong 10 phút.
2. Lưu công việc của `be`, chuyển sang `phuhuynh`, mở CMD quản trị. Dừng service và kiểm tra trạng thái.

   ```bat
   cd /d "%ProgramFiles%\OpenGuardKids"
   sc.exe stop OpenGuardKids
   sc.exe query OpenGuardKids
   ```

3. Khi thấy `STOPPED`, chạy `python device.py`. Nhập `http://10.0.2.2:8000` rồi nhập mã ghép (ký tự không hiện khi gõ). Bước 2 đã chép khóa công khai do server ở bước 1 xuất. Nếu đổi khóa trước khi ghép, hãy chép lại đúng tệp từ server. Lệnh ghép tự khởi động lại service. Kiểm tra bằng `sc.exe query OpenGuardKids`.
4. Tải lại dashboard và kiểm tra tên máy nằm dưới đúng hồ sơ. Chờ lần cập nhật trạng thái đầu tiên, đăng nhập lại `be`, nhấp phải biểu tượng khay và chọn **Xem báo cáo của em**. Thử xin thêm 5 phút từ khay và duyệt trên dashboard. Kiểm tra thời gian còn lại trên Windows.

Từ đây, đổi hạn mức trong **Cấu hình luật** của trẻ. Luật demo ở bước 3 không còn tác dụng trên máy đã ghép. Nếu chưa nhận được luật có chữ ký hợp lệ, service sẽ ngắt phiên trẻ và tự thử lại. Xem [chi tiết ghép đôi](#ghép-đôi-service-với-api-v1) nếu gặp lỗi. HTTP chỉ dùng trong môi trường thử nghiệm cô lập. Với HTTPS, [cấu hình TLS](#chạy-server-với-tls) trước khi ghép.

### Xử lý lỗi thường gặp

| Hiện tượng | Cách kiểm tra và xử lý |
|---|---|
| Windows báo không tìm thấy đường dẫn chia sẻ | Kiểm tra tên share và quyền đọc. Trong CMD quản trị chạy `sc query VBoxService` và `sc query VBoxSF`. Nếu đã cài nhưng đang dừng, chạy `sc start VBoxSF`, sau đó `sc start VBoxService`. Thử `net use Z: \\VBoxSvr\ogk-agent /persistent:no` với ký tự ổ còn trống rồi `set "SRC=Z:\"` và kiểm tra lại tệp. |
| Không dán được lệnh vào VM | Sau khi cài Guest Additions, chọn **Devices → Shared Clipboard → Host to Guest**. Nếu dùng SDL, trên Ubuntu chạy `VBoxManage controlvm "Tên VM" clipboard mode hosttoguest`, thay tên VM cho đúng. |
| `curl` không kết nối | Kiểm tra server trên Ubuntu trước, sau đó kiểm tra NAT và **Cable Connected**. Nếu phiên bản VirtualBox chặn truy cập loopback, tắt VM và chạy `VBoxManage modifyvm "Tên VM" --nat-localhostreachable1 on` trên Ubuntu. |
| `python` mở Microsoft Store hoặc không tìm thấy pywin32 | Mở CMD mới, kiểm tra `where python`. Dùng cùng bản Python toàn máy cho pip và trình cài. Kiểm tra bằng `python -I -c "import win32serviceutil"`. |
| Service chạy nhưng không thấy khay | Kiểm tra `whoami` trong Windows và `schtasks /Query /TN OpenGuardKidsTray`. Đăng nhập lại đúng tài khoản `be`. Nếu không có thông báo, kiểm tra **Settings → System → Notifications**. |
| Cần gỡ hoặc làm lại | Xem [hướng dẫn gỡ](#gỡ-cài-đặt-bằng-mật-khẩu-phụ-huynh) hoặc khôi phục snapshot sạch của VM thử. |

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

Trên Ubuntu, làm theo [bước 1](#bước-1-chạy-server-trên-ubuntu). Các lệnh dưới dành cho trường hợp chạy server trên máy Windows.

```
py -3.11 -m venv .venv
.venv\Scripts\activate
pip install -r server\requirements.txt
python -m server.seed
python -m server.signing init
python -m uvicorn server.main:app --host 127.0.0.1 --port 8000 --reload
```

`python -m server.seed` tạo database SQLite `server\data\ogk.db` và tài khoản demo `demo@openguard.test` / `demo-phuhuynh-2026` (2 trẻ, mỗi trẻ có chính sách mặc định cho 6–11 tuổi). Chạy lại nhiều lần cũng không sao.

Database cũ tự được nâng cấp mỗi khi server khởi động, không cần xóa đi tạo lại. Cách thêm bảng hoặc cột: xem [Đổi cấu trúc database](#đổi-cấu-trúc-database).

Muốn xem thử báo cáo khi chưa có agent thì chạy thêm `python -m server.sample_data` (thêm máy "PC mẫu" với 8 tuần số liệu giả cho Bé An).

`python -m server.signing init` tạo khóa ký policy `server\data\signing_key.pem` (bí mật, không commit) và xuất khóa công khai `agent\server_pub.pem` cho agent. Khi cài thử, giữ thay đổi của `server_pub.pem` ở máy cục bộ.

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

Lệnh `init` xuất `agent\server_tls.pem` để agent ghim. Với VM NAT, thêm IP `10.0.2.2` khi tạo chứng chỉ và [cấu hình ghim TLS](#ghim-tls-cho-windows-agent) trước khi ghép.

## Thử đăng nhập và ghép đôi thiết bị

1. Mở http://127.0.0.1:8000, đăng nhập `demo@openguard.test` / `demo-phuhuynh-2026` (hoặc tự đăng ký tài khoản mới).
2. Ở thẻ của một bé, bấm **Tạo mã ghép máy** → nhận mã 8 ký tự, hạn 10 phút.
3. Mở http://127.0.0.1:8000/docs (Swagger) và gọi `POST /api/v1/enroll` với mã đó, `device_name`, `fingerprint` (chuỗi ≥ 16 ký tự) → nhận `device_id` và cặp token. Quay lại dashboard sẽ thấy máy mới.
4. Bấm **Authorize**, dán `access_token` vào ô Bearer, gọi `POST /api/v1/heartbeat` và `GET /api/v1/policy`.
5. Muốn gọi API ghi của phụ huynh trên `/docs` (vd. `POST /api/v1/devices/{device_id}/commands` với `{"type": "add_minutes", "value": 15}`): gọi `GET /api/v1/me`, chép `csrf_token`, bấm **Authorize** và dán vào ô `X-CSRF-Token`.
6. Gọi `POST /api/v1/child-requests/sync` bằng token của máy để giả làm trẻ xin thêm giờ, rồi trả lời ngay trên trang chính.
7. Bấm **Cấu hình luật** để đổi quota, lịch tuần, ứng dụng và trang web bị chặn. Mỗi lần lưu tạo một phiên bản luật mới, xem lại ở **Nhật ký thay đổi**.
8. Bấm **Việc có thưởng** để giao việc cho con, ví dụ dọn bàn học thưởng 15 phút. Con thấy việc trong trang của mình, bố mẹ bấm **Đã xong** thì máy được cộng giờ.
9. Bấm **Gỡ** cạnh máy trên dashboard → heartbeat lại sẽ nhận `401 revoked`.

## Tài khoản admin

Có ba vai trò:

| Vai trò | Làm được gì |
| --- | --- |
| Phụ huynh (`parent`) | Quản lý con của mình |
| Trẻ (`child-view`) | Chỉ xem trang của mình, mở từ biểu tượng OpenGuard |
| Admin (`admin`) | Như phụ huynh, thêm trang `/admin` để mở khóa đăng nhập, tắt đăng nhập hai bước cho người mất điện thoại và xóa tài khoản. Không xem được dữ liệu của trẻ nhà khác |

Trên web không có chỗ nào đổi vai trò. Muốn đặt admin thì đăng ký tài khoản như bình thường, rồi chạy trên máy có server:

```
python -m server.admin email-da-dang-ky@example.com
```

Đăng nhập tài khoản đó và bấm **Quản trị tài khoản** ở trang chính. Người không phải admin mở `/admin` sẽ nhận 404.

## Đăng nhập hai bước

Không bắt buộc, mỗi phụ huynh tự bật ở dòng **Đăng nhập hai bước** trên trang chính. Cần một ứng dụng xác thực trên điện thoại, ví dụ Google Authenticator: mở ứng dụng, quét mã QR trên trang rồi nhập mã 6 số. Giờ trên điện thoại và trên server không được lệch quá 30 giây.

Mất điện thoại thì nhờ admin tắt giúp ở trang `/admin`. Nếu chính admin duy nhất mất điện thoại, chạy trên máy có server:

```
python -m server.admin --tat-hai-buoc email-cua-admin@example.com
```

## Chạy agent trong máy ảo

Chế độ tùy chọn để thử giao diện bằng script Python. Bỏ qua nếu đã cài service.

1. Đăng nhập `phuhuynh`, chạy `\\VBoxSvr\ogk\agent\sync.bat` để chép agent vào `C:\ogk\agent`.
2. Đăng xuất, đăng nhập `be`, mở CMD:

```
python C:\ogk\agent\agent.py
```

Agent đọc luật từ `http://10.0.2.2:8000` mỗi 10 giây. Đổi địa chỉ server bằng biến môi trường `OGK_SERVER`.

Agent dùng giờ Việt Nam (UTC+7). Với policy có `time`, Agent chọn `quota_weekday_min` từ thứ Hai đến thứ Sáu và `quota_weekend_min` vào thứ Bảy, Chủ nhật. Mỗi hàng của `schedule` gồm 48 ô nửa giờ, theo thứ tự từ 00:00. Ô `0` khóa ngay ở lần kiểm tra tiếp theo, ô `1` cho dùng trong quota. Khi hết quota, Agent dùng `grace_sec` (mặc định 60 giây). Với `idle_limit_sec` dương, Agent dừng đếm khi idle đạt ngưỡng (mặc định 300 giây). Giá trị 0 cho phép đếm suốt thời gian phiên mở khóa. Các mốc trong `warn_before_min` tính bằng phút còn lại (mặc định 10, 5, 1). Danh sách rỗng tắt cảnh báo trước giờ. Trang Cấu hình luật của từng trẻ hiển thị hai quota riêng cho máy đã ghép. Với luật demo, một quota chung áp dụng cả tuần.

Nếu chép Agent thủ công vào Windows, chép toàn bộ tệp Python trong `agent` vào cùng thư mục. Có thể kiểm tra các mốc lịch trên Ubuntu từ gốc repo bằng `.venv/bin/python -m unittest discover -s tests`.

## Chạy DNS proxy trong máy ảo

DNS proxy chặn tên miền theo luật của server, kể cả tên miền con, lắng nghe song song IPv4 (`127.0.0.1:53`) và IPv6 (`[::1]:53`). Tên miền bị chặn được trả về `127.0.0.2`, nơi proxy phục vụ một trang giải thích lý do chặn. Không cần cài thêm thư viện ngoài khi chạy độc lập.

- **Biến môi trường `OGK_UPSTREAM`**: Địa chỉ máy chủ DNS cấp trên mà proxy chuyển tiếp tên miền được phép tới. Khi chạy trên Windows, `dns_proxy.py` và `dns_guard.py` tự phát hiện DNS IPv4 thật của card mạng đang hoạt động trước khi đổi sang `127.0.0.1`; chỉ khi không phát hiện được mới dùng giá trị dự phòng mặc định **`10.0.2.3`** (địa chỉ này **chỉ dùng được trong mạng VirtualBox NAT**). Khi chạy ngoài VirtualBox NAT (Wi-Fi/LAN thật hoặc VM Bridged), đặt rõ `OGK_UPSTREAM` (ví dụ `set OGK_UPSTREAM=192.168.1.1` hoặc `1.1.1.1`) trước khi khởi chạy nếu muốn cố định máy chủ DNS cấp trên.

Làm bằng tài khoản `phuhuynh` (admin):

1. Mở CMD bằng **Run as administrator**, chạy `python C:\ogk\agent\dns_proxy.py` và để cửa sổ chạy.
2. Chuột phải `C:\ogk\agent\dns_on.bat` → **Run as administrator** để bật bảo vệ DNS (trỏ `127.0.0.1` & `::1`, dựng luật tường lửa cổng `53`/`853`, tắt DoH trình duyệt).
3. Thử: `nslookup example.com` ra `127.0.0.2`; mở `http://example.com` thấy trang báo chặn.
4. Xong thì chạy `dns_off.bat` bằng quyền admin để gỡ bảo vệ và trả DNS về mặc định, rồi mới tắt proxy.

## Đổi cấu trúc database

1. Sửa `server/models.py`.
2. Thêm một tệp SQL mới vào `server/migrations/`, số tăng dần, ví dụ `0003_them_cot_x.sql`. Tệp chỉ cần câu lệnh thay đổi, ví dụ `ALTER TABLE children ADD COLUMN x INTEGER;`.
3. Chạy `python -m pytest tests/test_migrations.py`. Test sẽ báo nếu tệp SQL và `models.py` không khớp nhau.

Không sửa tệp SQL đã vào `main`, vì database của người khác đã chạy tệp đó rồi. Muốn sửa thì thêm tệp mới.

## Kiểm tra code trước khi push

CI trên GitHub kiểm tra ruff và pytest. Chạy trước ở máy mình cho chắc (`ruff format .` tự sửa định dạng):

```
pip install -r requirements-dev.txt -r server/requirements.txt
ruff format .
ruff check .
python -m pytest
```

Đặc tả API: [docs/API.md](docs/API.md)

## Chạy service trên Windows 10/11 trong VM

Xem [bước 2](#bước-2-kiểm-tra-windows-và-cài-service) để cài mới. Chỉ chạy service từ thư mục cài trong Program Files mà trẻ không có quyền sửa.

Khi SQLite đang bận lúc khởi động, service tạm ngắt riêng phiên `be` và tự thử lại. Sau khi đọc được dữ liệu, service áp dụng luật và hạn mức đã lưu.

Service LocalSystem tự khởi động, theo dõi tài khoản cục bộ `be` trên console và lưu trạng thái trong SQLite. Khi ngoài lịch hoặc hết ân hạn, service ngắt phiên bằng WTSDisconnectSession. Nếu đăng nhập lại khi đã hết giờ, service ngắt lại ở lần kiểm tra tiếp theo (mỗi giây). Không chạy hai chế độ cùng lúc. Dừng tạm bằng `sc.exe stop OpenGuardKids`.

Service chạy `session_idle.py` bằng tài khoản trẻ để đo thời gian nghỉ trong đúng phiên, không dùng thời điểm thao tác của WTS vì giá trị này đứng yên sau khi trẻ đăng nhập lại. Khi đã nghỉ đủ lâu, service kiểm tra lại mỗi khoảng 1 giây. Nếu không khởi chạy được phép đo, service tiếp tục tính quota và thử lại sau 10 giây. Khi nâng cấp, chép cả tệp này cùng các tệp Python khác.

Trình cài tạo token đọc trạng thái dành cho tài khoản cục bộ `be`. Task Scheduler mở khay qua tác vụ `OpenGuardKidsTray` khi `be` đăng nhập, bằng quyền thông thường. Di chuột lên biểu tượng đồng hồ để xem giờ còn lại. Kênh HTTP chỉ nghe ở `127.0.0.1:18741`.

Trong **Cấu hình luật → Luật ứng dụng**, chọn **Chặn** hoặc **Cho phép** cho từng tệp. Ngoại lệ cho phép được ưu tiên khi nhiều luật cùng khớp. Luật cho phép bắt buộc có SHA-256 và chỉ khớp theo mã này. Cập nhật mã khi đổi phiên bản. Ứng dụng không khớp luật vẫn chạy, hạn mức giờ vẫn áp dụng.

**Hạn mức theo nhóm ứng dụng** nằm ngay dưới luật ứng dụng, ví dụ nhóm Học tập không giới hạn và nhóm Trò chơi 45 phút. Mỗi nhóm đếm riêng khi ứng dụng của nhóm đang mở, báo trước 10, 5 và 1 phút, hết phút thì chỉ đóng ứng dụng của nhóm đó. Trẻ xem số phút từng nhóm ở **Hôm nay em đã dùng gì?**. Hạn mức cả ngày vẫn áp dụng cho mọi nhóm, nên muốn con học thoải mái thì đặt hạn mức cả ngày đủ rộng rồi giới hạn nhóm trò chơi.

Service chặn ứng dụng của phiên `be` theo tên hoặc SHA-256 trong `apps.rules`, đồng thời chạy nhúng `DNSProxyRuntime(sync_mode="external")` lọc tên miền, ép SafeSearch và hiện lý do qua khay. Nếu chạy service ngoài mạng VirtualBox NAT (nơi mặc định dự phòng `10.0.2.3` không tồn tại), có thể đặt biến môi trường hệ thống `OGK_UPSTREAM` tới DNS thật của mạng (khi không đặt, `dns_guard.py` tự phát hiện DNS IPv4 đang hoạt động của card mạng trước khi trỏ về `127.0.0.1`). Dùng ứng dụng thử không có dữ liệu chưa lưu. Chương trình có sẵn trong thư mục Windows (trừ notepad.exe) và trình thông dịch Python thuộc bản cài chạy service được bảo vệ. Tệp trẻ tự chép vào thư mục Windows, ví dụ `C:\Windows\Temp`, vẫn bị chặn như ở nơi khác vì chủ sở hữu tệp là tài khoản của trẻ.

### Gỡ cài đặt bằng mật khẩu phụ huynh

Mở CMD bằng **Run as administrator** trong phiên phụ huynh, đứng ngoài thư mục cài, khi server đang chạy:

```bat
cd /d %SystemRoot%
python "%ProgramFiles%\OpenGuardKids\uninstall.py"
```

Máy chưa ghép sẽ hỏi xác nhận bằng Enter, nhấn Ctrl+C để hủy. Với máy đã ghép, nhập email và mật khẩu của tài khoản phụ huynh, thêm mã 6 số nếu tài khoản bật đăng nhập hai bước. Server kiểm mật khẩu, ghi sự kiện **Đã gỡ cài đặt OpenGuard** vào báo cáo rồi máy mới bắt đầu gỡ. Sai mật khẩu hoặc mất mạng thì máy giữ nguyên.

Lệnh này gỡ service, khay, luật tường lửa, khóa DoH của trình duyệt, chứng chỉ tự ký trong Trusted Root, trả DNS về tự động và xóa cả hai thư mục trong Program Files và ProgramData. Python và tài khoản `be` được giữ lại. Lỗi giữa chừng thì chạy lại đúng lệnh đó.

Người có quyền quản trị Windows vẫn có thể tự gỡ bằng tay mà không qua mật khẩu, nên không đưa quyền này cho trẻ. Khi server không còn nữa thì cũng gỡ bằng tay: `sc.exe stop OpenGuardKids`, `python service.py remove`, `schtasks.exe /Delete /TN OpenGuardKidsTray`. Cách này không ghi sự kiện.

### Ghép đôi service với API v1

Service lưu SQLite ở `%ProgramData%\OpenGuardKids\agent.db`. Trước lần chạy đầu, nếu cần chuyển quota cũ, quản trị viên kiểm tra và chép `service-state.json` hoặc `state.json` vào thư mục cài. Giữ bản gốc để có thể khôi phục.

Trên Ubuntu, từ gốc repo chạy `.venv/bin/python -m server.signing init` để xuất khóa công khai đúng với server. Cấu hình `OGK_DATA_KEY` theo mục [chạy server](#chạy-server-trên-laptop) trước khi gửi yêu cầu của trẻ. Trong dashboard, chọn **Tạo mã ghép máy** trên hồ sơ trẻ. Dùng mã mới trong vòng 10 phút, không dùng lại mã đã thử trên Swagger.

Để ghép qua API v1, dừng service bằng `sc.exe stop OpenGuardKids` và chờ trạng thái `STOPPED`, chép khóa công khai `server_pub.pem` đã xác minh vào thư mục cài rồi chạy `python device.py` tại đó bằng CMD quản trị. Nhập địa chỉ server và mã ghép. Lệnh tự khởi động lại service. Sau khi nhận token, phiên be bị ngắt cho tới khi service tải và xác minh luật đầu tiên. Nếu mất mạng, service tự thử lại. Nếu token bị thu hồi trước khi có luật, quản trị viên dừng service và chạy lại lệnh với mã mới cho cùng trẻ. Kiểm tra đúng hồ sơ trước khi nhập vì server có thể dùng mã ngay cả khi Agent từ chối hồ sơ khác. HTTP chỉ dành cho demo local hoặc NAT của VM. Máy đã ghép chỉ nhận policy ký đúng cho trẻ. Khi bị thu hồi, giữ luật đã lưu. Nếu đổi trẻ, quản trị viên cần lưu trữ riêng DB cũ trước khi ghép mới.

Agent gửi lô qua `POST /api/v1/events/batch`. Server chống trùng theo thiết bị và `event_id`. Agent xóa các ID trong lô được chấp nhận hoặc bị từ chối với lý do vĩnh viễn theo mục 4b của API. Khi thiếu xác nhận, Agent giữ sự kiện để thử lại. Nếu thời điểm ghi vượt quá giờ HTTP của server hơn 5 phút, Agent dùng giờ phản hồi policy làm mốc ước tính khi gửi. Mốc này không điều chỉnh quota.

Khi nâng cấp, cài lại phụ thuộc trong `agent/requirements.txt` để có `websockets`. Sau khi xác minh luật đầu tiên, service mở `/api/v1/ws` với cùng quy tắc ghim TLS. Lệnh khẩn được thực hiện ngay, ghi vào SQLite rồi xác nhận bằng heartbeat. Khi mất kết nối, service thử lại sau 1, 2, 4, 8, 16 rồi 30 giây và tiếp tục dùng heartbeat dự phòng.

Khi nhận `wipe_data`, Agent xóa sự kiện, lịch sử yêu cầu và thống kê chặn cục bộ trước khi xác nhận. Luật, thời gian đã dùng trong ngày và mã lệnh đã thực hiện vẫn được giữ. Lệnh gửi lại cùng mã không xóa dữ liệu mới.

Sau khi ghép, service gửi heartbeat mỗi 60 giây, lấy giờ server cộng thời gian monotonic và ghi sự kiện khi lệch quá 120 giây. Nếu khởi động lại khi offline, Agent dùng mốc đã lưu và đợi server xác nhận trước khi sang ngày mới. Lệnh mở khóa từ phụ huynh chỉ bỏ khóa từ xa, lịch và quota vẫn áp dụng.

Phụ huynh bấm **Tạm nghỉ 2 giờ** trên trang chính để tạm dừng toàn bộ kiểm soát, ví dụ khi cả nhà cùng xem phim. Trong lúc đó máy không khóa, không tính giờ, không chặn ứng dụng và trang web. Hết 2 giờ thì luật tự áp dụng lại, khay báo trước 5 phút. Bấm **Tiếp tục kiểm soát** hoặc **Khóa ngay** để kết thúc sớm. Mỗi lần bấm đều ghi vào **Nhật ký thay đổi**, trẻ cũng xem được.

Khi khay nhận trạng thái đầu tiên từ service, Windows hiển thị thông báo OpenGuard Kids đang chạy và cho biết nếu việc ghi hoạt động đang tạm dừng. Bật thông báo Windows để thấy thông báo này.

Chuột phải biểu tượng khay để xin 1–240 phút, báo chặn nhầm hoặc xem phản hồi. Tray lưu tối đa 20 yêu cầu đang chờ. Hợp đồng dự kiến `POST /api/v1/child-requests/sync` gửi `requests` có ID ổn định, server trả `responses` gồm `id`, `state` (approved/rejected) và `message`. Phụ huynh duyệt thêm giờ qua lệnh `add_minutes`. Nếu server chưa hỗ trợ, yêu cầu vẫn ở trạng thái chờ.

Chọn **Xem báo cáo của em** trên khay khi máy đã ghép và có mạng. Trình duyệt mở báo cáo và nhật ký đổi luật ở chế độ chỉ đọc trong 30 phút. Mã mở trang dùng một lần và hết hạn sau 60 giây.

Hai mục minh bạch trong menu khay hiển thị thời gian đã dùng, trạng thái quota, số lần bị chặn theo nhãn và giải thích dữ liệu lưu/gửi. Có thể xem khi mất mạng. Sau khi ghép và nhận luật, Agent quét mỗi giây trong phiên `be`. Agent ghi `app_start` và `app_stop` với `subject` (tên tệp), thêm `duration_sec` khi kết thúc. Nhiều tiến trình cùng tên tính một lần. Thời lượng là số giây quan sát ứng dụng đang mở, kể cả chạy nền, trừ khi phiên đã khóa hoặc đạt ngưỡng ngừng đếm do không thao tác. Không lưu đường dẫn hay tiêu đề. Có thể bỏ sót ứng dụng chạy dưới một giây. D7 xóa mốc đo đang mở, không tính khoảng tạm dừng.

Nếu khay không còn gửi tín hiệu, service yêu cầu Task Scheduler mở lại trong phiên trẻ. Sau 3 lỗi trong 120 giây, service dừng cả việc ghi lịch sử hoạt động lẫn việc gửi heartbeat, tiếp tục áp dụng quota và chặn ứng dụng, đồng thời xếp cảnh báo `tray_failure` để gửi qua API sự kiện. Khi khay ổn định lại 120 giây, service tiếp tục ghi hoạt động. ACL thư mục SQLite chỉ cấp toàn quyền cho SYSTEM và Administrators. Kiểm tra bằng `icacls "%ProgramData%\OpenGuardKids"`.

Trong thời gian tạm dừng, Agent vẫn tải luật, gửi cảnh báo lỗi khay và chuyển yêu cầu do trẻ chủ động tạo nếu server hỗ trợ. Các sự kiện hoạt động trước đó nằm trong SQLite đến khi giám sát hoạt động lại.  Bộ đếm quota vẫn chạy để thực thi luật. Agent vẫn nhận lệnh qua WebSocket, nhưng chờ heartbeat hoạt động lại để gửi xác nhận.

Nếu trẻ không thể đăng nhập đủ lâu để khay phục hồi, mở CMD bằng quyền Administrator trong phiên phụ huynh và chạy khi service đang hoạt động.

```bat
cd /d "%ProgramFiles%\OpenGuardKids"
python recovery.py
```

Nếu SQLite vẫn bận sau 4 lần thử, chạy lại lệnh khi cơ sở dữ liệu hết bận. Lệnh yêu cầu bật lại giám sát và gửi lại heartbeat, không tự cấp phút hay gỡ khóa chờ luật. Nếu chưa có phiên trẻ, khay sẽ mở khi trẻ đăng nhập. Khi nâng cấp cài đặt cũ, chạy lại `python register_tray.py` bằng quyền quản trị từ thư mục cài để thay thế khay bị treo khi tác vụ chạy lại.

### Ghim TLS cho Windows Agent

Với HTTPS, lấy đúng **chứng chỉ máy chủ** dạng PEM (một chứng chỉ lá, không kèm khóa riêng) qua kênh quản trị tin cậy. Đối chiếu SHA-256 với người vận hành server bằng `openssl x509 -in server_tls.pem -noout -fingerprint -sha256`. Chép vào thư mục cài Agent cạnh `device.py` trước khi ghép. Windows phải tin cậy CA và hostname phải khớp. File này độc lập với `server_pub.pem` dùng xác minh luật.

Khi đổi chứng chỉ, Agent từ chối kết nối trước khi gửi mã ghép, token hoặc dữ liệu. Agent vẫn áp dụng luật đã lưu. Quản trị viên xác minh và thay file PEM, Agent đọc lại ở kết nối tiếp theo. Không tự tải pin từ server. Khi có file pin, HTTP demo cũng bị từ chối. DNS proxy riêng do nhóm DNS quản lý.

### Mất liên lạc và vô hiệu hóa card mạng

Trong service, mất Wi-Fi, rút cáp, lỗi TLS hoặc server ngừng không tự khóa phiên. Windows Agent tiếp tục thực thi luật đã xác minh. Sau 7 ngày không liên lạc được, khay thêm cảnh báo. Mốc 7 ngày bao quát một tuần lịch và không làm gián đoạn việc học chỉ vì server hỏng. Chưa nhận luật hợp lệ sau khi ghép thì vẫn phải chờ luật.

Khi Windows báo **tất cả** card Ethernet/Wi-Fi vật lý bị vô hiệu hóa (Device Manager, mã 22), service ngắt phiên `be` ngay ở lần kiểm tra kế tiếp, không chờ 7 ngày. Bật lại một card sẽ bỏ điều kiện khóa này. Lịch, quota và khóa từ phụ huynh vẫn áp dụng. WMI không xác định được ai tắt card. Phụ huynh cần bật lại card trước khi trẻ đăng nhập.
