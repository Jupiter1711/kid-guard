# OpenGuard Kids

Ứng dụng hỗ trợ cha mẹ quản lý việc sử dụng máy tính của trẻ em. Đồ án môn Mạng máy tính, Khoa CNTT, HCMUS.

## Cài đặt từ đầu trên một máy Windows 10 hoặc 11

**Mục tiêu của đồ án là hoàn tất cài đặt trong 15 phút trên máy Windows sạch.**

Bạn chỉ cần **một máy Windows 64 bit** có Internet để tải bộ cài và thư viện. Không cần Ubuntu, VirtualBox hay máy thứ hai. Phụ huynh quản lý qua trình duyệt ở [http://127.0.0.1:8000](http://127.0.0.1:8000). Trẻ đăng nhập Windows bằng tài khoản riêng và xem thời gian còn lại ở khay hệ thống.

| Thành phần | Chạy ở đâu | Khi khởi động lại máy |
|---|---|---|
| Server và trang quản lý | Cửa sổ CMD của phụ huynh | Phụ huynh chạy lại lệnh ở bước 3 |
| Agent (dịch vụ OpenGuardKids) | Chạy nền với quyền hệ thống | Windows tự khởi động |
| Biểu tượng đồng hồ | Khay hệ thống của tài khoản `be` | Tự mở khi `be` đăng nhập |

> **Trước khi cài** hãy lưu công việc và sao lưu dữ liệu quan trọng. Agent thay đổi DNS, tường lửa và thiết lập DNS bảo mật của trình duyệt trên cả máy. **Bộ lọc web áp dụng cho mọi tài khoản**, nên với luật mặc định chặn mạng xã hội, trò chơi và trang web người lớn, phụ huynh cũng không truy cập được Facebook trên máy này. Dịch vụ có thể ngắt phiên của trẻ và đóng ứng dụng bị chặn. Nếu máy dùng DNS tĩnh, ghi lại cấu hình vì khi gỡ, DNS sẽ về tự động. Nên thử trên máy thử nghiệm trước.

### Bước 1. Chuẩn bị tài khoản Windows và Python

1. Đăng nhập bằng tài khoản **quản trị viên** của phụ huynh có mật khẩu. Bạn có thể dùng tài khoản hiện tại.
2. Mở **Settings → Accounts → Other users** (Windows 10 chọn **Family & other users**) → **Add account** hoặc **Add someone else to this PC**. Chọn **I don't have this person's sign-in information → Add a user without a Microsoft account**. Tạo tài khoản cục bộ tên chính xác **`be`**, đặt mật khẩu và giữ loại **Standard User**. Nếu đã có tài khoản này, kiểm tra lại loại tài khoản. Chưa chuyển sang `be` lúc này.
3. Tải [Python 3.11 cho Windows](https://www.python.org/downloads/release/python-3119/) ở mục **Files → Windows installer (64-bit)**. Chọn **Add python.exe to PATH → Customize installation**, giữ **pip** và **Tcl/Tk**, sau đó chọn **Install for all users**. Agent cần bản Python cài cho toàn máy.
4. Mở **Start**, gõ `cmd`, chọn **Command Prompt**. Các lệnh bên dưới dùng CMD, chạy từng dòng và dừng nếu có lỗi.

```bat
where python
python --version
python -m pip --version
net user be
```

Kết quả cần có Python 3.11, pip và thông tin tài khoản `be`. Dòng đầu của `where python` thường là `C:\Program Files\Python311\python.exe`. Nếu trỏ vào `WindowsApps` hoặc thư mục riêng của một người dùng, sửa bản cài hoặc PATH rồi mở CMD mới.

### Bước 2. Tải mã nguồn và chuẩn bị server

Cài [Git for Windows](https://git-scm.com/download/win) nếu chưa có Git. Mở **CMD thường của phụ huynh** và chạy các lệnh sau để tải nhánh chính vào thư mục riêng của phụ huynh. Nếu `%USERPROFILE%\kid-guard` đã tồn tại, kiểm tra nội dung trước, tránh chép đè bản cài cũ.

```bat
cd /d "%USERPROFILE%"
git clone https://github.com/Jupiter1711/kid-guard.git
cd kid-guard
dir server\requirements.txt agent\install-service.cmd
```

Nếu muốn tải bằng ZIP, bỏ qua khối lệnh Git ở trên. Vào [trang dự án](https://github.com/Jupiter1711/kid-guard), chọn **Code → Download ZIP → Extract All**. Đổi tên thư mục chứa trực tiếp `README.md`, `server` và `agent` thành `kid-guard`, đặt trong `%USERPROFILE%` rồi chạy `cd /d "%USERPROFILE%\kid-guard"`.

Tạo môi trường Python riêng cho server và tạo khóa ký luật. Chỉ cần làm một lần trên máy mới.

```bat
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r server\requirements.txt
.venv\Scripts\python.exe -m server.signing init
dir agent\server_pub.pem
```

Giữ kín `server\data`, nơi chứa khóa riêng và cơ sở dữ liệu. Không cho `be` quyền truy cập thư mục dự án. Bước 4 sẽ chép **khóa công khai** vừa tạo cho Agent. Server tự phục vụ giao diện web và tạo cơ sở dữ liệu SQLite khi chạy lần đầu.

### Bước 3. Mở trang quản lý và thêm trẻ

Chạy hai dòng sau trong **CMD thường của phụ huynh** mỗi lần cần mở lại server, kể cả sau khi khởi động lại Windows.

```bat
cd /d "%USERPROFILE%\kid-guard"
.venv\Scripts\python.exe -m uvicorn server.main:app --host 127.0.0.1 --port 8000
```

Khi thấy `Application startup complete`, **giữ cửa sổ này mở**. Bạn có thể thu nhỏ cửa sổ. Để dừng server, nhấn Ctrl+C.

1. Mở [trang quản lý](http://127.0.0.1:8000) trong Edge hoặc Chrome. Chọn **Đăng ký**, nhập email và mật khẩu riêng ít nhất 10 ký tự, nhập lại rồi bấm **Tạo tài khoản**. Đây là tài khoản của ứng dụng, độc lập với tài khoản Windows.
2. Đăng nhập nếu được yêu cầu. Trong **Thêm con**, nhập tên gọi rồi bấm **Thêm**. Tên hiển thị có thể khác `be`.
3. Chọn **Cấu hình luật** của trẻ. Kiểm tra hạn mức hôm nay và lịch theo giờ Việt Nam. Để thử ngay, hãy cho phép khung giờ hiện tại, đặt hạn mức lớn hơn thời gian đã dùng rồi lưu. Chờ đến bước 5 mới tạo mã ghép.

### Bước 4. Cài Agent bằng quyền quản trị

Mở **cửa sổ CMD thứ hai** bằng **Run as administrator → Yes** với cùng tài khoản phụ huynh. Dùng Python toàn máy, không kích hoạt `.venv`. Kiểm tra trước khi cài.

```bat
cd /d "%USERPROFILE%\kid-guard"
where python
curl.exe --fail http://127.0.0.1:8000/policy
sc.exe query OpenGuardKids
```

Lệnh `curl` phải trả về JSON. Đây chỉ là phép thử kết nối. Trên máy chưa cài, `sc.exe` báo **1060** vì dịch vụ chưa tồn tại. Nếu đã có dịch vụ hoặc thư mục cài cũ, dừng tại đây để kiểm tra bản cài trước.

```bat
set "SRC=%CD%\agent"
python -m pip install -r "%SRC%\requirements.txt"
python -I -c "import win32serviceutil, pystray, PIL, psutil, cryptography, websockets; print('OK')"
```

Khi thấy `OK`, chép các tệp sau vào đúng thư mục và chạy trình cài trong cùng cửa sổ.

```bat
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

Chờ `STATE : 4 RUNNING`. Nếu thấy `START_PENDING`, đợi vài giây rồi chạy lại `sc.exe query OpenGuardKids`. Dòng `qfailure` cho biết Windows sẽ thử mở lại dịch vụ sau 5, 15 và 60 giây nếu gặp sự cố.

### Bước 5. Ghép máy với hồ sơ trẻ

1. Trên trang quản lý, bấm **Tạo mã ghép máy** ở đúng hồ sơ. Mã gồm 8 ký tự, chỉ dùng một lần trong 10 phút.
2. Trong **CMD quản trị** ở bước 4, chạy các lệnh sau.

   ```bat
   cd /d "%ProgramFiles%\OpenGuardKids"
   sc.exe stop OpenGuardKids
   sc.exe query OpenGuardKids
   ```

3. Nếu thấy `STOP_PENDING`, chạy lại lệnh `query` đến khi thấy **STOPPED**. Sau đó chạy `python device.py`.
4. Khi được hỏi **Server**, nhập chính xác **`http://127.0.0.1:8000`** rồi nhấn Enter. Đây là địa chỉ của chính máy Windows đang dùng. Bỏ qua địa chỉ ví dụ `10.0.2.2` dành cho máy ảo. Khi được hỏi **Mã ghép**, nhập mã vừa tạo rồi nhấn Enter. Màn hình sẽ không hiện ký tự khi gõ mã.
5. Công cụ tự khởi động lại dịch vụ. Kiểm tra bằng `sc.exe query OpenGuardKids`, sau đó tải lại trang quản lý. Tên máy phải xuất hiện dưới đúng hồ sơ trẻ. Chờ máy cập nhật trạng thái trước khi chuyển tài khoản. Trong lúc chờ luật có chữ ký hợp lệ đầu tiên, dịch vụ có thể ngắt phiên `be`.

### Bước 6. Kiểm tra và sử dụng hằng ngày

1. Nhấn **Win+L**, chọn `be` và đăng nhập. Dùng **Chuyển người dùng** để giữ phiên phụ huynh và server hoạt động. Nếu đăng xuất phụ huynh, cửa sổ chạy server cũng đóng.
2. Bấm dấu **^** cạnh đồng hồ Windows. Di chuột lên biểu tượng OpenGuard Kids để xem thời gian còn lại. Nhấp phải và chọn **Xem báo cáo của em**. Trang của trẻ phải mở mà không yêu cầu mật khẩu phụ huynh.
3. Từ khay, thử xin thêm 5 phút. Chuyển về tài khoản phụ huynh, mở trang quản lý và duyệt yêu cầu. Quay lại `be` để kiểm tra phản hồi và thời gian mới. Khi đổi lịch hoặc hạn mức, dùng **Cấu hình luật** của đúng trẻ.
4. Sau khi tắt máy và bật lại, đăng nhập phụ huynh, chạy lại **hai lệnh ở bước 3** rồi chuyển sang `be`. Không cần cài lại hoặc ghép lại. Nếu server tắt, máy đã nhận luật vẫn áp dụng luật đã lưu nhưng không nhận thay đổi mới.

Để gỡ Agent, làm theo [hướng dẫn gỡ cài đặt](#gỡ-cài-đặt-bằng-mật-khẩu-phụ-huynh). Việc gỡ Agent không xóa server hay dữ liệu của phụ huynh.

### Xử lý lỗi thường gặp

| Hiện tượng | Cách xử lý |
|---|---|
| CMD không tìm thấy tệp | Chạy `echo %CD%`. Bước 2–3 cần thư mục có `server` và `agent`. Bước 5 cần `%ProgramFiles%\OpenGuardKids`. |
| Không mở được trang quản lý | Kiểm tra cửa sổ ở bước 3. Nếu cổng 8000 đang bận, dùng `netstat -ano \| findstr :8000` để xác định tiến trình. Không mở thêm server nếu đã có một phiên chạy đúng. |
| Báo thiếu pywin32 hoặc không đăng ký được khay | Mở CMD quản trị mới, kiểm tra `where python` và chạy lại phép thử import ở bước 4 bằng Python toàn máy. |
| Dịch vụ không chạy | Mở **Event Viewer → Windows Logs → Application** và **System**, tìm lỗi cùng thời điểm cài. Kiểm tra đường dẫn cài và tài khoản `be`. |
| Mã hết hạn hoặc nhập sai | Nếu máy chưa ghép, tạo mã mới, kiểm tra trạng thái dịch vụ và dừng dịch vụ trước khi chạy lại `python device.py`. |
| Máy đã ghép nhưng trẻ bị ngắt phiên | Kiểm tra server đang chạy, lịch hôm nay, hạn mức và khóa `server_pub.pem` đã chép ở bước 4. Xem [xử lý khi chưa nhận luật](#ghép-đôi-service-với-api-v1). |
| Thiếu biểu tượng khay | Trong phiên trẻ, kiểm tra `whoami` rồi đăng xuất và đăng nhập lại `be`. Phụ huynh kiểm tra tác vụ bằng `schtasks /Query /TN OpenGuardKidsTray` trong CMD quản trị. |

## Cấu trúc

```
agent/       Agent chạy trên máy của con (Windows)
server/      Server FastAPI
dashboard/   Giao diện cho phụ huynh
tests/       Kiểm thử tự động
docs/        Báo cáo, đặc tả API, PRIVACY, THREATMODEL
demo/        Video demo
```

## Tùy chọn cho người thử nghiệm

Các phần dưới dành cho thử nghiệm hoặc phát triển. Nếu đã hoàn tất bước 6 thì có thể sử dụng ngay. Để chạy các lệnh Python của server trên Windows, mở CMD thường tại thư mục dự án và chạy `.venv\Scripts\activate.bat`. Chỉ tạo dữ liệu demo trong môi trường thử riêng vì mật khẩu mẫu được công khai.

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

## Thử Agent riêng trong máy ảo VirtualBox

Đây là cấu hình phòng thực hành tùy chọn. Máy chủ có thể chạy Windows hoặc Ubuntu. Với Ubuntu, từ gốc dự án chạy các lệnh sau trong môi trường thử cô lập.

```bash
python3.11 -m venv .venv
.venv/bin/python -m pip install -r server/requirements.txt
.venv/bin/python -m server.seed
.venv/bin/python -m uvicorn server.main:app --host 127.0.0.1 --port 8000
```

Dùng mạng NAT và Guest Additions. Chỉ chia sẻ bản sao mã nguồn thử nghiệm sạch, chỉ đọc, tên `ogk`, không chứa `server/data` hay khóa riêng. Trong VM Windows, kiểm tra bằng `curl.exe --fail http://10.0.2.2:8000/policy`.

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

## Vận hành dịch vụ trên Windows 10 và 11

Xem [bước 4](#bước-4-cài-agent-bằng-quyền-quản-trị) để cài mới. Chỉ chạy service từ thư mục cài trong Program Files mà trẻ không có quyền sửa.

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

Với bản cài trên một máy Windows, xem [bước 5](#bước-5-ghép-máy-với-hồ-sơ-trẻ). Nếu thử API bằng Swagger, tạo mã ghép riêng cho mỗi lần thử.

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
