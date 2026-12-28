# Tự làm Windows Agent cho OpenGuard Kids

Bạn sẽ dùng Ubuntu để sửa mã và chạy server, dùng Windows 11 trong VirtualBox để quan sát Agent từ tài khoản trẻ. Nội dung dựa trên nhánh `mini_demo` tại `680b45a`. Ở mỗi buổi, hãy dự đoán kết quả trước khi chạy, ghi lại kết quả thực tế và giải thích nếu hai kết quả khác nhau.

## Buổi 1 — Nhìn thấy thay đổi từ dashboard đi vào policy

1. Trong Terminal Ubuntu, tạo một thư mục thực hành mới. Các lệnh chỉ chép mã server và template. Khi lưu lần đầu, server sẽ tạo tệp `server/data/policy.json` riêng trong thư mục tạm. Giữ Terminal này cho cả ba buổi.

   ```bash
   cd ~/Documents/MMT_DuAnCamDocTruyenGay/kid-guard
   ogk_repo="$PWD"
   ogk_lab=$(mktemp -d)
   mkdir -p "$ogk_lab/server" "$ogk_lab/dashboard"
   cp server/main.py "$ogk_lab/server/"
   cp -r dashboard/templates "$ogk_lab/dashboard/"
   cd "$ogk_lab"
   "$ogk_repo/.venv/bin/python" -m uvicorn server.main:app --host 127.0.0.1 --port 8011
   ```

2. Đợi Uvicorn báo đang lắng nghe tại cổng 8011 trước khi mở <http://127.0.0.1:8011/> và <http://127.0.0.1:8011/policy>. Nếu cổng đã bận, xác định và dừng bản thực hành cũ của mình trước khi tiếp tục. Đổi quota từ 15 sang 16 ở dashboard thực hành, tải lại JSON sau mỗi lần lưu và ghi lại phiên bản.

3. Mở [server/main.py](../server/main.py), tìm hàm xử lý `POST /`, đánh dấu dòng tăng `version` và dòng lưu tệp. Tự giải thích vì sao tải lại `GET /policy` nhiều lần vẫn cho cùng phiên bản.

**Đạt khi** bạn đọc được quota vừa lưu ở tab JSON và chỉ được nơi tạo ra thay đổi đó trong mã nguồn.

## Buổi 2 — Tạo VM và xem Agent nhận luật

1. Trên Ubuntu, mở **VirtualBox** và chọn **New**. Chọn ISO Windows 11 x64 từ [Microsoft](https://www.microsoft.com/software-download/windows11), đặt tên VM `OGK_Windows`. Chọn cấu hình Windows 11 với EFI, TPM 2.0, 2 CPU, 4 GiB RAM, ổ đĩa động 80 GiB và Adapter 1 dùng **NAT**. Hoàn tất trình cài đặt. Bạn có thể bỏ qua cài đặt tự động của VirtualBox để tự đi qua các màn hình Windows.
2. Trong **Settings → Accounts → Other users** của Windows, chuẩn bị `phuhuynh` thuộc nhóm Administrators và `be` là Standard User. Giữ thông tin đăng nhập quản trị để quay lại sau bài khóa phiên. Trong tài khoản quản trị, cài Python 3.11 cho mọi người dùng và thêm Python vào PATH. Mở CMD mới dưới tài khoản `be`, chạy `python --version` và `python -m tkinter`. Đóng cửa sổ Tkinter khi thấy nó xuất hiện.
3. Giữ server Ubuntu đang chạy. Dùng trình duyệt **trong Windows** mở `http://10.0.2.2:8011/policy`. Ghi lại `version`, đối chiếu với tab JSON ở Ubuntu. Nếu Ubuntu đọc được còn Windows báo lỗi kết nối, kiểm tra Adapter 1 là NAT. Với VirtualBox 7.2, tắt hẳn VM, chạy lệnh dưới trên **Ubuntu** để NAT truy cập loopback của host, rồi mở lại VM.

   ```bash
   VBoxManage modifyvm "OGK_Windows" --nat-localhostreachable1=on
   ```

4. Vào phiên `phuhuynh`. Trong menu của cửa sổ VM, chọn **Devices → Insert Guest Additions CD Image**, mở ổ CD trong Windows, chạy `VBoxWindowsAdditions.exe` rồi khởi động lại VM. Trong **Settings → Shared Folders** của VirtualBox, thêm **chính thư mục repo chứa README.md**, đặt tên chia sẻ `ogk` và chọn **Read-only**. Trong File Explorer của Windows, mở `\\VBoxSvr\ogk` và tìm thư mục `agent`.
5. Trong VM thử, đăng nhập `be`. Nếu Agent demo khác đang chạy trong phiên này, dừng nó từ CMD của nó bằng Ctrl+C trước khi thử. Mở CMD thường, tạo thư mục riêng cho mã và state của lần thử. Ghi lại đường dẫn cuối cùng để dùng lại khi mở CMD mới.

   ```bat
   set "OGK_LAB=%LOCALAPPDATA%\OGK-lab-%RANDOM%-%RANDOM%"
   mkdir "%OGK_LAB%"
   cd /d "%OGK_LAB%"
   copy "\\VBoxSvr\ogk\agent\agent.py" .
   copy "\\VBoxSvr\ogk\agent\time_policy.py" .
   set "OGK_SERVER=http://10.0.2.2:8011"
   echo %CD%
   python agent.py
   ```

6. Ghi lại phiên bản ghi trên cửa sổ Agent. Ở dashboard Ubuntu, đổi quota sang 20 phút, bấm lưu và quan sát Windows trong khoảng 10–15 giây. Nhấn F5 trên tab JSON trong VM, rồi so sánh dòng **phút hôm nay** và phiên bản luật trên Agent. Đồng hồ đếm ngược còn trừ cả thời gian bạn đã dùng trong ngày.

**Đạt khi** bạn chỉ được cả ba nơi có cùng phiên bản mới gồm dashboard, JSON trong VM và cửa sổ Agent. Nếu chỉ cửa sổ Agent hiển thị bản cũ, đọc `fetch_policy()` và kiểm tra giá trị `OGK_SERVER` trong CMD của `be`. Tắt VM và tạo snapshot `mini-demo-ok` để có điểm quay về cho các buổi sau.

## Buổi 3 — Giải thích hành vi của bản demo

Mở [agent/agent.py](../agent/agent.py). Theo dõi đường đi từ `fetch_policy()` qua `poll_loop()` đến `tick()` và `enforce()`. Với mỗi hàm, ghi một dòng về dữ liệu đầu vào và thay đổi mà người dùng nhìn thấy.

| Tự làm trong VM | Dự đoán rồi kiểm tra |
| --- | --- |
| Nhấn Ctrl+C ở Terminal chạy server thực hành 8011, chờ hơn một lần lấy luật, rồi chạy lại dòng Uvicorn của buổi 1 ngay tại thư mục tạm đó. | Agent báo mất kết nối, tiếp tục áp dụng luật đã có, sau đó báo đã kết nối lại. |
| Cho Agent chạy ít nhất 10 giây, dừng bằng Ctrl+C trong CMD của `be`. Gõ `type state.json` rồi chạy lại `python agent.py` trong cùng CMD. | So sánh `used_seconds` trước và sau lần khởi động. Nếu tệp chưa xuất hiện, đọc cách `save_state()` xử lý lỗi ghi và kiểm tra thư mục hiện hành bằng `cd`. |
| Đặt quota 3 phút và dùng chuột hoặc bàn phím trong VM. Ghi giờ báo hết quota, giờ khóa lần đầu và thời gian khóa lại khi đăng nhập. | Bản demo trừ cả phần đã dùng, dừng đếm khi máy khóa hoặc đã idle 5 phút, cho 60 giây lưu bài trước lần khóa đầu. Đối chiếu ba mốc với `time_policy.grace_seconds` và `RELOCK_SECONDS`. |

Nếu mở CMD mới, dùng `cd /d` vào đúng đường dẫn đã ghi ở buổi 2 và đặt lại `set "OGK_SERVER=http://10.0.2.2:8011"` trước khi chạy Agent. Tệp `state.json` nằm cạnh bản `agent.py` trong thư mục thực hành của `be`.

Sau phép thử khóa, dùng dashboard thực hành **http://127.0.0.1:8011/** để tăng quota lên cao hơn số phút đã dùng, giữ server chạy và chờ Agent đồng bộ khoảng 10–15 giây rồi đăng nhập lại vào `be`.

**Đạt khi** bạn giải thích được vì sao sửa quota, mất mạng và khởi động lại cho ba kết quả khác nhau. Hỏi nhóm trước buổi 5 xem tiêu chí “quota 3 phút khóa đúng hạn” tính đến mốc báo hết quota hay mốc khóa sau ân hạn.

## Buổi 4 — Tự viết Windows Service tối thiểu

1. Xem [hướng dẫn pywin32](https://github.com/mhammond/pywin32) và khái niệm [dịch vụ và phiên tương tác trên Windows](https://learn.microsoft.com/en-us/windows/win32/services/interactive-services). Vẽ hai ô trên giấy: dịch vụ chạy dưới LocalSystem và giao diện chạy trong phiên `be`. Đặt việc giữ quota, policy và ghi trạng thái ở ô dịch vụ. Đặt hiển thị và thông báo ở ô giao diện.
2. Trong bản repo trên Ubuntu, tự viết dịch vụ thử chỉ ghi thời điểm bắt đầu và kết thúc. Dùng sự kiện dừng để vòng chờ thoát. Cài pywin32 vào Python dùng để chạy service trong VM. Đồng bộ mã, đăng ký dịch vụ thử dưới tài khoản quản trị, rồi quan sát Start/Stop trong `services.msc`.
3. Cấu hình khởi động cùng Windows và recovery theo phân công. Trong VM có snapshot, kiểm tra riêng lần **Stop chủ động**, lần tiến trình **gặp lỗi thử** và lần khởi động lại Windows. Ghi trạng thái và mốc thời gian trong Event Viewer. Sau khi vòng đời đạt, chuyển phần lấy luật và lưu trạng thái sang service. Kiểm tra service đọc/ghi được dữ liệu sau khi reboot.
4. Khi tách `tick()`, chú ý dữ liệu idle đầu vào thuộc phiên tương tác. `GetLastInputInfo` gọi trong Session 0 sẽ đo sai phiên cho bài này. Thiết kế việc lấy tín hiệu hoạt động từ phiên `be`, đồng thời để một nơi duy nhất trong service cộng số giây. Đóng rồi mở giao diện để kiểm tra bộ đếm vẫn đúng.

**Đạt khi** bạn chỉ ra bằng log lần service chạy trước khi đăng nhập, lần dừng sạch và lần recovery hoạt động. Trước khi chạy mã dưới LocalSystem, đặt mã và cấu hình đặc quyền tại đường dẫn chỉ quản trị viên được sửa. Tài khoản trẻ chỉ cần quyền sử dụng giao diện.

## Buổi 5 — Tự viết quy tắc quota và lịch tuần

1. Mở mục `time` trong [hợp đồng API](API.md). Vẽ 7 hàng ứng với thứ Hai đến Chủ nhật và 48 cột ứng với các khoảng nửa giờ. Tô hai ô liền nhau bằng hai giá trị khác nhau. Tự tính chỉ số ô cho 08:29 và 08:30.
2. Trước khi nối vào service, viết một hàm nhận thời điểm, policy và số giây đã dùng, trả về quyết định kèm lý do. Chạy hàm với thời điểm bạn truyền vào theo giờ Việt Nam. Việc đổi ngày, chọn quota cuối tuần và so sánh số giây đã dùng phải có ví dụ cụ thể.
3. Viết các ca kiểm tra bên dưới trước khi nối hàm vào vòng chạy của Agent. Gắn bộ đếm với quy tắc tính thời gian hoạt động đã quan sát ở buổi 3. Khi đổi luật trong ngày, giữ lại số giây đã dùng.

| Dữ liệu tự đặt | Kết quả cần quan sát |
| --- | --- |
| Thứ Sáu và thứ Bảy cùng giờ, hai quota khác nhau | Chọn đúng quota của từng ngày |
| Cùng ngày, 08:29 ở ô cho phép và 08:30 ở ô cấm | Quyết định đổi đúng tại ranh giới |
| Đã dùng 179 rồi 180 giây với quota 3 phút | Nhận diện mốc hết quota đúng giây, xử lý ân hạn theo mốc nhóm đã chốt |
| 23:59 và 00:00 hôm sau theo giờ Việt Nam | Chuyển ngày và bắt đầu bộ đếm ngày mới |
| Vẫn còn quota nhưng đang ở khung cấm | Nhận diện ngoài lịch và thực thi trong 5 giây theo phân công |

**Đạt khi** chạy lại các ví dụ luôn được cùng kết quả mà không cần ngồi chờ qua nửa đêm. Trong Sprint 1, tiếp tục hỗ trợ policy demo gồm `quota_minutes`. Tập xử lý cấu trúc mới bằng policy mẫu của nhóm.

## Buổi 6 — Tự nối tray với service và khóa đúng phiên

1. Tự làm tray với `pystray` trong phiên `be`. Trước tiên cho nó hiển thị thời gian còn lại và phiên bản luật từ một bản trạng thái mẫu. Sau đó đọc trạng thái service qua HTTP trên `127.0.0.1` như phân công. Chỉ trả các trường cần hiển thị, xác thực token và kiểm tra cả trường hợp thiếu hoặc sai token. Hiện trạng thái mất kết nối nếu service dừng.
2. Quan sát danh sách phiên trong VM bằng `query session` từ tài khoản quản trị. Trước khi dùng `WTSDisconnectSession`, cho service ghi vào log phiên mà bạn dự định ngắt. So sánh ID với phiên đang đăng nhập của `be`. Thử cả khi đổi sang `phuhuynh`; service chỉ được thực thi trên phiên đã xác định thuộc tài khoản được quản lý.
3. Trong VM, lưu công việc đang mở rồi thử hết giờ, đăng nhập lại và đổi người dùng. Quan sát riêng mốc khóa đầu và khóa lại. Dùng menu tray để kiểm tra lý do mà người dùng nhìn thấy.

**Đạt khi** thiếu token bị từ chối, mở lại tray không đặt lại bộ đếm, đăng nhập lại khi đã hết giờ bị khóa tiếp trong 5 giây và phiên phụ huynh tiếp tục sử dụng được.

## Buổi 7 — Tự nhận diện ứng dụng theo tên và SHA-256

1. Dùng một chương trình thử do bạn tạo trong VM. Tính hash từ PowerShell bằng `Get-FileHash -Algorithm SHA256 .\demo.exe`. Lưu tên, hash, nhãn và hành động vào policy thử theo mục `apps` của hợp đồng API.
2. Tự viết phần đối chiếu và thử trước bằng bảng dưới. Ghi lại lý do khớp. Khi đã khớp đúng, nối quyết định vào phần xử lý ứng dụng **của phiên trẻ**. Giải thích lý do bằng nhãn luật trong giao diện.

| Chương trình thử | Kết quả |
| --- | --- |
| Tên khớp luật chặn theo tên, luật có hash `null` | Khớp tên |
| Cùng tệp, đổi sang tên khác, hash khớp luật chặn | Khớp SHA-256 |
| Chương trình thử khác, cả tên lẫn hash đều khác | Tiếp tục chạy |
| Mẫu bị chặn đang chạy trong phiên phụ huynh | Nằm ngoài phạm vi thực thi của Agent trẻ |

**Đạt khi** trong VM, chương trình thử bị chặn ở đúng phiên kể cả sau khi đổi tên, tray hiển thị lý do và ứng dụng ngoài luật tiếp tục chạy.

## Buổi 8 — Kiểm policy có chữ ký với Thắng

1. Xin bộ mẫu của nhóm gồm policy, chữ ký Ed25519 và khóa công khai. Đọc mục 2 của [docs/API.md](API.md). Tự tạo đúng dãy byte UTF-8 theo quy tắc JSON trong đặc tả, rồi kiểm chữ ký trên bản mẫu nguyên vẹn.
2. Từ một policy tốt đang dùng, thử riêng bốn ca: bản mới hợp lệ, một trường bị đổi sau khi ký, policy được ký hợp lệ cho trẻ khác và policy cũ có chữ ký hợp lệ. Hai ca cuối cần mẫu được ký đúng để việc từ chối thật sự kiểm tra `child_id` và `version`. Ghi lý do chấp nhận hoặc từ chối cùng phiên bản còn hiệu lực sau mỗi lần.
3. Dùng bộ mẫu để học, sau đó đối chiếu với server của Thắng khi API mới sẵn sàng. `GET /policy` của demo phục vụ Sprint 1. Hợp đồng dự kiến Agent chuyển sang heartbeat và `GET /api/v1/policy` ở Sprint 2.

**Đạt khi** Agent áp dụng mẫu đúng, giữ policy tốt sau cả ba mẫu bị từ chối và vẫn đọc được trạng thái tốt sau khi khởi động lại.
