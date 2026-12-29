# Phụ lục Kỹ thuật Mạng M3 — Phân tích & Thực nghiệm 9 Kỹ thuật Vượt rào (Bypass Analysis)

> **Phân hệ**: Lọc Website, Hệ thống Mạng & Bảo vệ Tiến trình (`agent/dns_proxy.py`, `agent/dns_guard.py`, `agent/service.py`, `agent/apps.py`, `agent/install-service.cmd`)
> **Môi trường kiểm chứng**: Máy ảo `OGK-Win11` (Windows 11 Enterprise Evaluation x64 trên VirtualBox NAT `10.0.2.15`, DNS Upstream `10.0.2.3:53`), thử nghiệm trực tiếp từ tài khoản trẻ **`be` (Standard User)** trong khi dịch vụ chạy dưới quyền **`NT AUTHORITY\SYSTEM` (`LocalSystem`)**.

---

## 1. Mô hình phân tầng các mặt phẳng vượt rào

Trong môi trường quản lý máy tính gia đình, chính người dùng ngồi trước bàn phím (trẻ em lớn hoặc thiếu niên tò mò công nghệ) có quyền truy cập tương tác cục bộ vào máy trạm. Các nỗ lực vượt qua bộ lọc của **OpenGuard Kids** được phân loại thành **3 tầng tấn công từ nông đến sâu** (tổng cộng **09 kỹ thuật**, vượt mức tối thiểu 07 kỹ thuật của đề bài):

```mermaid
flowchart TB
    subgraph L1["Tầng A: Giao thức Mạng & Phân giải Tên miền (5 kỹ thuật)"]
        B1["KT1: Đổi DNS thủ công / Rò rỉ nhánh IPv6"]
        B2["KT2: DNS over HTTPS (DoH - TCP/UDP 443)"]
        B3["KT3: DNS over TLS / QUIC (DoT/DoQ - 853)"]
        B4["KT4: Truy cập trực tiếp bằng Địa chỉ IP"]
        B5["KT5: Phần mềm VPN / Proxy / Tiện ích trình duyệt"]
    end

    subgraph L2["Tầng B: Tiến trình & Phân quyền Hệ điều hành (2 kỹ thuật)"]
        B6["KT6: Kết thúc tiến trình (taskkill) / Dừng Service"]
        B7["KT7: Chuyển sang tài khoản Windows khác"]
    end

    subgraph L3["Tầng C: Khởi động Hệ thống & Vật lý (2 kỹ thuật)"]
        B8["KT8: Khởi động Windows Safe Mode"]
        B9["KT9: Khởi động hệ điều hành khác từ USB Live"]
    end

    L1 -->|"Chặn bởi dns_proxy.py + dns_guard.py + apps.py"| L2
    L2 -->|"Chặn bởi LocalSystem ACL + SCM Recovery + TrayWatch"| L3
    L3 -->|"Giới hạn phần mềm OS -> Cần UEFI/BIOS Password + BitLocker"| EndNode["Ranh giới tin cậy phần cứng"]
```

> **Nguyên tắc đạo đức xuyên suốt (Mục 3 Đặc tả)**: OpenGuard Kids **tuyệt đối không** dùng rootkit, không ẩn tiến trình/dịch vụ, không can thiệp khóa `SafeBoot` kiểu mã độc. Mọi cơ chế chống vượt rào đều dựa trên các cơ chế quản trị minh bạch, chính thống của Windows (Standard User UAC, Windows Service `LocalSystem`, Windows Defender Firewall, Group Policy Registry và NTFS ACL).

---

## 2. Bảng tổng hợp 9 kỹ thuật vượt rào, thử nghiệm thực tế & mức độ phòng thủ

| Mã | Kỹ thuật vượt rào | Cơ chế qua mặt bộ lọc đơn giản | Thử nghiệm thực tế trên `OGK-Win11` (tài khoản `be`) | Cơ chế đối phó trong OpenGuard Kids | Trạng thái & Giới hạn trung thực |
| :-: | :--- | :--- | :--- | :--- | :--- |
| **KT1** | **Đổi DNS thủ công & Rò rỉ nhánh IPv6** | Đổi DNS card mạng sang `8.8.8.8`, dùng `nslookup domain 8.8.8.8`, hoặc hệ điều hành ưu tiên hỏi DNS qua IPv6 RDNSS (`fd17:...::3`). | • `netsh interface ip set dns ...` từ `be` → báo `The requested operation requires elevation`.<br>• `nslookup example.com 8.8.8.8` → bị Firewall chặn `DNS request timed out`.<br>• Bắt gói Wireshark xác nhận cả IPv4 `127.0.0.1` và IPv6 `::1` đều đi vào Proxy. | • Phân quyền `be` là Standard User.<br>• `dns_proxy.py` lắng nghe Dual-Stack `127.0.0.1:53` + `[::1]:53`.<br>• `dns_guard.py` đặt DNS Loopback hai ngăn xếp + luồng riêng `ogk-dns-watchdog` gọi `ensure_loopback_dns()` định kỳ (kể cả ở `sync_mode="external"`) + luật Firewall `OGK-Block-Bypass-DNS-UDP-53`, `OGK-Block-Bypass-DNS-TCP-53` (ngoại lệ `OGK-Allow-Agent-DNS-UDP`, `OGK-Allow-Agent-DNS-TCP`) dựa trên `compute_blocked_dns_remote_ips`. | **Đã chặn triệt để** đối với tài khoản chuẩn `be`. |
| **KT2** | **DNS over HTTPS (DoH)** | Trình duyệt bọc truy vấn DNS trong HTTPS cổng `443` gửi tới `dns.google` / `cloudflare-dns.com`, bỏ qua cổng `53` của OS. | • Mở `edge://settings/privacy` và `chrome://settings/security` trên phiên `be` → mục *Use secure DNS* bị khóa mờ (*Managed by your organization*).<br>• `nslookup use-application-dns.net` → trả `Non-existent domain (NXDOMAIN)`.<br>• `nslookup dns.google` → trả Sinkhole `127.0.0.2`. | Phòng thủ 3 lớp trong `dns_guard.py` & `dns_proxy.py`:<br>1. Khóa Registry `HKLM\SOFTWARE\Policies` tắt DoH trên Edge, Chrome, Firefox.<br>2. Trả `NXDOMAIN (RCODE=3)` cho canary `use-application-dns.net` & `_dns.resolver.arpa`.<br>3. Chặn phân giải 15 điểm cuối `DOH_ENDPOINTS`. | **Đã chặn trên Edge/Chrome/Firefox**. *Giới hạn:* Trình duyệt lạ tự viết không đọc Policy HKLM và hardcode sẵn IP DoH (ví dụ `https://1.1.1.1/dns-query`) có thể lọt nếu chưa chặn IP DoH ở Firewall. |
| **KT3** | **DNS over TLS / QUIC (DoT / DoQ)** | Ứng dụng gửi truy vấn DNS mã hóa TLS/QUIC qua cổng chuyên dụng `853` tới `1.1.1.1:853` hoặc `8.8.8.8:853`. | Từ PowerShell của `be`: `Test-NetConnection 1.1.1.1 -Port 853` → kết nối bị từ chối ngay tại máy trạm (`TcpTestSucceeded : False`). | `dns_guard.py` tạo 2 luật Windows Firewall Outbound (`OGK-Block-DoT-TCP-853` và `OGK-Block-DoT-UDP-853`) khóa toàn bộ lưu lượng đi ra cổng `TCP/853` và `UDP/853`. | **Đã chặn triệt để** toàn hệ thống trên cổng chuẩn `853`. |
| **KT4** | **Truy cập trực tiếp bằng Địa chỉ IP** | Gõ thẳng `http://<IP>` hoặc `https://<IP>` vào trình duyệt để không phát sinh truy vấn DNS. | • Thử mở IP Anycast của một trang dùng CDN Cloudflare qua trình duyệt → máy chủ trả lỗi `403 Direct IP access not allowed` hoặc trình duyệt chặn đỏ `NET::ERR_CERT_COMMON_NAME_INVALID`.<br>• Với máy chủ HTTP trần không dùng Virtual Host (ví dụ IP tĩnh riêng): kết nối TCP đi thẳng không qua DNS Proxy. | Không can thiệp gói TCP L3/L4 trong Python để bảo toàn hiệu năng và tuân thủ NT2. Dựa vào rào cản tự nhiên của TLS SAN/SNI và Virtual Hosting trên web hiện đại. | **Hạn chế một phần (Giới hạn kiến trúc DNS).** Các dịch vụ chạy trên IP chuyên biệt dùng HTTP trần hoặc tự bỏ qua lỗi chứng chỉ TLS vẫn kết nối được nếu không bổ sung luật chặn IP ở Firewall/WFP. |
| **KT5** | **VPN / Proxy / Tiện ích mở rộng (Extensions)** | Bọc toàn bộ lưu lượng vào đường hầm VPN hoặc thông qua Web Proxy / Browser Extension. | • Chạy bộ cài VPN (`.msi`/`.exe`) trên phiên `be` → bị UAC chặn vì không có quyền cài TAP/TUN driver.<br>• Chạy tệp thực thi `.exe` bị cấm (kể cả khi đổi tên tệp) → bị `apps.py` phát hiện qua mã băm **SHA-256**, tắt tiến trình trong ~1s và hiện thông báo khay. | • Standard User không cài được driver mạng ảo VPN.<br>• `agent/apps.py` quét tiến trình phiên `be`, đối chiếu tên + **SHA-256** để chặn bản VPN/Tor portable.<br>• Danh mục `categories.csv` / `blocked_domains` chặn tên miền các dịch vụ Web Proxy đã biết. | **Chặn tốt ứng dụng VPN cài đặt & portable trong danh sách.** *Giới hạn:* Tiện ích Proxy cài trong trình duyệt hoặc trang Web Proxy mới chưa có trong danh mục vẫn có thể lọt nếu chưa khóa `ExtensionInstallBlocklist` trong Group Policy. |
| **KT6** | **Kết thúc tiến trình (`taskkill`) / Dừng Service** | Dùng Task Manager hoặc CMD tắt Agent/DNS Proxy để vô hiệu hóa kiểm soát. | • Trên phiên `be`, chạy `sc.exe stop OpenGuardKids` và `taskkill /F /PID <service_pid>` → đều bị từ chối `Access is denied (Error 5)`.<br>• Tắt tiến trình khay `tray.py` của `be` → Service tự mở lại qua Task Scheduler; ép tắt 3 lần trong 120s → Service ngừng thu thập log (NT1), **vẫn giữ chặn DNS/App/Quota** và ghi cảnh báo `tray_failure`. | • Service `OpenGuardKids` chạy ở `Session 0` dưới quyền `LocalSystem`.<br>• Cấu hình SCM Recovery (`install-service.cmd`) tự khởi động lại sau `5s / 15s / 60s` nếu tiến trình sập.<br>• `TrayWatch` giám sát nhịp tim khay theo đúng nguyên tắc **NT1**. | **Đã chặn triệt để** từ tài khoản chuẩn `be`. Chỉ quản trị viên (`phuhuynh`) biết mật khẩu Admin mới dừng/gỡ được dịch vụ hợp pháp. |
| **KT7** | **Đăng nhập bằng Tài khoản Windows khác** | Tạo user mới hoặc đăng nhập sang tài khoản khác trên cùng máy tính để thoát giám sát. | • Từ `be`, chạy `net user hacker 123456 /add` → bị chặn `System error 5 has occurred. Access is denied`.<br>• Màn hình đăng nhập yêu cầu mật khẩu riêng khi chọn `phuhuynh`.<br>• Thử phân giải DNS từ phiên khác khi Service đang chạy → cổng `127.0.0.1:53` & Firewall D11 vẫn áp dụng toàn máy. | • Quyền Standard User không thể tạo/kích hoạt tài khoản khác.<br>• Cấu hình DNS Loopback và Firewall D11 tác động ở mức **System-wide** cho mọi phiên trên máy.<br>• Dữ liệu `%ProgramData%\OpenGuardKids` được khóa ACL (`protect_data.py`) chỉ cho `SYSTEM` và `Administrators`. | **An toàn khi phụ huynh giữ bí mật mật khẩu Admin.** *Giới hạn:* Bộ đếm giờ phiên trong `service.py` hiện gắn với tài khoản trẻ `be`; nếu máy có nhiều trẻ dùng nhiều user Windows riêng thì cần mở rộng cấu hình danh sách user theo hồ sơ. |
| **KT8** | **Khởi động vào Windows Safe Mode** | Khởi động chế độ an toàn để Windows không nạp các dịch vụ bên thứ ba như `OpenGuardKids`. | Khi vào *Safe Mode with Networking* dưới tài khoản `be`: dịch vụ `OpenGuardKids` không chạy, **nhưng** card mạng vẫn đang lưu cấu hình DNS tĩnh `127.0.0.1` / `::1` từ trước và `be` không có quyền Admin để sửa lại DNS nên trình duyệt không phân giải được tên miền thông thường. | Không can thiệp khóa `SafeBoot` (tuân thủ quy định cấm hành vi kiểu mã độc và giữ kênh cứu hộ hệ thống cho phụ huynh). Tận dụng trạng thái DNS tĩnh Loopback không thể sửa bởi Standard User. | **Hạn chế tự nhiên ở tầng OS.** Nếu vào *Safe Mode with Networking* và truy cập bằng IP trực tiếp hoặc công cụ tự mang DNS riêng (do Firewall cũng không nạp đầy đủ trong Safe Mode), trẻ vẫn có thể ra mạng hạn chế. Khuyến nghị khóa WinRE / BitLocker. |
| **KT9** | **Boot từ USB Live OS (Ubuntu / WinPE)** | Cắm USB chứa hệ điều hành khác, boot trực tiếp từ BIOS/UEFI để bỏ qua hoàn toàn Windows 11 và đọc/sửa ổ đĩa `C:`. | Khi boot từ ISO/USB bên ngoài trước khi Windows khởi động: toàn bộ dịch vụ Windows không tồn tại; nếu ổ `C:` không bật BitLocker thì hệ điều hành trên USB có thể truy cập hệ thống tệp NTFS. | Nếu trẻ chỉnh giờ BIOS trong lúc boot ngoài, khi vào lại Windows `Clock.detect_change()` đối chiếu giờ Server qua Heartbeat sẽ phát hiện lệch `> 120s` và báo sự kiện `clock_changed`. | **Ngoài biên bảo vệ của mọi phần mềm cấp OS.** *Biện pháp bắt buộc ở tầng phần cứng (nêu trong hướng dẫn triển khai cho phụ huynh):* Đặt mật khẩu UEFI/BIOS, tắt USB Boot và bật mã hóa ổ đĩa **BitLocker + Secure Boot (TPM 2.0)**. |

---

## 3. Phân tích chuyên sâu bài học thực nghiệm tiêu biểu trên `OGK-Win11`

### 3.1. Phát hiện và vá lỗ hổng rò rỉ IPv6 DNS (`KT1`) bằng Wireshark
Trong quá trình kiểm thử thực tế Sprint 1 trên máy ảo `OGK-Win11`, khi script đời đầu chỉ gán DNS IPv4 về `127.0.0.1` và chỉ mở socket `AF_INET`, ảnh chụp Wireshark đã phơi bày một đường vòng ngầm rất điển hình của Windows 11 hiện đại:
- Dịch vụ `Dnscache` của Windows 11 áp dụng thuật toán *Happy Eyeballs / Multi-homed DNS*: thấy giao diện IPv6 NAT có sẵn máy chủ DNS `fd17:625c:f037:2::3`, Windows gửi song song truy vấn DNS qua nhánh IPv6 và nhận được IP thật của trang bị chặn mà không hề đi qua `127.0.0.1:53`!
- **Cách khắc phục triệt để trong mã nguồn hiện tại**:
  1. Trong [`agent/dns_proxy.py`](../agent/dns_proxy.py): Hàm `bind_dns_sockets()` mở đồng thời cả socket `AF_INET` (`127.0.0.1:53`) và `AF_INET6` (`[::1]:53` với cờ `IPV6_V6ONLY=1`).
  2. Trong [`agent/dns_guard.py`](../agent/dns_guard.py): Đặt DNS tĩnh cho cả họ `ipv4` (`127.0.0.1`) lẫn `ipv6` (`::1`), kết hợp tính toán tập dải CIDR bù trừ `compute_blocked_dns_remote_ips(upstream_ip)` để khóa Firewall cổng `53` đối với mọi máy chủ DNS bên ngoài.

![Wireshark bắt gói rò rỉ DNS qua IPv6 RDNSS trên OGK-Win11](images/08_m3_wireshark_ipv6_dns_leak.jpg)

*Hình M3.1 — Bắt gói Wireshark ghi nhận Windows 11 gửi truy vấn `A example.com` thẳng tới DNS IPv6 `fd17:625c:f037:2::3` trước khi áp dụng Dual-Stack Loopback (`127.0.0.1` + `::1`) và luật Firewall D11.*

### 3.2. Phối hợp ba lớp chặn DoH (`KT2`) và chặn bản ghi `HTTPS RR (QTYPE=65)`
Trình duyệt Chromium/Firefox hiện đại không chỉ dùng DoH cấu hình sẵn mà còn hỗ trợ nâng cấp tự động thông qua bản ghi DNS **`HTTPS` (`SVCB/HTTPS`, `QTYPE = 65`, RFC 9460)** — bản ghi này có thể đính kèm gợi ý `alpn="h3"` và địa chỉ IP thẳng trong phần dữ liệu DNS, giúp trình duyệt lách qua bản ghi `CNAME` của SafeSearch.
- Trong [`agent/dns_proxy.py`](../agent/dns_proxy.py): Đối với cả tên miền bị chặn lẫn tên miền nằm trong bảng `SAFESEARCH_TARGETS` (`www.google.com`, `www.youtube.com`, `www.bing.com`...), mọi truy vấn `QTYPE = 65` đều bị cắt ngắn thành phản hồi hợp lệ rỗng (`NOERROR, ANCOUNT = 0` — *NODATA*), buộc trình duyệt phải quay về bản ghi `A` / `CNAME` đã kiểm soát.

![Microsoft Edge trên tài khoản be hiển thị mục Use secure DNS bị tắt và khóa bởi chính sách tổ chức](images/09_edge_doh_policy_locked.jpg)

*Hình M3.2 — Kiểm chứng thực tế trên Microsoft Edge (tài khoản chuẩn `be`) tại `edge://settings/privacy`: sau khi `dns_guard.py enable` ghi khóa Registry `HKLM\SOFTWARE\Policies\Microsoft\Edge\DnsOverHttpsMode = "off"`, nút gạt **Use secure DNS** bị tắt và khóa mờ kèm biểu tượng quản trị tổ chức — trẻ không thể tự bật lại DoH để vượt rào.*

![Microsoft Edge trên tài khoản be hiển thị Google Tìm kiếm an toàn bị khóa bật](images/10_edge_safesearch_locked.jpg)

*Hình M3.3 — Kết hợp tắt DoH (Hình M3.2) và trả `NODATA` cho `HTTPS RR (QTYPE=65)`, trình duyệt Edge của `be` bắt buộc phân giải qua `127.0.0.1:53` và nhận trạng thái **Tìm kiếm an toàn đang bật & bị khóa (🔒)** trực tiếp trên `https://www.google.com/safesearch`.*

### 3.3. Chống tắt tiến trình mà vẫn tôn trọng tuyệt đối Nguyên tắc NT1 (`KT6`)
Khác với các phần mềm giám sát thương mại cố tình ẩn tiến trình hoặc dùng kỹ thuật *process hollowing / driver hook* để không thể tắt khay hệ thống, OpenGuard Kids tách bạch rõ ràng hai mặt phẳng đặc quyền:
- **Mặt phẳng thực thi luật (`Session 0 — LocalSystem`)**: Chạy `service.py` + `DNSProxyRuntime` + `monitor_apps`. Tài khoản chuẩn `be` hoàn toàn không có quyền dừng hay can thiệp.
- **Mặt phẳng minh bạch giao tiếp (`Session Console — User 'be'`)**: Chạy `tray.py`. Nếu trẻ cố tình dùng `taskkill /F /IM pythonw.exe` để tắt biểu tượng đồng hồ trên khay:
  1. `TrayWatch` trong [`agent/service.py`](../agent/service.py) tự gọi Task Scheduler khởi động lại khay để khôi phục sự minh bạch.
  2. Nếu trẻ viết vòng lặp tắt khay liên tục (≥ 3 lần lỗi trong 120 giây), hệ thống kích hoạt cờ `controller.paused`: **không cho trẻ dùng thủ thuật tắt khay để thoát luật chặn** (mọi luật khóa giờ, chặn app SHA-256 và chặn DNS vẫn thực thi 100%), đồng thời **ngừng ngay việc ghi nhật ký hoạt động** để không bao giờ vi phạm cam kết NT1 (*"không ghi nhận lén khi không có biểu tượng khay"*), và gửi cảnh báo sự cố khay về cho phụ huynh.

---

## 4. Kết luận đánh giá bảo mật thực tế (Defense Summary)

1. **Trong phạm vi phần mềm chạy trên Windows với mô hình phân quyền chuẩn (`phuhuynh` = Admin, `be` = Standard User)**: OpenGuard Kids vô hiệu hóa hiệu quả **7/9 đường vòng phổ biến nhất** (`KT1`, `KT2`, `KT3`, phần lớn `KT5`, `KT6`, `KT7` và giảm thiểu mạnh `KT4`).
2. **Ranh giới trung thực của giải pháp**: Hai đường vòng cấp khởi động/vật lý (`KT8 — Safe Mode` và `KT9 — Boot USB`) cùng các kết nối IP trần không dùng DNS (`KT4`) là giới hạn tất yếu của kiến trúc User-space không dùng Kernel Driver/Rootkit. Báo cáo và tài liệu triển khai nêu rõ danh sách kiểm tra cấu hình phần cứng đi kèm cho phụ huynh (**Mật khẩu UEFI/BIOS + Tắt USB Boot + Bật BitLocker + Tài khoản trẻ không thuộc nhóm Administrators**) để khép kín toàn bộ chuỗi phòng thủ.
