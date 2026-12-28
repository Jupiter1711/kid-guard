# Phụ lục Kỹ thuật Mạng M1 — Sơ đồ Luồng Gói tin & Phân tích Wireshark DNS Proxy

> **Phân hệ**: Lọc Website & DNS Proxy Cục bộ (`agent/dns_proxy.py`)
> **Môi trường thực nghiệm**: Máy chủ FastAPI trên Host (`10.0.2.2:8000`) · Máy trạm Windows 11 trên VirtualBox NAT (`10.0.2.15`, DNS Upstream `10.0.2.3:53`), tài khoản trẻ `be` (Standard User) và dịch vụ chạy dưới quyền `phuhuynh` (Administrator).

---

## 1. Kiến trúc các thực thể tham gia vào luồng phân giải DNS

Khi card mạng của máy trẻ được cấu hình trỏ DNS Server về `127.0.0.1` (`agent/dns_on.bat`), mọi yêu cầu truy cập tên miền từ ứng dụng không đi thẳng ra Internet mà đi qua **4 thực thể mạng** theo trình tự:

| STT | Thực thể | Địa chỉ / Giao diện mạng | Vai trò trong hệ thống |
| :-: | :--- | :--- | :--- |
| 1 | **Trình duyệt / Ứng dụng** | Không gian người dùng (`be`) | Gọi hàm hệ thống `getaddrinfo()` để xin địa chỉ IP trước khi mở kết nối TCP/HTTP(S) (với chính sách tắt trình phân giải DoH riêng của trình duyệt). |
| 2 | **Windows Stub Resolver** | Dịch vụ `DNS Client` (`dnscache`) · `127.0.0.1:<ephemeral_port>` | Kiểm tra bộ nhớ đệm DNS của hệ điều hành; nếu chưa có bản ghi còn hạn `TTL`, đóng gói bản tin truy vấn UDP chuẩn RFC 1035 (bật cờ `RD=1`) gửi tới `127.0.0.1:53` qua giao diện **Loopback**. |
| 3 | **OGK DNS Proxy & Block Page** | • UDP `127.0.0.1:53` (DNS)<br>• TCP `127.0.0.2:80` (HTTP)<br>• UDP `10.0.2.15:<ephemeral_port>` | Phân tích `QNAME`, `QTYPE`, đối chiếu **Phễu chính sách 5 bậc** (NT6 → `allowed_domains` → `blocked_domains` → `blocked_categories` từ `categories.csv` → mặc định) và bảng **SafeSearch**. |
| 4 | **Upstream Recursive DNS** | UDP `10.0.2.3:53` (qua card **Ethernet** NAT) | Bộ phân giải đệ quy phía trên (VirtualBox NAT DNS Proxy / ISP DNS) thực hiện tra cứu tên miền ngoài Internet khi OGK DNS Proxy chuyển tiếp gói hỏi lên. |

---

## 2. Sơ đồ tuần tự luồng gói tin (Packet Flow Sequence Diagrams)

### 2.1. Luồng A — Tên miền bị chặn (DNS Sinkhole `127.0.0.2` & Trang giải thích NT4)

Áp dụng khi tên miền rơi vào **Bậc 3 (`blocked_domains`)** hoặc **Bậc 4 (`blocked_categories` trong `categories.csv`, ví dụ `social`, `game`, `adult`)** và không thuộc Whitelist NT6 hay `allowed_domains`.

**Đặc trưng quan sát trên Wireshark**: Toàn bộ gói tin chỉ xuất hiện trên giao diện **Loopback (`127.0.0.1` / `127.0.0.2`)**; **hoàn toàn không có gói tin nào đi ra giao diện `Ethernet` tới `10.0.2.3:53`**.

```mermaid
sequenceDiagram
    autonumber
    participant Browser as "Trình duyệt (be)"
    participant Stub as "Windows Stub Resolver (127.0.0.1)"
    participant Proxy as "OGK DNS Proxy (127.0.0.1:53)"
    participant Sinkhole as "OGK Block Page HTTP (127.0.0.2:80)"
    participant Upstream as "Upstream DNS (10.0.2.3:53)"

    Browser->>Stub: getaddrinfo("example.com")
    Stub->>Proxy: UDP 127.0.0.1:p1 -> 127.0.0.1:53 [DNS Query ID=0x1a2b, RD=1, A example.com]
    Note over Proxy: Khớp luật chặn (blocked_domains / category)<br/>Hàm build_block_reply() tự đóng gói phản hồi
    Note over Proxy,Upstream: KHÔNG chuyển tiếp gói tin ra 10.0.2.3:53
    Proxy-->>Stub: UDP 127.0.0.1:53 -> 127.0.0.1:p1 [DNS Response ID=0x1a2b, QR=1, RA=1, A 127.0.0.2, TTL=60]
    Stub-->>Browser: Trả kết quả IPv4 = 127.0.0.2
    Browser->>Sinkhole: TCP SYN / ACK + HTTP GET / (Host: example.com) -> 127.0.0.2:80
    Sinkhole-->>Browser: HTTP/1.1 200 OK (Trang tiếng Việt giải thích rõ lý do chặn & phiên bản luật - NT4)
```

*(Lưu ý kỹ thuật chống rò rỉ IPv6/HTTPS RR: Khi trình duyệt gửi kèm truy vấn `AAAA` — `QTYPE=28` hoặc `HTTPS` — `QTYPE=65` cho miền bị chặn, `build_block_reply()` trả ngay phản hồi `NOERROR` rỗng `ANCOUNT=0` trên Loopback để ép trình duyệt kết nối về IPv4 Sinkhole `127.0.0.2`).*

---

### 2.2. Luồng B — Tên miền được cho phép hoặc thuộc Whitelist an toàn NT6 (Chuyển tiếp lên `10.0.2.3`)

Áp dụng cho các cổng trường học, Tổng đài `111`, dịch vụ cứu hộ (**Bậc 1 — Whitelist NT6**), miền trong `allowed_domains` (**Bậc 2**), hoặc miền thuộc nhóm được phép như `education`, `entertainment`, `unknown` (**Bậc 5**).

**Đặc trưng quan sát trên Wireshark**: Xuất hiện trọn bộ **04 gói tin DNS mang cùng một mã `Transaction ID`** nối tiếp nhau trên 2 giao diện (Gói 1 & 4 trên **Loopback**, Gói 2 & 3 trên **Ethernet**).

```mermaid
sequenceDiagram
    autonumber
    participant Browser as "Trình duyệt (be)"
    participant Stub as "Windows Stub Resolver (127.0.0.1)"
    participant Proxy as "OGK DNS Proxy (127.0.0.1:53 / 10.0.2.15)"
    participant Upstream as "Upstream DNS (10.0.2.3:53)"

    Browser->>Stub: getaddrinfo("tongdai111.vn")
    Stub->>Proxy: [Loopback] UDP 127.0.0.1:p1 -> 127.0.0.1:53 [DNS Query ID=0x4f8c, A tongdai111.vn]
    Note over Proxy: Kiểm tra Phễu 5 bậc -> Cho qua (SAFE NT6 / ok)<br/>Hàm forward(query) mở socket UDP mới
    Proxy->>Upstream: [Ethernet] UDP 10.0.2.15:p2 -> 10.0.2.3:53 [DNS Query ID=0x4f8c, A tongdai111.vn]
    Upstream-->>Proxy: [Ethernet] UDP 10.0.2.3:53 -> 10.0.2.15:p2 [DNS Response ID=0x4f8c, A 103.194.188.32]
    Proxy-->>Stub: [Loopback] UDP 127.0.0.1:53 -> 127.0.0.1:p1 [DNS Response ID=0x4f8c, A 103.194.188.32]
    Stub-->>Browser: Trả địa chỉ IP thật = 103.194.188.32
```

---

### 2.3. Luồng C — Cưỡng chế SafeSearch qua bản ghi DNS (`CNAME` + VIP)

Áp dụng khi `safesearch` đang bật và trẻ truy vấn máy chủ tìm kiếm/video (`google.com`, `www.google.com`, `www.youtube.com`, `www.bing.com`...) mà miền đó không bị phụ huynh chặn hẳn.

```mermaid
sequenceDiagram
    autonumber
    participant Browser as "Trình duyệt (be)"
    participant Stub as "Windows Stub Resolver (127.0.0.1)"
    participant Proxy as "OGK DNS Proxy (127.0.0.1:53)"
    participant SafeVIP as "Máy chủ SafeSearch Chính hãng (216.239.38.120)"

    Browser->>Stub: getaddrinfo("www.google.com")
    Stub->>Proxy: [Loopback] UDP 127.0.0.1:p1 -> 127.0.0.1:53 [DNS Query ID=0x7c10, A www.google.com]
    Note over Proxy: Khớp SAFESEARCH_TARGETS<br/>build_safesearch_reply() tạo 2 bản ghi Answer (ANCOUNT=2)
    Proxy-->>Stub: [Loopback] DNS Response ID=0x7c10 [CNAME forcesafesearch.google.com + A 216.239.38.120]
    Stub-->>Browser: Trả bí danh CNAME & IP VIP SafeSearch = 216.239.38.120
    Browser->>SafeVIP: Kết nối HTTPS TLS hợp lệ tới VIP khóa cứng chế độ SafeSearch
```

---

## 3. Giải phẫu cấu trúc gói tin DNS mức Byte (Đối chiếu Wireshark & Mã nguồn Python)

Mọi gói tin phản hồi do `agent/dns_proxy.py` sinh ra tuân thủ định dạng nhị phân chuẩn **RFC 1035** (thứ tự byte mạng Big-Endian `!`):

| Vùng gói tin | Độ dài | Giá trị trên Wireshark | Hàm & câu lệnh tương ứng trong `agent/dns_proxy.py` | Giải thích kỹ thuật |
| :--- | :---: | :--- | :--- | :--- |
| **Transaction ID** | 2 bytes | Giữ nguyên `query_id` của gói hỏi (ví dụ `0x1a2b`) | `query_id, flags = struct.unpack("!HH", query[:4])` | Giúp Stub Resolver khớp đúng cặp câu hỏi – câu trả lời và chống giả mạo gói ngoài luồng. |
| **Flags** | 2 bytes | Câu hỏi: `0x0100`<br>Phản hồi: `0x8180` | `flags = 0x8000 \| (flags & 0x7900) \| 0x0080` | Bật bit `QR=1` (`0x8000` — gói trả lời), giữ nguyên `Opcode` & bit `RD` của khách (`0x7900`), bật `RA=1` (`0x0080` — hỗ trợ đệ quy), `RCODE=0` (`No error`). |
| **Counts (`QD`, `AN`, `NS`, `AR`)** | 8 bytes | • Chặn `A`: `QD=1, AN=1`<br>• Chặn `AAAA`/`HTTPS`: `QD=1, AN=0`<br>• SafeSearch `A`: `QD=1, AN=2` | `struct.pack("!HHHHHH", query_id, flags, 1, answers, 0, 0)` | Số lượng bản ghi ở từng mục; trả `AN=0` (`NODATA`) cho truy vấn `QTYPE=65` (`HTTPS`) để ngăn trình duyệt dùng `ipv4hint`/ECH vượt rào. |
| **Question Section** | Biến thiên | Sao chép nguyên vẹn `QNAME`, `QTYPE`, `QCLASS=IN (1)` | `query[12:question_end]` | Mỗi nhãn tên miền đứng sau 1 byte độ dài, kết thúc bởi byte `0x00`. |
| **Answer Name Pointer** | 2 bytes | `0xc00c` (Con trỏ nén tên miền) | `0xC00C` / `b"\xc0\x0c"` | Hai bit đầu `11` (`0xC0`) báo hiệu nén con trỏ RFC 1035 mục 4.1.4, trỏ ngược về byte thứ `12` (`0x0c`) tức đầu trường `QNAME`, giảm kích thước gói UDP. |
| **TTL & RDATA** | 4 + N bytes | • `TTL = 60` giây<br>• Chặn: `127.0.0.2` (4 bytes `7f 00 00 02`)<br>• SafeSearch: `CNAME` + IP VIP | `socket.inet_aton(SINKHOLE)` / `build_safesearch_reply()` | `TTL = 60` giây đủ ngắn để khi phụ huynh mở khóa hoặc đổi chính sách trên Dashboard, máy trẻ nhận hiệu lực mới trong vòng $\le 60$ giây (đáp ứng yêu cầu **F4**). |

---

## 4. Quy trình bắt gói tin thực nghiệm bằng Wireshark trên máy ảo `OGK-Win11`

### 4.1. Cấu hình giao diện bắt gói (Capture Interfaces)
1. Cài đặt **Wireshark** (kèm trình điều khiển **Npcap** với tùy chọn *Support loopback traffic*) trên máy ảo `OGK-Win11`.
2. Khởi chạy Server trên máy Host (`127.0.0.1:8000`), chạy `dns_proxy.py` và `dns_on.bat` dưới quyền `phuhuynh` (Administrator).
3. Mở Wireshark với quyền Administrator, giữ phím **`Ctrl`** chọn đồng thời **02 giao diện mạng**:
   - **`Adapter for loopback traffic capture`** (thu nhận chặng `Stub Resolver ↔ 127.0.0.1:53` và `Trình duyệt ↔ 127.0.0.2:80`).
   - **`Ethernet`** (thu nhận chặng `DNS Proxy 10.0.2.15 ↔ Upstream DNS 10.0.2.3:53`).
4. Bấm **Start capturing packets**.

### 4.2. Tạo lưu lượng kiểm chứng từ tài khoản trẻ (`be`)
1. Xóa bộ nhớ đệm của Stub Resolver:
   ```bat
   ipconfig /flushdns
   ```
2. Trên trình duyệt Microsoft Edge của `be` (đã tắt Secure DNS/DoH tại `edge://settings/privacy` để đi qua Stub Resolver của hệ điều hành):
   - Mở `http://example.com` (hoặc `http://tiktok.com`) → Ghi nhận luồng **Chặn (`127.0.0.2` + trang giải thích HTTP `:80`)**.
   - Mở `https://tongdai111.vn` (hoặc `https://khanacademy.org`) → Ghi nhận luồng **Cho phép / NT6 chuyển tiếp lên `10.0.2.3:53`**.
   - Mở `https://www.google.com` → Ghi nhận luồng **SafeSearch (`CNAME forcesafesearch.google.com` + `A 216.239.38.120`)**.

### 4.3. Bộ lọc hiển thị chuẩn (Wireshark Display Filters) để trích xuất ảnh báo cáo

- **Bộ lọc 1 — Xem luồng Chặn (`127.0.0.1:53` → phản hồi `127.0.0.2` + HTTP trang giải thích)**:
  ```text
  (dns and dns.qry.name == "example.com") or (http and ip.addr == 127.0.0.2)
  ```
- **Bộ lọc 2 — Xem luồng Chuyển tiếp đủ 4 gói tin cùng `Transaction ID` (`127.0.0.1:53` ↔ `10.0.2.3:53`)**:
  ```text
  dns and dns.qry.name == "tongdai111.vn"
  ```
- **Bộ lọc 3 — Xem gộp cả 2 luồng Chặn & Chuyển tiếp trên cùng một màn hình minh chứng M1**:
  ```text
  ((dns.qry.type == 1) and (dns.qry.name == "example.com" or dns.qry.name == "tongdai111.vn" or dns.qry.name == "www.google.com")) or (http and ip.addr == 127.0.0.2)
  ```

---

## 5. Kết quả đối chiếu thực nghiệm trên Wireshark (`m1_dns_capture.pcapng`)

### 5.1. Dữ liệu gói tin thực tế ghi nhận trên máy ảo `OGK-Win11`

| Kịch bản & Mã giao dịch | Chặng / Giao diện bắt gói | Nguồn → Đích (`Src:Port → Dst:Port`) | Kích thước | Thông tin giải mã trên Wireshark (`Info` & `Hex`) |
| :--- | :--- | :--- | :---: | :--- |
| **1. Chặn tên miền (`example.com`)**<br>`TxID = 0xdbe9` | Chặng 1 (`\Device\NPF_Loopback`) | `127.0.0.1:50270 → 127.0.0.1:53` | 61 bytes | `Standard query 0xdbe9 A example.com` (`Flags: 0x0100`) |
| *(Không chuyển ra `10.0.2.3`)* | Chặng 2 (`\Device\NPF_Loopback`, Frame `88715`) | `127.0.0.1:53 → 127.0.0.1:50270` | 77 bytes | `Standard query response 0xdbe9 A example.com A 127.0.0.2`<br>(`Flags: 0x8180`, `c0 0c` con trỏ nén, `00 3c` = `TTL 60s`, `7f 00 00 02` = `127.0.0.2`) |
| **Trang giải thích chặn (NT4)** | Chặng 3–4 (`\Device\NPF_Loopback`) | `127.0.0.1 → 127.0.0.2:80`<br>`127.0.0.2:80 → 127.0.0.1` | 510 bytes<br>554 bytes | `GET / HTTP/1.1 (Host: example.com)`<br>`HTTP/1.0 200 OK (text/html)` — Hiển thị trang tiếng Việt báo chặn |
| **2. Chuyển tiếp / NT6 (`tongdai111.vn`)**<br>`TxID = 0x2f50` | Chặng 1 (`\Device\NPF_Loopback`) | `127.0.0.1 → 127.0.0.1:53` | 63 bytes | `Standard query 0x2f50 A tongdai111.vn` (Stub Resolver hỏi Proxy) |
| *(Bảo toàn cùng `TxID = 0x2f50`)* | Chặng 2 (`Ethernet`, Frame `210223`) | `10.0.2.15:59454 → 10.0.2.3:53` | 73 bytes | `Standard query 0x2f50 A tongdai111.vn` (Proxy chuyển tiếp lên Upstream) |
| *(Chênh 10 bytes do Header L2)* | Chặng 3 (`Ethernet`) | `10.0.2.3:53 → 10.0.2.15:59454` | 89 bytes | `Standard query response 0x2f50 A tongdai111.vn A 103.194.188.32` |
| *(14B Ethernet II vs 4B Loopback)* | Chặng 4 (`\Device\NPF_Loopback`) | `127.0.0.1:53 → 127.0.0.1` | 79 bytes | `Standard query response 0x2f50 A tongdai111.vn A 103.194.188.32` |

### 5.2. Phát hiện thực nghiệm & Khắc phục rò rỉ DNS qua IPv6 (IPv6 RDNSS Leak)

Trong lần bắt gói kiểm chứng đầu tiên trên Windows 11 (`OGK-Win11` chạy trên VirtualBox 7.2 NAT), Wireshark phát hiện trình duyệt Microsoft Edge khi gọi `getaddrinfo()` đã ưu tiên gửi truy vấn `A example.com` qua giao thức **IPv6** từ `fd17:625c:f037:2:15...` thẳng tới máy chủ DNS IPv6 quảng bá qua Router Advertisement (`fd17:625c:f037:2::3:53`), đi vòng qua `127.0.0.1:53` khi chỉ cấu hình DNS IPv4.

- **Giải pháp khắc phục (tiến hóa từ Sprint 1 sang Sprint 2–3)**:
  - Ở bản thử nghiệm ban đầu (Sprint 1), `dns_on.bat` từng tạm tắt liên kết `ms_tcpip6` để ép lưu lượng đi qua IPv4 `127.0.0.1:53`.
  - Từ Sprint 2 trở đi, `agent/dns_on.bat` gọi `python dns_guard.py enable` **giữ nguyên IPv6 bật** và cấu hình **Dual-Stack Loopback DNS (`127.0.0.1` và `::1`)** trên các card mạng hoạt động, đồng bộ với `agent/dns_proxy.py` lắng nghe song song trên cả hai socket `AF_INET` (`127.0.0.1:53`) và `AF_INET6` (`[::1]:53`), kết hợp luật Firewall chặn đi vòng cổng `53`/`853` (`OGK-Block-Bypass-DNS-UDP-53`, `OGK-Block-Bypass-DNS-TCP-53`). Khi dừng, `agent/dns_off.bat` gọi `python dns_guard.py disable` để gỡ luật tường lửa/DoH và trả DNS về DHCP mặc định. (Hiện tượng này đồng thời được ghi nhận làm mẫu thực nghiệm cho **Phụ lục M3 — Các kỹ thuật vượt rào & Rò rỉ DNS**).
