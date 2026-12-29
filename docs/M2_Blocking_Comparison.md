# Phụ lục Kỹ thuật Mạng M2 — So sánh 4 Phương án Chặn Website & Bảo vệ Quyết định Kiến trúc

> **Phân hệ**: Lọc Website & DNS Proxy Cục bộ (`agent/dns_proxy.py`, `agent/dns_guard.py`, `agent/service.py`)
> **Mục tiêu**: Đối chiếu 4 kiến trúc kiểm soát truy cập web trên Windows 10/11 (`hosts`, `DNS Proxy cục bộ`, `HTTP(S) Proxy`, `Windows Filtering Platform — WFP`) theo đầy đủ các tiêu chí kỹ thuật & đạo đức (gồm **Chặn HTTPS**, độ mịn kiểm soát, quyền riêng tư, chống vượt rào, hiệu năng và độ phức tạp triển khai), lý giải lựa chọn của **OpenGuard Kids**, và thống nhất cơ chế hết hạn chính sách ngoại tuyến sau `N = 7 ngày`.

---

## 1. Vị trí can thiệp của 4 phương án trong ngăn xếp mạng Windows

Khi một ứng dụng trong phiên người dùng của trẻ (`be`) truy cập địa chỉ `https://sub.game.example/play`, yêu cầu đi từ không gian người dùng (*User-space*) xuống nhân hệ điều hành (*Kernel-space*) qua hai pha nối tiếp: **Pha 1 — Phân giải tên miền (DNS)** và **Pha 2 — Thiết lập phiên TCP/TLS & trao đổi dữ liệu**. Bốn phương án kiểm soát tương ứng với 4 điểm chặn khác nhau trên đường đi này:

```mermaid
flowchart TD
    App["Trình duyệt / Ứng dụng của trẻ (User-space: phiên 'be')"]

    subgraph Phase1["Pha 1: Phân giải tên miền (Trước khi mở kết nối nội dung)"]
        Stub["Windows DNS Client Service (dnscache)"]
        P1["(1) Tệp tĩnh C:\\Windows\\System32\\drivers\\etc\\hosts"]
        P2["(2) OGK DNS Proxy cục bộ (127.0.0.1:53 & [::1]:53)"]
    end

    subgraph Phase2["Pha 2: Kết nối dữ liệu TCP / TLS / HTTP(S)"]
        P3["(3) HTTP(S) Proxy cục bộ (127.0.0.1:8080 + Root CA MITM)"]
        P4["(4) Windows Filtering Platform - WFP (Kernel tcpip.sys / ALE)"]
    end

    NIC["Card mạng vật lý / NAT ra Internet"]

    App -->|"1. getaddrinfo(sub.game.example)"| Stub
    Stub -->|"Tra bảng tĩnh trước"| P1
    Stub -->|"Truy vấn UDP/53 Loopback"| P2
    P2 -->|"Cho phép: chuyển tiếp Upstream"| P4
    P2 -.->|"Chặn: trả Sinkhole 127.0.0.2 (Trang giải thích NT4)"| App
    App -->|"2a. Nếu cấu hình Proxy hệ thống"| P3
    App -->|"2b. Kết nối Socket TCP/UDP trực tiếp"| P4
    P3 --> P4
    P4 --> NIC
```

---

## 2. Bảng so sánh 4 phương án chặn theo các tiêu chí bắt buộc (kể cả Chặn HTTPS)

| Tiêu chí đánh giá | (1) Tệp `hosts` hệ thống | (2) DNS Proxy cục bộ *(OpenGuard Kids chọn)* | (3) HTTP(S) Proxy cục bộ *(kèm giải mã TLS / MITM)* | (4) Windows Filtering Platform *(WFP Kernel / Callout)* |
| :--- | :--- | :--- | :--- | :--- |
| **1. Độ mịn kiểm soát**<br>*(Miền con, SafeSearch, Đường dẫn URL)* | **Thấp.** Chỉ khớp tên miền chính xác tuyệt đối; **không** hỗ trợ wildcard `*.domain`, **không** trả được bản ghi `CNAME` để ép SafeSearch động, không tạo được trang giải thích theo từng lý do cụ thể. | **Tốt ở cấp tên miền.** Khớp hậu tố `O(k)` chặn toàn bộ cây miền con `*.domain`; dựng được gói DNS nhị phân trả `A -> 127.0.0.2` (trang giải thích NT4), `CNAME + VIP` ép SafeSearch, `NXDOMAIN` tắt canary DoH. Không lọc sâu tới đường dẫn sau `/`. | **Rất cao (tới URL & nội dung)** nếu cài Root CA giải mã TLS (lọc được `site.com/path`). Nếu không giải mã TLS (chỉ đọc `CONNECT` / `SNI`) thì độ mịn chỉ ngang mức tên miền của DNS Proxy. | **Mạnh ở L3/L4 & Tiến trình (`ALE`).** Lọc chính xác theo IP, cổng, đường dẫn tệp `.exe`. Tuy nhiên ở tầng IP thuần túy rất khó phân biệt 2 website dùng chung 1 IP CDN (Cloudflare/Akamai) nếu không tự bóc tách thêm gói DNS/SNI. |
| **2. Chặn HTTPS**<br>*(Xử lý TLS/SNI, chứng chỉ & trang giải thích)* | **Chặn được tên miền HTTPS, nhưng UX kém (vi phạm NT4).** Trỏ miền về `0.0.0.0` khiến trình duyệt báo lỗi mạng chung chung (`ERR_CONNECTION_REFUSED`), trẻ không biết bị chặn hay mất mạng; không lọc được đường dẫn sau `/`. | **Chặn sạch từ Pha 1 trước khi bắt tay TLS — không cần Root CA / MITM.** Trả `A -> 127.0.0.2` và `AAAA`/`HTTPS(65) -> NODATA`, giữ nguyên mã hóa đầu-cuối và không làm gãy *Certificate Pinning*. Do trình duyệt không mở trang HTTP `127.0.0.2:80` trên tab HTTPS, hệ thống bù bằng **thông báo khay tiếng Việt (D2 / NT4)** ngay khi chặn. *Giới hạn:* không chặn chọn lọc theo đường dẫn `https://site/path`. | **Đánh đổi gắt giữa không MITM và có MITM.**<br>• *Chỉ đọc `CONNECT`/`SNI`*: chặn HTTPS cấp tên miền ngang DNS Proxy nhưng không chèn được trang chặn HTML vào phiên TLS.<br>• *Cài Root CA (MITM)*: đọc & chặn được cả URL trong HTTPS và chèn trang chặn HTML, nhưng phá vỡ E2EE, gây lỗi *Certificate Pinning* và tạo rủi ro bảo mật lớn. | **Chặn tốt ở tầng TCP/UDP cổng `443` & `SNI`.** Có thể ngắt gói `SYN` theo IP hoặc đọc `SNI` trong `ClientHello` ở tầng Stream/ALE mà không giải mã TLS. Tuy nhiên không thể chèn trang HTML chặn vào phiên HTTPS và bị suy giảm độ chính xác khi nhiều miền dùng chung IP CDN hoặc bật **ECH** (*Encrypted Client Hello*). |
| **3. Quyền riêng tư & Đạo đức**<br>*(Tuân thủ NT2 & F5)* | **An toàn cao.** Không đọc lưu lượng hay URL đầy đủ, nhưng vi phạm **NT4** vì trình duyệt chỉ báo lỗi kết nối mạng chung chung (`ERR_CONNECTION_REFUSED`), trẻ không biết vì sao bị chặn. | **Tuân thủ tuyệt đối NT2 & NT4.** Chỉ xử lý tên miền ở pha hỏi đường, trích xuất duy nhất **tên miền cấp hai** (`subject`), không chạm vào luồng mã hóa TLS đầu-cuối, đồng thời phục vụ trang giải thích tiếng Việt minh bạch trên `127.0.0.2:80` và thông báo khay. | **Vi phạm nghiêm trọng NT2 & rủi ro bảo mật F5.** Giải mã HTTPS phá vỡ mã hóa đầu-cuối, làm lộ URL đầy đủ, cookie, mật khẩu, tin nhắn; nếu lộ khóa riêng Root CA trên máy trẻ sẽ gây thảm họa bảo mật toàn hệ thống và dễ biến tướng thành *stalkerware*. | **An toàn cao** nếu chỉ lọc metadata kết nối (IP/cổng/tiến trình). Nếu mở rộng sang kiểm tra sâu nội dung gói tin (*Deep Packet Inspection*) không mã hóa thì vẫn có nguy cơ thu thập thừa dữ liệu. |
| **4. Khả năng chống vượt rào**<br>*(Bypass Resistance)* | **Yếu.** Trẻ dễ vượt bằng miền con khác (`m.`, `www2.`), bằng trình duyệt bật sẵn DoH (bỏ qua `Dnscache`), hoặc truy cập IP trực tiếp. | **Khá → Mạnh khi kết hợp lớp D11.** Đứng riêng lẻ có thể bị vượt bằng đổi DNS tay hoặc DoH/DoT; nhưng khi kết hợp `dns_guard.py` (khóa Firewall cổng `53`/`853`, khóa Policy tắt DoH trình duyệt, canary `NXDOMAIN`, lắng nghe cả `127.0.0.1` và `[::1]`) thì chặn được hầu hết đường vòng phổ biến của tài khoản chuẩn `be`. | **Trung bình.** Nhiều ứng dụng/trò chơi không đọc cấu hình Proxy hệ thống mà mở socket TCP/UDP thẳng ra ngoài; các ứng dụng dùng *Certificate Pinning* sẽ từ chối chứng chỉ CA nội bộ và ngừng hoạt động. | **Mạnh nhất ở cấp OS.** Nằm ngay trong ngăn xếp mạng hạt nhân (`tcpip.sys`), bắt buộc mọi tiến trình trên máy phải đi qua, chặn được cả truy cập IP trực tiếp lẫn socket thô nếu cấu hình đầy đủ. |
| **5. Hiệu năng & Độ trễ**<br>*(CPU, RAM, Băng thông)* | **Nhanh với tệp nhỏ, suy biến với tệp lớn.** Khi nhồi hàng chục nghìn dòng vào `hosts`, dịch vụ `Dnscache` của Windows tăng đột biến CPU mỗi lần quét nạp lại. | **Chi phí cực thấp.** Chỉ xử lý **01 gói UDP ~60–90 byte** ở đầu phiên (phản hồi nội bộ `< 1 ms`, kết quả còn được OS cache theo `TTL`); toàn bộ luồng tải video/ảnh hàng trăm MB sau đó đi thẳng qua card mạng không qua Python. | **Tốn tài nguyên nhất.** Mọi byte tải web/video đều phải copy qua bộ đệm tiến trình proxy user-space; nếu bật TLS MITM phải giải mã rồi ký/mã hóa lại từng phiên TLS, gây tăng độ trễ và tiêu tốn CPU/RAM rõ rệt. | **Hiệu năng rất cao.** Xử lý trực tiếp trên luồng gói tin trong nhân C/C++, độ trễ cỡ micro-giây và không làm nghẽn băng thông tải dữ liệu. |
| **6. Độ phức tạp triển khai & Độ ổn định OS** | **Rất đơn giản** (chỉ ghi tệp văn bản), nhưng khó đồng bộ nguyên tử và không đáp ứng được yêu cầu phân loại linh hoạt, SafeSearch hay báo cáo sự kiện chặn F3. | **Vừa sức, sạch sẽ & không rủi ro sập OS.** Viết hoàn toàn bằng thư viện chuẩn Python trong *User-space* (chạy dưới Windows Service `LocalSystem`), dễ kiểm thử đơn vị (`pytest`), dễ bắt gói chứng minh trên Wireshark (M1), lỗi phần mềm không bao giờ gây màn hình xanh. | **Phức tạp & dễ lỗi tương thích.** Phải sinh và cài đặt Root CA vào Windows Certificate Store + kho chứng chỉ riêng của Firefox (`NSS`), xử lý HTTP/2, WebSocket, và liên tục gặp lỗi vỡ giao diện trên các trang ghim chứng chỉ. | **Rất cao (vượt khung đồ án 6 tuần).** WFP Callout Driver trong Kernel bắt buộc viết bằng C/C++ (WDK) và phải mua chữ ký số **EV Code Signing + Microsoft WHQL** mới nạp được trên Windows 11 bật Secure Boot; một lỗi bộ nhớ nhỏ gây **BSOD** toàn máy. |

---

## 3. Phân tích chi tiết từng phương án dưới góc nhìn nguyên tắc NT1–NT6

### 3.1. Vì sao loại bỏ tệp `hosts`?
1. **Không chặn được miền con (`*.domain`)**: Một dịch vụ mạng xã hội hoặc trò chơi hiện đại sử dụng hàng chục tên miền con phân tải (`cdn1.`, `api.`, `login.`, `web.`). Tệp `hosts` không hỗ trợ khớp hậu tố nên tỷ lệ lọt lưới rất cao.
2. **Không thực hiện được SafeSearch bằng DNS `CNAME` (F2)**: Cơ chế chuẩn của Google (`forcesafesearch.google.com`), YouTube (`restrict.youtube.com`) và Bing (`strict.bing.com`) yêu cầu máy chủ DNS trả bản ghi `CNAME` kèm địa chỉ VIP cho cả IPv4 và IPv6. Tệp `hosts` chỉ ánh xạ cứng `IP -> Tên`, dễ gãy khi nhà cung cấp thay đổi dải IP Anycast.
3. **Không ghi nhận được sự kiện chặn (F3) và không giải thích được lý do cụ thể (NT4)**: Khi `hosts` trỏ miền về `0.0.0.0`, hệ điều hành từ chối kết nối âm thầm trong nhân mà không báo cho Agent biết trẻ vừa gõ tên miền nào để bật thông báo khay hay phân biệt lý do chặn (*"Mạng xã hội"* khác với *"Luật riêng của bố mẹ"*).

### 3.2. Vì sao loại bỏ HTTP(S) Proxy giải mã TLS (MITM)?
1. **Xung đột trực diện với triết lý *"Công cụ đồng hành, không phải phần mềm theo dõi lén"* (NT2)**: Hơn 95% lưu lượng web hiện nay chạy trên HTTPS. Nếu không cài chứng chỉ Root CA để bóc lớp TLS, HTTP(S) Proxy chỉ đọc được dòng `CONNECT example.com:443` hoặc trường `SNI` — tức chỉ biết đúng tên miền như DNS Proxy nhưng lại gánh thêm chi phí trung chuyển toàn bộ lưu lượng TCP. Ngược lại, nếu cài Root CA để đọc URL đầy đủ (`/messages/...`, `/search?q=...`), hệ thống đã phá vỡ ranh giới quyền riêng tư tối thiểu của trẻ.
2. **Mặt phẳng tấn công mới (F5)**: Cài đặt một chứng chỉ Root CA tự sinh vào `LocalMachine\Root` trên máy tính Windows đồng nghĩa với việc bất kỳ kẻ tấn công nào chiếm được khóa riêng của CA đó đều có thể giả mạo chứng chỉ của ngân hàng, cổng trường học, tài khoản cá nhân trên máy.

### 3.3. Vì sao không viết WFP Callout Driver riêng mà tận dụng WFP gián tiếp?
- Bản thân **Windows Defender Firewall** trên Windows 10/11 chính là bộ quản lý luật cấp cao xây dựng trực tiếp trên nền **Windows Filtering Platform (WFP)** của nhân Windows.
- Thay vì tự viết driver C/C++ can thiệp vào kernel (rủi ro BSOD và vướng rào cản chữ ký số WHQL trên Windows 11), **OpenGuard Kids** sử dụng kiến trúc thông minh hơn: đặt toàn bộ logic nghiệp vụ lọc tên miền, phân loại 6 nhóm, SafeSearch, Whitelist NT6 và thông báo tiếng Việt ở tầng **User-space Python (`agent/dns_proxy.py`)**, đồng thời dùng **`agent/dns_guard.py`** gọi chính Windows Firewall (tức tầng WFP có sẵn, đã được Microsoft ký số) để khóa chặt cổng `53` và `853` của mọi tiến trình khác.

---

## 4. Kiến trúc tổng hợp được chọn trong OpenGuard Kids

```mermaid
flowchart LR
    subgraph UserSession["Phiên chuẩn 'be' (Không có quyền Admin)"]
        Browser["Trình duyệt Edge / Chrome / Firefox"]
        Tray["OGK Tray UI (pystray)"]
    end

    subgraph SystemService["Windows Service 'OpenGuardKids' (LocalSystem)"]
        Svc["service.py + Device.sync<br/>(Xác thực Ed25519)"]
        DNS["DNSProxyRuntime<br/>127.0.0.1:53 & [::1]:53"]
        Page["HTTP BlockPage<br/>127.0.0.2:80 (NT4)"]
        Guard["dns_guard.py (D11)<br/>• Firewall chặn UDP/TCP 53 & 853<br/>• Registry tắt DoH trình duyệt<br/>• Watchdog giữ Loopback DNS"]
    end

    Svc -->|"apply_signed_envelope()"| DNS
    Svc -->|"start() / stop()"| Guard
    Browser -->|"DNS Query"| DNS
    DNS -->|"Chặn -> A 127.0.0.2"| Browser
    Browser -->|"HTTP GET"| Page
    DNS -->|"on_dns_block (chỉ miền cấp 2 - NT2)"| Svc
    Svc -->|"IPC 127.0.0.1:18741"| Tray
```

Nhờ sự phối hợp này, giải pháp của nhóm hội tụ đủ 5 ưu điểm:
1. **Đáp ứng trọn vẹn đặc tả F2**: Lọc ≥ 200 tên miền thuộc 6 nhóm (`categories.csv`), khớp mọi miền con, cưỡng chế SafeSearch trên Google/YouTube/Bing (kể cả chặn rò rỉ `HTTPS RR QTYPE=65`), và bảo vệ bất biến danh sách khẩn cấp **NT6** (`tongdai111.vn`, cổng trường học).
2. **Bảo vệ tuyệt đối quyền riêng tư (NT2)**: Không cài Root CA, không giải mã HTTPS, chỉ ghi nhận tên miền cấp hai (`extract_registrable_domain`) và tự động ngừng ghi nhận ngay khi biểu tượng khay gặp sự cố (**NT1**).
3. **Giải thích minh bạch hai kênh (NT4 & D2)**: Khi chặn HTTP hiển thị trang giải thích tiếng Việt tại `127.0.0.2:80`; khi chặn HTTPS (trình duyệt không mở trang HTTP vì khác chứng chỉ) trẻ vẫn nhận được ngay thông báo giải thích tiếng Việt từ khay hệ thống kèm gợi ý nút *"Báo chặn nhầm"* (**NT3**).
4. **Chống vượt rào đa lớp (D11)**: Kết hợp khóa Firewall cổng `53`/`853`, khóa Group Policy tắt DoH trình duyệt, trả `NXDOMAIN` cho canary domain và lắng nghe Dual-Stack IPv4/IPv6.
5. **Hiệu năng nhẹ & triển khai sạch**: Chạy gọn trong một Windows Service duy nhất (`OpenGuardKids`), khôi phục tức thì từ bộ đệm đĩa khi khởi động ngoại tuyến.

---

## 5. Quyết định kiến trúc khi mất kết nối dài ngày (`N = 7 ngày` — Giữ luật đã ký & Cảnh báo)

Đặc tả giao thức đặt ra bài toán thiết kế: *"Sau `N` ngày Agent mất kết nối hoàn toàn với Server (không nhận được Heartbeat và không tải được Policy mới), hệ thống nên chọn `fail-open` (mở tự do) hay `fail-closed` (khóa/giữ chặn)?"*

Nhóm thống nhất lựa chọn ngưỡng **`N = 7 ngày`** kèm chiến lược **Giữ nguyên chính sách đã xác minh (`Cached Policy Fail-Closed`) + Cảnh báo sau 7 ngày + Khóa ngay khi phát hiện vô hiệu hóa toàn bộ card mạng vật lý** (`agent/agent.py` `offline_warning()`, `agent/network.py` `adapters_disabled()`):

| Phương án | Hành vi khi mất kết nối | Đánh giá an toàn & trải nghiệm | Quyết định |
| :--- | :--- | :--- | :---: |
| **Thuần `Fail-Open`** *(Mở tự do hoàn toàn)* | Gỡ bỏ mọi giới hạn giờ và mở khóa toàn bộ website/ứng dụng bị chặn sau `N` ngày. | **Không chấp nhận được về bảo mật.** Trẻ chỉ cần rút dây mạng khi dùng offline hoặc chặn địa chỉ IP của Server đủ `N` ngày là vô hiệu hóa vĩnh viễn sự đồng hành của phụ huynh. | Loại |
| **Cực đoan `Hard Fail-Closed`** *(Khóa chết phiên ngay khi mất mạng)* | Khóa cứng phiên đăng nhập `be` 24/24 bất cứ khi nào mất Wi-Fi hoặc server bảo trì. | Chỉ áp dụng cho trạng thái **vừa ghép đôi nhưng chưa từng nhận được bản luật ký đầu tiên** (*pending first policy*), hoặc khi Windows báo **tất cả card Ethernet/Wi-Fi vật lý bị vô hiệu hóa** (*Device Manager mã 22*, `agent/network.py`). Nếu áp dụng cho mất Wi-Fi thông thường sẽ làm gián đoạn việc học chính đáng của trẻ khi đứt mạng/máy chủ dừng. | Chỉ dùng khi chờ luật đầu tiên hoặc tắt hết card mạng |
| **Giữ luật đã ký & Cảnh báo sau `N = 7 ngày`** *(Cài đặt thực tế của nhóm)* | • **Khi mất mạng thông thường (0 → 7 ngày và sau 7 ngày):** Agent tiếp tục áp dụng đúng bản chính sách đã xác minh chữ ký Ed25519 gần nhất trong SQLite (`agent.db`) / `dns_policy_cache.json` (giữ nguyên hạn mức ngày, lịch tuần, chặn ứng dụng SHA-256, chặn tên miền, SafeSearch và **luôn mở 100% danh sách miễn chặn NT6**).<br>• **Từ mốc `N = 7 ngày` không liên lạc được Server:** Khay hệ thống hiển thị thêm cảnh báo **`"Mất kết nối 7 ngày"`** (`controller.offline_warning()` trong `agent/tray.py`) để trẻ và phụ huynh biết thiết bị đang chạy ngoại tuyến quá 1 tuần; *chưa* tự động chuyển sang tập luật mặc định khác.<br>• **Ngoại lệ chống cố tình tắt mạng:** Nếu WMI báo toàn bộ card mạng vật lý bị vô hiệu hóa (`ConfigManagerErrorCode == 22`), Service ngắt phiên `be` ngay ở nhịp kiểm tra kế tiếp mà không chờ 7 ngày. | • **Chống tấn công cắt liên lạc Server:** Mất mạng không bao giờ giúp trẻ gỡ bỏ luật chặn hay vượt quá quota đã cấp; cố tình Disable card mạng sẽ bị ngắt phiên tức thì.<br>• **Đúng chu kỳ thực tế (`N = 7 ngày`):** Bao phủ trọn 1 tuần lịch học/nghỉ lễ khi gia đình đi vắng hoặc server bảo trì mà không khóa oan việc học.<br>• **Khớp 100% mã nguồn & NT4/NT6:** Khay hệ thống thông báo minh bạch tình trạng ngoại tuyến, và danh sách khẩn cấp NT6 luôn hoạt động. | **Chọn** |
