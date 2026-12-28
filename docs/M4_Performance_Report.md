# Phụ lục Kỹ thuật Mạng M4 — Đo lường & Đánh giá Hiệu năng Hệ thống

> **Phân hệ**: Agent Service & DNS Proxy Cục bộ (`agent/service.py`, `agent/dns_service.py`, `agent/dns_proxy.py`)
> **Công cụ đo tự động (có thể tái lập 100%)**: [`scripts/benchmark_m4.py`](../scripts/benchmark_m4.py)
> **Lệnh tái lập**: `python scripts/benchmark_m4.py`

---

> **Phạm vi đo CPU/RAM**: Phép đo tài nguyên bên dưới đo **tiến trình worker DNS độc lập** (`DNSProxyRuntime(sync_mode="external")` + bảng 225 miền `categories.csv` + vòng lặp 1 giây truy vấn SQLite `Store`), **chưa bao gồm** luồng quét tiến trình ứng dụng `psutil.process_iter()` (`monitor_apps`), luồng WMI theo dõi card mạng (`watch_adapters`) và kết nối WebSocket (`agent/realtime.py`) của Windows Service đầy đủ.

## 1. Môi trường thực nghiệm & Phương pháp đo

Mọi phép đo đều sử dụng bộ đếm phần cứng đơn điệu độ phân giải nano-giây (`time.perf_counter_ns()`) cho độ trễ và thư viện `psutil` trên **tiến trình worker DNS tách biệt** (để luồng sinh tải không làm nhiễu số liệu CPU/RAM của tiến trình được đo). Mỗi phép đo lấy **`N = 50` mẫu độc lập** (vượt yêu cầu tối thiểu 30 mẫu của đặc tả M4), sau khi đã khởi động làm nóng (*warmup*) socket và bảng phân loại 225 tên miền (`categories.csv`).

| Tham số môi trường | Giá trị thực tế |
| :--- | :--- |
| **Hệ điều hành** | Windows 11 (`10.0.26300`, kiến trúc `AMD64`) |
| **Trình thông dịch Python** | Python `3.12.7` (`psutil 7.2.2`, `cryptography 51.0.1`) |
| **Phần cứng thử nghiệm** | 4 luồng CPU logic (`cpu_logical_cores = 4`), `7.84 GB` RAM |
| **Cỡ mẫu mỗi phép đo (`N`)** | **`50` mẫu** (riêng pha tải đỉnh sinh liên tục `19.078` truy vấn trong `5,03 giây`) |
| **Tên miền kiểm thử** | Hoàn toàn an toàn/trung tính (`hcmus.edu.vn`, `tongdai111.vn`, `khanacademy.org`, `blocked-m4.example`, `tiktok.com`, `www.google.com`, `www.youtube.com`, `www.bing.com`) |

---

## 2. Phép đo 1 — Mức sử dụng CPU & RAM lúc Rảnh (Idle) và Cao điểm (Peak) của tiến trình DNS Proxy

- **Trạng thái Rảnh (*Idle*):** Tiến trình con chạy `DNSProxyRuntime(sync_mode="external")` (lắng nghe Dual-Stack IPv4/IPv6 + HTTP BlockPage + 225 tên miền phân loại) kèm vòng lặp 1 giây đọc SQLite `Store`, không có lưu lượng duyệt web *(chưa bật luồng quét tiến trình ứng dụng `monitor_apps` và WMI `watch_adapters`)*. Lấy `N = 50` mẫu (mỗi mẫu cách nhau `100 ms`).
- **Trạng thái Cao điểm (*Peak Burst Stress*):** 8 luồng đồng thời bắn truy vấn DNS hỗn hợp liên tục không nghỉ trong `5,03 giây`, đạt lưu lượng thực tế **`19.078` truy vấn (`3.790,2 QPS` — cao gấp ~200 lần lưu lượng duyệt web bình thường của một máy trẻ)** trong khi lấy `N = 50` mẫu CPU/RAM.

> **Lưu ý chuẩn đo `psutil` trên hệ thống đa nhân:** `psutil.Process.cpu_percent()` tính theo thang nhân CPU (tối đa `400%` trên máy 4 luồng logic). Bảng dưới ghi song song cả **giá trị thô `psutil` (%)** lẫn **tỷ lệ quy đổi trên toàn máy (`÷ 4 nhân`)**.

| Trạng thái | Chỉ số | Cỡ mẫu (`N`) | Min | Mean | **p50 (Trung vị)** | **p95** | Max | Quy đổi toàn máy (4 nhân, ở `p50` / `p95`) |
| :--- | :--- | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| **Rảnh (Idle)** | CPU (`psutil %`) | 50 | `0.00%` | `0.67%` | **`0.00%`** | **`0.00%`** | `16.80%` | **`0.00%` / `0.00%`** *(TB `0.17%`)* |
| **Rảnh (Idle)** | RAM `RSS (MB)` | 50 | `34.34 MB` | `34.34 MB` | **`34.34 MB`** | **`34.34 MB`** | `34.34 MB` | Chiếm `0.43%` tổng RAM `7.84 GB` |
| **Cao điểm (`3.790 QPS`)** | CPU (`psutil %`) | 50 | `83.10%` | `176.84%` | **`172.00%`** | **`238.75%`** | `266.00%` | **`43.00%` / `59.69%`** *(dưới bão `3.790 QPS`)* |
| **Cao điểm (`3.790 QPS`)** | RAM `RSS (MB)` | 50 | `34.38 MB` | `34.50 MB` | **`34.47 MB`** | **`34.58 MB`** | `34.59 MB` | Chỉ tăng **`+0.25 MB`** sau `19.078` truy vấn |

### Nhận xét Phép đo 1
1. **Rất nhẹ khi chạy nền:** Lúc rảnh, Agent gần như không tiêu thụ CPU (`p50 = p95 = 0.00%`, trung bình chỉ `0.17%` toàn máy) và chỉ chiếm **`34.34 MB` RAM** (nhỏ hơn khoảng 5 lần so với một tab trình duyệt Chrome/Edge thông thường).
2. **Không rò rỉ bộ nhớ (Zero Memory Leak):** Sau khi xử lý dồn dập hơn **19.000 gói DNS đa luồng** ở cường độ `3.790 QPS`, RAM `RSS` chỉ dao động từ `34.34 MB` lên `34.59 MB` (`+0.25 MB`), chứng tỏ các luồng worker và bộ đệm vòng sự kiện (`MAX_BLOCK_EVENTS = 200`) được thu hồi gọn gàng.

---

## 3. Phép đo 2 — Độ trễ Phân giải DNS (`p50`, `p95`): Không có Agent vs Có Agent

Để loại bỏ nhiễu dao động Internet và đo chính xác cả **chi phí xử lý thuần do mã Python cộng thêm ($\Delta$)** lẫn **trải nghiệm thực tế trên mạng NAT**, nhóm tiến hành song song 2 thí nghiệm kiểm soát (`N = 50` mẫu/nhánh):

### 3.1. Thí nghiệm 2A — Upstream cục bộ (`0 ms` RTT giả lập) nhằm tách chi phí thuần của Proxy

| Kịch bản đo (`N = 50` mẫu) | Min (ms) | Mean (ms) | **p50 (ms)** | **p95 (ms)** | Max (ms) | Chênh lệch so với Không Agent ($\Delta_{p50}$ / $\Delta_{p95}$) |
| :--- | :-: | :-: | :-: | :-: | :-: | :-: |
| **Không có Agent** *(Direct Upstream)* | `0.082` | `0.095` | **`0.093`** | **`0.109`** | `0.224` | *Đường cơ sở (Baseline)* |
| **Có Agent — Cho phép (`Forward`)** | `0.569` | `0.637` | **`0.626`** | **`0.722`** | `0.817` | **`+0.533 ms` / `+0.613 ms`** |
| **Có Agent — Bị chặn (`Sinkhole 127.0.0.2`)** | `0.344` | `0.363` | **`0.358`** | **`0.396`** | `0.469` | `+0.265 ms` / `+0.287 ms` *(tự trả tại Loopback)* |
| **Có Agent — Cưỡng chế SafeSearch (`CNAME`)** | `0.318` | `0.361` | **`0.356`** | **`0.395`** | `0.508` | `+0.263 ms` / `+0.286 ms` *(tự trả tại Loopback)* |

### 3.2. Thí nghiệm 2B — Upstream mô phỏng mạng VirtualBox NAT (`~10 ms` RTT thực tế như M1)

| Kịch bản đo (`N = 50` mẫu) | Min (ms) | Mean (ms) | **p50 (ms)** | **p95 (ms)** | Max (ms) | Đánh giá thực tế cho người dùng |
| :--- | :-: | :-: | :-: | :-: | :-: | :--- |
| **Không có Agent** *(Direct NAT Upstream)* | `10.648` | `11.470` | **`11.521`** | **`12.163`** | `12.373` | Đường cơ sở mạng NAT |
| **Có Agent — Cho phép (`Forward`)** | `11.829` | `13.534` | **`13.624`** | **`14.317`** | `15.251` | Tăng **`+2.10 ms`** ở `p50` (`+2.15 ms` ở `p95`), không thể cảm nhận khi duyệt web |
| **Có Agent — Bị chặn (`Sinkhole 127.0.0.2`)** | `0.414` | `0.649` | **`0.650`** | **`0.944`** | `0.999` | **Nhanh hơn ~18 lần** so với Không Agent vì cắt ngay tại máy trạm |
| **Có Agent — Cưỡng chế SafeSearch (`CNAME`)** | `0.327` | `0.396` | **`0.395`** | **`0.460`** | `0.508` | **Nhanh hơn ~29 lần** so với Không Agent vì tổng hợp bản ghi tại RAM |

```mermaid
xychart-beta
    title "So sánh độ trễ DNS p50 và p95 trên mạng NAT ~10ms (ms - thấp hơn là tốt hơn)"
    x-axis ["Khong Agent", "Co Agent (Forward)", "Co Agent (Blocked)", "Co Agent (SafeSearch)"]
    y-axis "Độ trễ (ms)" 0 --> 16
    bar [11.52, 13.62, 0.65, 0.40]
    bar [12.16, 14.32, 0.94, 0.46]
```

*(Cột 1 là trung vị `p50`, cột 2 là phân vị đuôi `p95`.)*

### Nhận xét Phép đo 2
1. **Độ trễ phụ trội cực nhỏ:** Chi phí xử lý thuần của `dns_proxy.py` (phân tích nhị phân RFC 1035 + tra cứu Phễu 5 bậc gồm Whitelist NT6 & 225 tên miền `categories.csv` + tạo socket chuyển tiếp UDP) chỉ là **`0,53 ms` ở `p50`** và **`0,61 ms` ở `p95`** (Thí nghiệm 2A). Con số dưới `1 ms` này nhỏ hơn hàng trăm lần so với ngưỡng cảm nhận của con người (`~100 ms`) và chỉ xuất hiện ở gói đầu tiên trước khi Windows `dnscache` lưu đệm theo `TTL = 60s`.
2. **Tối ưu hóa nhánh Chặn và SafeSearch:** Do cắt đứt truy vấn ngay trên Loopback mà không phải chờ vòng mạng ra Upstream (`10.0.2.3:53` / ISP DNS), tên miền bị chặn (`0,65 ms`) và SafeSearch (`0,40 ms`) phản hồi **nhanh hơn 18–29 lần** so với truy vấn thông thường.

---

## 4. Phép đo 3 — Độ trễ Áp dụng Chính sách mới (`Policy Application Latency`)

Phép đo kiểm chứng `N = 50` lần cập nhật chính sách liên tiếp (`v1 → v50` cho kịch bản 3A và `v51 → v100` cho kịch bản 3B), trong đó mỗi phiên bản đều mang chữ ký mật mã **Ed25519** mới, ghi nguyên tử xuống ổ cứng (`tmp` + `os.fsync` + `os.replace`) và xác nhận bằng một gói truy vấn UDP thật trả về Sinkhole `127.0.0.2`:

| Pha áp dụng chính sách (`N = 50` mẫu) | Min (ms) | Mean (ms) | **p50 (ms)** | **p95 (ms)** | Max (ms) | Thành phần chiếm thời gian chính |
| :--- | :-: | :-: | :-: | :-: | :-: | :--- |
| **3A. Xử lý nội bộ Agent** *(Xác thực Ed25519 + cập nhật RAM + ghi nguyên tử xuống đĩa + UDP trả `127.0.0.2`)* | `5.137` | `5.761` | **`5.643`** | **`6.462`** | `8.268` | Lời gọi `os.fsync()` bảo đảm an toàn dữ liệu trên ổ SSD khi mất điện đột ngột |
| **3B. Đồng bộ qua API HTTP + Xử lý Agent** *(`GET /api/v1/policy` trên Loopback + Ed25519 + đĩa + UDP trả `127.0.0.2`)* | `6.633` | `13.464` | **`8.270`** | **`33.865`** | `63.571` | Thiết lập TCP HTTP cục bộ + xác thực chữ ký + `os.fsync()` |

### Đối chiếu với ràng buộc SLA toàn trình của Đặc tả F4
Trong triển khai thực tế với Windows Service `OpenGuardKids` (`agent/service.py` + `agent/device.py`):
- Thành phần đồng bộ kéo luật từ Server (`Device.sync`) kiểm tra `/api/v1/policy` với chu kỳ nghỉ tối đa `T_poll = 10s` (hoặc chu kỳ Heartbeat chuẩn `T_heartbeat = 60s` theo giao thức).
- Thành phần vòng lặp `service.run` chuyển gói `signed_envelope` sang `DNSProxyRuntime.apply_signed_envelope` với độ trễ tối đa `T_tick <= 1s`.
- Thời gian xác thực chữ ký + nạp luật + thực thi UDP thực đo ở `p95` chỉ là **`33,87 ms` (`0,034 giây`)**.

$$T_{\text{áp luật thực tế}} = T_{\text{poll}} + T_{\text{tick}} + T_{\text{apply (p95)}} \le 10 + 1 + 0{,}034 \approx 11{,}03\text{ giây} \ll 60\text{ giây (đạt chuẩn F4)}$$

---

## 5. Tổng hợp Đánh giá Hiệu năng theo Tiêu chuẩn Đồ án

| Hạng mục yêu cầu (M4 / F4) | Ngưỡng mục tiêu | Kết quả thực đo (`N = 50` mẫu) | Kết luận |
| :--- | :--- | :--- | :---: |
| CPU khi máy rảnh | Nhẹ, không gây nóng máy | `p50 = 0.00%`, `p95 = 0.00%` (TB `0.17%` tổng 4 nhân) | **Đạt** |
| RAM tiêu thụ & độ ổn định | Thấp, không memory leak | `34.34 MB` (Idle) → `34.59 MB` max sau `19.078` truy vấn (`+0.25 MB`) | **Đạt** |
| Độ trễ DNS cộng thêm (`Forward`) | Không ảnh hưởng trải nghiệm duyệt web | Chi phí thuần Proxy: `p50 = +0.53 ms`, `p95 = +0.61 ms` | **Đạt** |
| Độ trễ DNS nhánh Chặn & SafeSearch | Phản hồi nhanh cho trang giải thích NT4 | `p50 = 0.36–0.65 ms`, `p95 = 0.40–0.94 ms` | **Đạt** |
| Độ trễ áp dụng luật từ phụ huynh | `<= 60 giây` (F4) | Xử lý & xác thực Ed25519 + ghi đĩa: `p95 = 33.87 ms`; toàn trình `~1–11 giây` | **Đạt** |
