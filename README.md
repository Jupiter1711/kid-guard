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
python -m uvicorn server.main:app --host 127.0.0.1 --port 8000 --reload
```

- Dashboard phụ huynh: http://127.0.0.1:8000
- Luật dạng JSON: http://127.0.0.1:8000/policy
- Từ trong máy ảo VirtualBox (mạng NAT): http://10.0.2.2:8000/policy

## Chạy agent trong máy ảo

Agent hiện là script Python chạy bằng tài khoản của trẻ (`be`), chưa phải Windows Service. Không cần cài thêm thư viện.

1. Đăng nhập `phuhuynh`, chạy `\\VBoxSvr\ogk\agent\sync.bat` để chép agent vào `C:\ogk\agent`.
2. Đăng xuất, đăng nhập `be`, mở CMD:

```
python C:\ogk\agent\agent.py
```

Agent đọc luật từ `http://10.0.2.2:8000` mỗi 10 giây. Đổi địa chỉ server bằng biến môi trường `OGK_SERVER`.

Đặc tả API: [docs/API.md](docs/API.md)
