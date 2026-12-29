"""Uninstall with the parent's password (F4). The server checks it and records the event.

Run from an elevated prompt: python "%ProgramFiles%\\OpenGuardKids\\uninstall.py"
Every step can be repeated, so run the command again if one of them fails.
"""

import ctypes
import getpass
import hashlib
import http.client
import json
import os
import shutil
import sqlite3
import ssl
from pathlib import Path

if __package__:
    from . import dns_guard
    from .cache import Store
    from .device import DATABASE, machine_fingerprint
    from .transport import CERTIFICATE, connection
else:
    import dns_guard
    from cache import Store
    from device import DATABASE, machine_fingerprint
    from transport import CERTIFICATE, connection

FOLDER = Path(__file__).resolve().parent
SERVICE = "OpenGuardKids"
TRAY_TASK = "OpenGuardKidsTray"
STOP_SECONDS = 60
# dns_guard only resets adapters that are connected now. An unplugged one would keep
# pointing at the removed DNS proxy and have no Internet later.
RESET_DNS = (
    "Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses -contains '127.0.0.1' "
    "-or $_.ServerAddresses -contains '::1' } | ForEach-Object { "
    "Set-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex -ResetServerAddresses "
    "-ErrorAction Stop }"
)
# Not installed, or already marked for deletion by an earlier run.
SERVICE_GONE = {1060, 1072}


def paired_server():
    if not DATABASE.is_file():
        return None
    store = Store(DATABASE)
    return store.get("server") if store.get("device") else None


def ask_server(server, body):
    conn = connection(server)
    try:
        headers = {"Content-Type": "application/json"}
        conn.request("POST", "/api/v1/uninstall", json.dumps(body).encode(), headers)
        return json.loads(conn.getresponse().read(65536))
    finally:
        conn.close()


def get_approval(server):
    body = {
        "email": input("Email phụ huynh: ").strip(),
        "password": getpass.getpass("Mật khẩu phụ huynh: "),
        "fingerprint": machine_fingerprint(),
    }
    while True:
        try:
            reply = ask_server(server, body)
        except (OSError, ValueError, http.client.HTTPException):
            raise SystemExit("Chưa gỡ. Không kết nối được server, thử lại sau.") from None
        if reply.get("approved") is True:
            return
        if reply.get("error") != "code_required":
            raise SystemExit(f"Chưa gỡ. {reply.get('detail', 'Server từ chối.')}")
        body["code"] = input("Mã 6 số trên điện thoại: ").strip()


def remove_service():
    import pywintypes
    import win32service
    import win32serviceutil

    try:
        if win32serviceutil.QueryServiceStatus(SERVICE)[1] != win32service.SERVICE_STOPPED:
            win32serviceutil.StopService(SERVICE)
            win32serviceutil.WaitForServiceStatus(
                SERVICE, win32service.SERVICE_STOPPED, STOP_SECONDS
            )
        win32serviceutil.RemoveService(SERVICE)
    except pywintypes.error as exc:
        if exc.winerror not in SERVICE_GONE:
            raise SystemExit(f"Chưa gỡ xong service: {exc.strerror}. Chạy lại lệnh này.") from None


def system32(name, *args):
    program = str(Path(os.environ["SystemRoot"]) / "System32" / name)
    return dns_guard.run_system_command([program, *args]).returncode == 0


def restore_network():
    # The service already does this when it stops, but not if it had crashed.
    restored = dns_guard.disable_all_protections()["dns"]
    powershell = "WindowsPowerShell/v1.0/powershell.exe"
    if not system32(powershell, "-NoProfile", "-Command", RESET_DNS) or not restored:
        raise SystemExit("Chưa trả được DNS về tự động. Chạy lại lệnh này.")


def forget_certificate():
    """A self-signed certificate must not stay trusted once the agent is gone."""
    if CERTIFICATE.is_file():
        der = ssl.PEM_cert_to_DER_cert(CERTIFICATE.read_text(encoding="ascii").strip())
        thumbprint = hashlib.sha1(der, usedforsecurity=False).hexdigest()
        system32("certutil.exe", "-delstore", "Root", thumbprint)


def remove():
    remove_service()
    system32("schtasks.exe", "/End", "/TN", TRAY_TASK)
    system32("schtasks.exe", "/Delete", "/TN", TRAY_TASK, "/F")
    restore_network()
    forget_certificate()
    os.chdir(os.environ["SystemRoot"])
    folders = (DATABASE.parent, FOLDER)
    for folder in folders:
        shutil.rmtree(folder, ignore_errors=True)
    return [str(folder) for folder in folders if folder.exists()]


def main():
    if FOLDER != (Path(os.environ["ProgramFiles"]) / "OpenGuardKids").resolve():
        raise SystemExit("Hãy chạy tệp uninstall.py trong thư mục đã cài OpenGuard Kids.")
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise SystemExit("Cần quyền quản trị viên")
    try:
        server = paired_server()
    except sqlite3.Error:
        raise SystemExit("Dữ liệu của agent đang bận. Chạy lại lệnh này.") from None
    if server:
        get_approval(server)
    else:
        input("Máy chưa ghép với phụ huynh nào. Bấm Enter để gỡ, Ctrl+C để dừng. ")
    print("Đang gỡ, chờ khoảng một phút.")
    left = remove()
    print("Đã gỡ OpenGuard Kids. DNS của máy đã về tự động.")
    if left:
        print("Còn thư mục đang mở, hãy tự xóa: " + ", ".join(left))


if __name__ == "__main__":
    main()
