"""Local tray protocol. No generic command execution or policy writes."""

import json
import secrets
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TOKEN_PATH = Path(__file__).with_name("tray.token")
PORT = 18741


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if (
            self.headers.get("Origin")
            or self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}"
        ):
            return self.send_error(403)
        if not secrets.compare_digest(
            self.headers.get("Authorization", "").encode(), self.server.auth
        ):
            return self.send_error(401)
        if self.path != "/status":
            return self.send_error(404)
        data = json.dumps(self.server.status, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@contextmanager
def serve(token, port=PORT):
    if len(token) < 32:
        raise ValueError("Token khay không hợp lệ")
    with ThreadingHTTPServer(("127.0.0.1", port), Handler) as server:
        server.auth = ("Bearer " + token).encode()
        server.status = {}
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    # Run as admin in Program Files. Apply the ACL before writing any secret.
    import os

    import win32security as security

    path = str(TOKEN_PATH)
    TOKEN_PATH.touch()
    acl = security.ACL()
    for account, rights in [("S-1-5-18", 0x1F01FF), ("S-1-5-32-544", 0x1F01FF)]:
        acl.AddAccessAllowedAce(2, rights, security.ConvertStringSidToSid(account))
    sid = security.LookupAccountName(None, os.environ["COMPUTERNAME"] + "\\be")[0]
    acl.AddAccessAllowedAce(2, 0x120089, sid)
    security.SetNamedSecurityInfo(
        path,
        security.SE_FILE_OBJECT,
        security.DACL_SECURITY_INFORMATION | security.PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        acl,
        None,
    )
    TOKEN_PATH.write_text(secrets.token_urlsafe(32), encoding="ascii")
