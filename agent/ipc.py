"""Local tray protocol. No generic command execution or policy writes."""

import json
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TOKEN_PATH = Path(__file__).with_name("tray.token")
PORT = 18741


class Handler(BaseHTTPRequestHandler):
    def handle_one_request(self):
        try:
            super().handle_one_request()
        except sqlite3.Error:
            self.close_connection = True
            self.send_error(503)

    def log_message(self, *args):
        # Keep request paths and headers out of the service logs.
        return

    def authorized(self):
        if (
            self.headers.get("Origin")
            or self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}"
        ):
            return self.send_error(403)
        if not secrets.compare_digest(
            self.headers.get("Authorization", "").encode(), self.server.auth
        ):
            return self.send_error(401)
        return True

    def do_POST(self):
        if not self.authorized():
            return
        if self.path != "/requests" or self.server.store is None:
            return self.send_error(404)
        try:
            size = int(self.headers.get("Content-Length", 0))
            if not 1 <= size <= 4096:
                raise ValueError
            self.server.store.submit(json.loads(self.rfile.read(size)))
        except ValueError:
            return self.send_error(400)
        self.reply({"queued": True})

    def do_GET(self):
        if not self.authorized():
            return
        if self.path == "/today" and self.server.store:
            current = self.server.status
            return self.reply({**current, "blocks": self.server.store.summary(current.get("day"))})
        if self.path == "/requests" and self.server.store:
            return self.reply(self.server.store.requests())
        if self.path != "/status":
            return self.send_error(404)
        self.server.pulse = time.monotonic()
        self.reply(self.server.status)

    def reply(self, value):
        data = json.dumps(value, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@contextmanager
def serve(token, port=PORT, store=None):
    if len(token) < 32:
        raise ValueError("Token khay không hợp lệ")
    with ThreadingHTTPServer(("127.0.0.1", port), Handler) as server:
        server.auth = ("Bearer " + token).encode()
        server.pulse = 0
        server.status = {}
        server.store = store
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
