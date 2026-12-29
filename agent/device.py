"""Device-side API v1. Only the network worker rotates credentials."""

import base64
import hashlib
import http.client
import json
import logging
import os
import sqlite3
import threading
import time
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from functools import partial
from pathlib import Path
from queue import SimpleQueue

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

if __package__:
    from .cache import Store, is_busy
    from .heartbeat import parse_response
    from .realtime import listen
    from .time_policy import TimePolicy
    from .transport import connection
else:
    from cache import Store, is_busy
    from heartbeat import parse_response
    from realtime import listen
    from time_policy import TimePolicy
    from transport import connection

DATABASE = Path(os.environ.get("ProgramData", ".")) / "OpenGuardKids" / "agent.db"
KEY = Path(__file__).with_name("server_pub.pem")


def verify(envelope, key, child, minimum):
    policy = envelope["policy"]
    if not isinstance(key, Ed25519PublicKey) or envelope.get("kid") != "k1":
        raise ValueError("Sai khóa policy")
    raw = json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    try:
        key.verify(base64.b64decode(envelope["sig"], validate=True), raw)
    except InvalidSignature as exc:
        raise ValueError("Chữ ký không hợp lệ") from exc
    if type(policy["child_id"]) is not int or policy["child_id"] != child:
        raise ValueError("Sai hồ sơ trẻ")
    if type(policy["version"]) is not int or policy["version"] < minimum:
        raise ValueError("Policy cũ")
    return policy, TimePolicy.from_policy(policy)


class Unauthorized(OSError):
    pass


def request(server, path, body=None, token=None, *, headers_out=None):
    conn = connection(server)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        payload = None if body is None else json.dumps(body).encode()
        conn.request("GET" if body is None else "POST", "/api/v1" + path, payload, headers)
        response = conn.getresponse()
        result = json.loads(response.read(1048576))
        if not isinstance(result, dict):
            raise ValueError("Phản hồi không hợp lệ")
        if response.status == 401:
            raise Unauthorized(result.get("error"))
        if not 200 <= response.status < 300:
            raise OSError(response.status)
        if headers_out is not None:
            headers_out["date"] = response.getheader("Date")
        return result
    finally:
        conn.close()


class Device:
    tokens_dirty = False
    paused = None
    policy_date = None
    rejected_token = None

    def persist_tokens(self):
        self.store.put("device", self.tokens)
        self.tokens_dirty = False

    def __init__(self, store):
        self.wipe_lock = threading.Lock()
        self.pending_wipes = set()
        self.wake = threading.Event()
        self.ack_due = threading.Event()
        self.inbox = SimpleQueue()
        self.state = "locked"
        self.store = store
        self.tokens = store.get("device")
        self.server = store.get("server")
        raw_key = KEY.read_bytes()
        self.public_key_pem = raw_key.decode("utf-8")
        self.key = load_pem_public_key(raw_key)
        self.version = 0
        envelope = store.get("signed")
        self.cached = self.checked(envelope) if envelope else None
        self.signed_envelope = envelope if self.cached else None

    def checked(self, envelope):
        checked = verify(envelope, self.key, self.tokens["child_id"], self.version)
        self.version = checked[0]["version"]
        return checked

    def authorized_request(self, path, body):
        # Recheck immediately before each transmission, including after token rotation.
        if self.paused is not None and self.paused.is_set():
            if path == "/heartbeat" or (
                path == "/events/batch" and any(e["type"] != "tray_failure" for e in body["events"])
            ):
                raise InterruptedError("D7: paused activity transmission")
        if path in ("/events/batch", "/child-requests/sync"):
            with self.wipe_lock:
                if self.pending_wipes:
                    raise InterruptedError("Wipe awaiting local commit")
        if path == "/policy":
            headers = {}
            result = request(
                self.server, path, body, self.tokens["access_token"], headers_out=headers
            )
            self.policy_date = None
            if headers.get("date"):
                try:
                    stamp = parsedate_to_datetime(headers["date"])
                    if stamp.tzinfo is not None:
                        self.policy_date = stamp
                except (ValueError, OverflowError):
                    logging.warning("Invalid HTTP Date on policy response")
            return result
        return request(self.server, path, body, self.tokens["access_token"])

    def send(self, path, body=None):
        if self.tokens_dirty:
            self.persist_tokens()
        if self.tokens.get("revoked"):
            raise Unauthorized("revoked")
        try:
            return self.authorized_request(path, body)
        except Unauthorized as exc:
            if exc.args[0] != "token_expired":
                self.revoke()
                raise
        self.refresh()
        return self.authorized_request(path, body)

    def refresh(self):
        refresh = {k: self.tokens[k] for k in ("device_id", "refresh_token")}
        try:
            updated = request(self.server, "/token/refresh", refresh)
        except Unauthorized:
            self.revoke()
            raise
        if any(updated[k] != self.tokens[k] for k in ("device_id", "child_id")):
            raise ValueError("Sai thiết bị")
        self.tokens = updated
        self.tokens_dirty = True
        self.persist_tokens()

    def revoke(self):
        self.tokens = {"child_id": self.tokens["child_id"], "revoked": True}
        self.tokens_dirty = True
        self.persist_tokens()

    def child_report(self):
        # The IPC thread may use the current token, but only sync rotates it.
        token = self.tokens.get("access_token")
        if not token:
            raise Unauthorized("revoked")
        try:
            return request(self.server, "/child-view", {}, token)["path"]
        except Unauthorized:
            self.wake.set()
            raise

    def heartbeat(self):
        saved = self.store.get("usage", {})
        confirmed = saved.get("commands", {}).get("acks", [])[:100]
        body = {
            "state": self.state,
            "policy_version": self.version,
            "used_sec_today": min(86400, int(saved.get("used_seconds", 0))),
            "agent_time": datetime.now(UTC).isoformat(),
            "acked_commands": confirmed,
        }
        self.receive(self.send("/heartbeat", body), confirmed)

    def receive(self, payload, confirmed=()):
        when, commands = parse_response(payload)
        for command in commands:
            key = command.get("id")
            if command.get("type") == "wipe_data" and isinstance(key, str) and key:
                with self.wipe_lock:
                    self.pending_wipes.add(key)
        self.inbox.put((when, time.monotonic(), commands, confirmed))

    def can_upload(self):
        with self.wipe_lock:
            if not self.pending_wipes:
                return True
        seen = self.store.get("usage", {}).get("commands", {}).get("seen", [])
        with self.wipe_lock:
            self.pending_wipes.difference_update(seen)
            return not self.pending_wipes

    def run(self, controller):
        listener = threading.Thread(target=listen, args=(self, controller.stop), daemon=True)
        listener.start()
        try:
            self.sync(controller)
        finally:
            listener.join(timeout=2)

    def sync(self, controller):
        self.paused = controller.paused
        next_beat = 0
        while True:
            self.wake.clear()
            if controller.stop.is_set():
                return
            try:
                if self.rejected_token and self.rejected_token == self.tokens.get("access_token"):
                    if self.rejection == "token_expired":
                        self.refresh()
                    else:
                        self.revoke()
                        controller.online = False
                        return
                if (
                    self.cached
                    and not controller.paused.is_set()
                    and (self.ack_due.is_set() or time.monotonic() >= next_beat)
                ):
                    self.ack_due.clear()
                    next_beat = time.monotonic() + 10
                    self.heartbeat()
                    controller.connected()
                    next_beat = time.monotonic() + 60
                envelope = self.send("/policy")
                checked = self.checked(envelope)
                if checked != self.cached:
                    self.store.put("signed", envelope)
                    controller.latest_policy = checked
                    self.cached = checked
                    self.signed_envelope = envelope
                controller.connected()
                for sync in (
                    partial(
                        self.store.flush,
                        paused=controller.paused.is_set,
                        server_date=self.policy_date,
                    ),
                    self.store.sync_requests,
                ):
                    try:
                        if self.can_upload():
                            sync(self.send)
                    except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
                        controller.online = False
            except sqlite3.Error as exc:
                logging.error("Device database error: %s", exc)
                controller.online = False
                if is_busy(exc):
                    controller.stop.wait(1)
                    continue
            except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
                controller.online = False
            delay = (
                10
                if controller.paused.is_set() or not self.cached
                else max(1, min(10, next_beat - time.monotonic()))
            )
            self.wake.wait(delay)


def save_pairing(store, server, tokens):
    if type(tokens.get("child_id")) is not int or not all(
        isinstance(tokens.get(k), str) and tokens[k]
        for k in ("device_id", "access_token", "refresh_token")
    ):
        raise ValueError("Phản hồi ghép đôi không hợp lệ")
    with store.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        saved = dict(
            db.execute("SELECT key,value FROM settings WHERE key IN ('device','server','signed')")
        )
        if "signed" in saved:
            raise ValueError("Thiết bị đã có luật")
        if "device" in saved:
            old = json.loads(saved["device"])
            if (
                not old.get("revoked")
                or json.loads(saved["server"]) != server
                or old["child_id"] != tokens["child_id"]
            ):
                raise ValueError("Chỉ ghép lại đúng máy chủ và hồ sơ trẻ đang chờ")
        db.executemany(
            "INSERT OR REPLACE INTO settings VALUES (?,?)",
            [("server", json.dumps(server)), ("device", json.dumps(tokens))],
        )


def machine_fingerprint():
    import winreg

    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as key:
        guid = winreg.QueryValueEx(key, "MachineGuid")[0]
    return hashlib.sha256(guid.encode()).hexdigest()


def enroll():
    import ctypes
    import getpass

    import win32service
    import win32serviceutil

    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise SystemExit("Cần quyền quản trị viên")
    if win32serviceutil.QueryServiceStatus("OpenGuardKids")[1] != win32service.SERVICE_STOPPED:
        raise SystemExit("Dừng service trước khi ghép đôi")
    try:
        store = Store(DATABASE)
        old = store.get("device")
        if store.get("signed") or (old and not old.get("revoked")):
            raise SystemExit("Đã có hồ sơ. Service sẽ tiếp tục tải luật nếu cần.")
        if old:
            server = store.get("server")
            print(
                f"Chỉ nhập mã cho trẻ {old['child_id']} trên {server}. Mã của trẻ khác cũng có thể bị dùng trên server."
            )
        else:
            server = input("Server (ví dụ http://10.0.2.2:8000): ").strip()
        if not isinstance(load_pem_public_key(KEY.read_bytes()), Ed25519PublicKey):
            raise SystemExit("Cần khóa Ed25519")
        body = {
            "code": getpass.getpass("Mã ghép: "),
            "device_name": os.environ["COMPUTERNAME"],
            "fingerprint": machine_fingerprint(),
        }
        tokens = request(server, "/enroll", body)
        save_pairing(store, server, tokens)
        print("Đang chờ luật đã ký. Phiên trẻ bị khóa cho đến khi có luật hợp lệ.")
    finally:
        win32serviceutil.StartService("OpenGuardKids")


if __name__ == "__main__":
    enroll()
