"""Device-side API v1. Only the network worker rotates credentials."""

import base64
import hashlib
import http.client
import json
import os
import time
from datetime import UTC, datetime
from pathlib import Path
from queue import SimpleQueue
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

if __package__:
    from .cache import Store
    from .heartbeat import parse_response
    from .time_policy import TimePolicy
else:
    from cache import Store
    from heartbeat import parse_response
    from time_policy import TimePolicy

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


def request(server, path, body=None, token=None):
    address = urlsplit(server)
    if address.scheme == "https":
        transport = http.client.HTTPSConnection
    elif address.scheme == "http" and address.hostname in {"127.0.0.1", "10.0.2.2", "localhost"}:
        transport = http.client.HTTPConnection
    else:
        raise ValueError("Cần HTTPS ngoài môi trường demo")
    conn = transport(address.hostname, address.port, timeout=5)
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
        return result
    finally:
        conn.close()


class Device:
    def __init__(self, store):
        self.inbox = SimpleQueue()
        self.state = "locked"
        self.store = store
        self.tokens = store.get("device")
        self.server = store.get("server")
        self.key = load_pem_public_key(KEY.read_bytes())
        self.version = 0
        envelope = store.get("signed")
        self.cached = self.checked(envelope) if envelope else None

    def checked(self, envelope):
        checked = verify(envelope, self.key, self.tokens["child_id"], self.version)
        self.version = checked[0]["version"]
        return checked

    def send(self, path, body=None):
        if self.tokens.get("revoked"):
            raise Unauthorized("revoked")
        try:
            return request(self.server, path, body, self.tokens["access_token"])
        except Unauthorized as exc:
            if exc.args[0] != "token_expired":
                self.revoke()
                raise
        refresh = {k: self.tokens[k] for k in ("device_id", "refresh_token")}
        try:
            updated = request(self.server, "/token/refresh", refresh)
        except Unauthorized:
            self.revoke()
            raise
        if any(updated[k] != self.tokens[k] for k in ("device_id", "child_id")):
            raise ValueError("Sai thiết bị")
        self.store.put("device", updated)
        self.tokens = updated
        return request(self.server, path, body, self.tokens["access_token"])

    def revoke(self):
        self.tokens = {"child_id": self.tokens["child_id"], "revoked": True}
        self.store.put("device", self.tokens)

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
        when, commands = parse_response(self.send("/heartbeat", body))
        self.inbox.put((when, time.monotonic(), commands, confirmed))

    def sync(self, controller):
        next_beat = 0
        while not controller.stop.is_set():
            try:
                if not controller.paused.is_set() and time.monotonic() >= next_beat:
                    next_beat = time.monotonic() + 10
                    self.heartbeat()
                    next_beat = time.monotonic() + 60
                envelope = self.send("/policy")
                checked = self.checked(envelope)
                if checked != self.cached:
                    self.store.put("signed", envelope)
                    self.cached = checked
                    controller.latest_policy = checked
                controller.online = True
                for sync in (self.store.flush, self.store.sync_requests):
                    try:
                        sync(self.send)
                    except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
                        controller.online = False
            except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
                controller.online = False
            delay = (
                10 if controller.paused.is_set() else max(1, min(10, next_beat - time.monotonic()))
            )
            controller.stop.wait(delay)


def enroll():
    import getpass
    import winreg

    server = input("Server (ví dụ http://10.0.2.2:8000): ").strip()
    store = Store(DATABASE)
    if store.get("device"):
        raise SystemExit("Đã có hồ sơ. Giữ nguyên DB để không gửi nhầm dữ liệu giữa các trẻ.")
    load_pem_public_key(KEY.read_bytes())
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as key:
        guid = winreg.QueryValueEx(key, "MachineGuid")[0]
    body = {
        "code": getpass.getpass("Mã ghép: "),
        "device_name": os.environ["COMPUTERNAME"],
        "fingerprint": hashlib.sha256(guid.encode()).hexdigest(),
    }
    tokens = request(server, "/enroll", body)
    store.put("server", server)
    store.put("device", tokens)
    device = Device(store)
    envelope = device.send("/policy")
    device.checked(envelope)
    store.put("signed", envelope)


if __name__ == "__main__":
    enroll()
