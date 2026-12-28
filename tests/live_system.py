"""Ba vai cho kiểm thử tích hợp: server thật, phụ huynh dùng dashboard, agent giả.

Server chạy bằng uvicorn trong tiến trình riêng với database tạm. Agent giả làm đúng
docs/API.md qua HTTP và WebSocket thật, nhưng không khóa Windows thật.
"""

import base64
import html
import os
import re
import socket
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import httpx2
from websockets.sync.client import connect

from server import signing

ROOT = Path(__file__).resolve().parent.parent
START_TIMEOUT_SEC = 30
PARENT_EMAIL = "bo.an@example.test"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class LiveServer:
    def __init__(self, folder):
        key_file = folder / "signing_key.pem"
        self.public_key = signing.generate_key(key_file).public_key()
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.process = None
        self.env = os.environ | {
            "OGK_DB_URL": f"sqlite:///{(folder / 'live.db').as_posix()}",
            "OGK_DATA_KEY": base64.b64encode(b"k" * 32).decode(),
            "OGK_SIGNING_KEY_FILE": str(key_file),
        }

    def start(self):
        command = [sys.executable, "-m", "uvicorn", "server.main:app", "--log-level", "warning"]
        command += ["--host", "127.0.0.1", "--port", str(self.port)]
        self.process = subprocess.Popen(command, cwd=ROOT, env=self.env)  # noqa: S603
        deadline = time.monotonic() + START_TIMEOUT_SEC
        while time.monotonic() < deadline and self.process.poll() is None:
            try:
                if httpx2.get(f"{self.url}/login").status_code == 200:
                    return
            except httpx2.TransportError:
                time.sleep(0.1)
        self.stop()
        raise RuntimeError("Server không khởi động được")

    def stop(self):
        self.process.kill()
        self.process.wait()


class ParentBrowser:
    def __init__(self, url):
        self.http = httpx2.Client(base_url=url, follow_redirects=True, timeout=10)
        password = "mat-khau-tich-hop-2026"
        account = {"email": PARENT_EMAIL, "password": password, "password2": password}
        self.csrf = ""
        self.post("/register", **account)
        self.csrf = self.http.get("/api/v1/me").json()["csrf_token"]
        self.post("/children", name="An")
        self.child_id = int(re.search(r"/children/(\d+)/rules", self.http.get("/").text)[1])

    def post(self, path, **form):
        response = self.http.post(path, data={**form, "csrf_token": self.csrf})
        assert response.status_code == 200, (path, response.status_code, response.text)
        return response.text

    def read(self, path="/"):
        return plain_text(self.http.get(path))

    def new_pairing_code(self):
        page = self.post(f"/children/{self.child_id}/pairing-code")
        return re.search(r'<div class="code">(\w{8})</div>', page)[1]


class AgentSim:
    def __init__(self, server, code):
        self.server = server
        self.http = httpx2.Client(base_url=f"{server.url}/api/v1", timeout=5)
        body = {"code": code, "device_name": "PC của An", "fingerprint": uuid4().hex}
        response = self.http.post("/enroll", json=body)
        assert response.status_code == 201, response.text
        self.identity = response.json()
        self.http.headers["Authorization"] = f"Bearer {self.identity['access_token']}"
        self.policy = None
        self.locked = False
        self.bonus_minutes = 0
        self.done = set()
        self.acks = []
        self.queue = []

    @property
    def version(self):
        return self.policy["version"] if self.policy else 0

    def post(self, path, body):
        response = self.http.post(path, json=body)
        response.raise_for_status()
        return response.json()

    def listen(self):
        url = f"{self.server.url.replace('http', 'ws', 1)}/api/v1/ws"
        headers = {"Authorization": self.http.headers["Authorization"]}
        return connect(url, additional_headers=headers)

    def heartbeat(self):
        answer = self.post(
            "/heartbeat",
            {
                "policy_version": self.version,
                "used_sec_today": 600,
                "state": "locked" if self.locked else "active",
                "agent_time": datetime.now(UTC).isoformat(),
                "acked_commands": self.acks,
            },
        )
        self.acks = []
        self.apply(answer)
        return answer

    def apply(self, message):
        """Dùng chung cho phản hồi heartbeat và tin WebSocket. Lệnh đã làm thì chỉ báo lại."""
        for command in message["commands"]:
            if command["id"] not in self.done:
                self.done.add(command["id"])
                if command["type"] == "add_minutes":
                    self.bonus_minutes += command["value"]
                elif command["type"] in ("lock_now", "unlock"):
                    self.locked = command["type"] == "lock_now"
            self.acks.append(command["id"])
        if message["policy_version"] != self.version:
            self.accept_policy(self.http.get("/policy").raise_for_status().json())

    def accept_policy(self, envelope):
        policy = signing.verify_envelope(envelope, self.server.public_key)
        if policy["child_id"] != self.identity["child_id"] or policy["version"] < self.version:
            raise ValueError("Luật của trẻ khác hoặc luật cũ")
        self.policy = policy

    def record(self, kind, **fields):
        now = datetime.now(UTC).isoformat()
        self.queue.append({"event_id": str(uuid4()), "type": kind, "ts": now, **fields})

    def send_events(self):
        return self.post("/events/batch", {"events": self.queue})

    def sync_request(self, item):
        return self.post("/child-requests/sync", {"requests": [item]})["responses"][0]

    def open_child_page(self):
        browser = httpx2.Client(base_url=self.server.url, follow_redirects=True)
        page = browser.get(self.post("/child-view", {})["path"])
        return plain_text(page), plain_text(browser.get("/child/audit"))


def plain_text(response):
    assert response.status_code == 200, response.text
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", response.text)).split())
