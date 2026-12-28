import json
import socket
import tempfile
import threading
import time
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import urlopen

import uvicorn

from agent.time_policy import OPEN_WEEK, VIETNAM, TimePolicy
from server import main


class DashboardPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        cls.addClassCleanup(sock.close)
        cls.url = f"http://127.0.0.1:{sock.getsockname()[1]}"
        server = uvicorn.Server(uvicorn.Config(main.app, log_level="error", lifespan="off"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        cls.addClassCleanup(thread.join, 5)
        cls.addClassCleanup(setattr, server, "should_exit", True)
        deadline = time.monotonic() + 5
        while not server.started:
            if not thread.is_alive() or time.monotonic() > deadline:
                raise RuntimeError("Uvicorn failed to start")
            time.sleep(0.01)

    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(main, "DATA_FILE", Path(folder) / "policy.json"))

    def view(self, path="/", form=None):
        data = urlencode(form).encode() if form is not None else None
        # The test server binds to loopback and all paths are supplied by these tests.
        with urlopen(self.url + path, data=data, timeout=3) as response:  # noqa: S310
            return response.read().decode()

    def test_structured_policy_round_trip(self):
        settings = {"quota_weekday_min": 3, "quota_weekend_min": 10, "schedule": list(OPEN_WEEK)}
        main.save_policy(
            {
                "time": settings,
                "web": {"blocked_domains": ["a.test"], "safesearch": True},
                "blocked_domains": ["legacy.test"],
                "version": 4,
            }
        )
        form = {"quota_weekday_min": 20, "quota_weekend_min": 10, "blocked_domains": ""}
        html = self.view(form=form)
        self.assertRegex(html, r'name="quota_weekday_min"[^>]*value="20"')
        self.assertRegex(html, r'name="quota_weekend_min"[^>]*value="10"')
        self.assertNotIn("legacy.test", html)
        policy = json.loads(self.view("/policy"))
        self.assertEqual(policy["version"], 5)
        self.assertEqual(policy["web"], {"blocked_domains": [], "safesearch": True})
        self.assertEqual(policy["time"]["schedule"], settings["schedule"])
        rules = TimePolicy.from_policy(policy)
        for day, minutes in ((4, 20), (5, 10)):  # Friday and Saturday in December 2026.
            self.assertEqual(rules.evaluate(datetime(2026, 12, day, tzinfo=VIETNAM), 0)[0], minutes)
        for invalid, status in (
            ({"quota_minutes": 30}, 409),
            (dict(form, quota_weekday_min=-1), 422),
            (dict(form, quota_weekend_min=1441), 422),
            ({"quota_weekday_min": 20}, 422),
        ):
            with self.subTest(form=invalid), self.assertRaises(HTTPError) as failure:
                self.view(form=invalid)
            self.assertEqual(failure.exception.code, status)
            self.assertEqual(json.loads(self.view("/policy")), policy)
        self.view(form=dict(form, quota_weekday_min=0, quota_weekend_min=1440))
        policy = json.loads(self.view("/policy"))
        self.assertEqual(
            (policy["time"]["quota_weekday_min"], policy["time"]["quota_weekend_min"]), (0, 1440)
        )

    def test_legacy_policy_round_trip(self):
        html = self.view(form={"quota_minutes": 20, "blocked_domains": "EXAMPLE.test."})
        self.assertRegex(html, r'name="quota_minutes"[^>]*value="20"')
        self.assertIn("example.test", html)
        self.assertEqual(
            json.loads(self.view("/policy")),
            {
                "quota_minutes": 20,
                "blocked_domains": ["example.test"],
                "version": 2,
            },
        )
