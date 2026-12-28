import ctypes
import unittest
from datetime import datetime, timedelta
from unittest.mock import Mock, patch

from agent.time_policy import OPEN_WEEK, VIETNAM, TimePolicy

with patch.object(ctypes, "windll", Mock(), create=True):
    from agent import agent as runtime


class AgentTimeTests(unittest.TestCase):
    def setUp(self):
        self.start = datetime(2026, 12, 7, 8, 29, 59, tzinfo=VIETNAM)
        self.settings = {
            "quota_weekday_min": 3,
            "quota_weekend_min": 3,
            "schedule": list(OPEN_WEEK),
            "grace_sec": 60,
        }
        self.clock = self.enter_patch(runtime, "datetime")
        self.clock.now.return_value = self.start
        self.monotonic = self.enter_patch(runtime.time, "monotonic", return_value=100)
        self.locked = self.enter_patch(runtime, "is_locked", return_value=False)
        self.idle = self.enter_patch(runtime, "idle_seconds", return_value=0)
        self.lock = self.enter_patch(runtime, "lock_screen")
        self.enter_patch(runtime, "save_state")
        self.enter_patch(runtime.threading, "Thread")
        self.state = self.enter_patch(runtime, "load_state")
        self.enter_patch(runtime.Agent, "build_ui", self.build_ui)

    def enter_patch(self, target, name, *args, **kwargs):
        return self.enterContext(patch.object(target, name, *args, **kwargs))

    @staticmethod
    def build_ui(agent):
        agent.big, agent.message, agent.net, agent.rule = (Mock() for _ in range(4))

    def start_agent(self, used=0):
        self.state.return_value = {
            "day": self.start.date().isoformat(),
            "policy": {"version": 1, "time": self.settings},
            "used_seconds": used,
        }
        self.agent = runtime.Agent(Mock())

    def tick(self, seconds):
        self.clock.now.return_value = self.start + timedelta(seconds=seconds)
        self.monotonic.return_value = 100 + seconds
        self.agent.tick()

    def test_schedule_lock_at_exhaustion_then_unlock_at_opening(self):
        self.settings["schedule"][0] = "1" * 17 + "0" + "1" * 30
        self.start_agent(179)
        self.tick(1)  # 08:30, quota exhausted as the slot closes.
        self.lock.assert_called_once()
        self.locked.return_value = True
        self.tick(1800)  # Last tick in the forbidden slot.
        self.locked.return_value = False
        self.tick(1801)  # Unlock just as the schedule opens at 09:00.
        self.tick(1805)  # Five seconds since the last observation of the locked session.
        self.assertGreaterEqual(self.lock.call_count, 2)

    def test_only_schedule_lock_preserves_first_quota_grace(self):
        self.settings["schedule"][0] = "1" * 17 + "0" + "1" * 30
        self.start_agent(178)
        self.tick(1)
        self.locked.return_value = True
        self.tick(1800)
        self.locked.return_value = False
        self.tick(1801)  # First actual quota exhaustion in an allowed slot.
        self.tick(1806)
        self.lock.assert_called_once()
        self.tick(1861)
        self.assertEqual(self.lock.call_count, 2)

    def test_idle_uses_configured_threshold(self):
        self.settings["idle_limit_sec"] = 60
        self.start_agent()
        self.idle.return_value = 59
        self.tick(1)
        self.idle.return_value = 60
        self.tick(2)
        self.idle.return_value = 90
        self.tick(3)
        self.assertEqual(self.agent.used, 1)

    def test_zero_idle_limit_counts_unlocked_seconds_until_quota(self):
        self.settings.update(idle_limit_sec=0, grace_sec=0)
        self.idle.return_value = 1000
        self.start_agent()
        self.locked.return_value = True
        self.tick(1)
        self.assertEqual(self.agent.used, 0)
        self.locked.return_value = False
        for second in range(2, 181):
            self.tick(second)
        self.assertEqual(self.agent.used, 179)
        self.lock.assert_not_called()
        self.tick(181)
        self.assertEqual(self.agent.used, 180)
        self.lock.assert_called_once()

    def test_footer_domain_source(self):
        self.start_agent()
        self.agent.policy["blocked_domains"] = ["old.test"]
        for web, expected in (
            (None, "old.test"),
            ({"blocked_domains": ["a.test"]}, "a.test"),
            ({"blocked_domains": []}, "chưa có"),
        ):
            if web is not None:
                self.agent.policy["web"] = web
            self.agent.show_footer(3)
            text = self.agent.rule.config.call_args.kwargs["text"]
            self.assertIn(f"Miền chặn theo luật: {expected} ·", text)

    def test_custom_warning_on_threshold_only_once(self):
        self.settings["warn_before_min"] = [2]
        self.start_agent(59)
        self.agent.root.bell.assert_not_called()
        self.tick(1)
        self.agent.root.bell.assert_called_once()
        self.agent.message.config.assert_called_with(text="Còn 2 phút nữa là hết giờ hôm nay.")
        for second in range(2, 62):
            self.tick(second)
        self.agent.root.bell.assert_called_once()

    def test_empty_warning_list(self):
        self.settings["warn_before_min"] = []
        self.start_agent(120)
        self.agent.root.bell.assert_not_called()

    def test_legacy_defaults_survive_policy_refresh(self):
        self.settings.update(idle_limit_sec=60, warn_before_min=[])
        self.start_agent(119)
        legacy = {"version": 2, "quota_minutes": 3}
        self.agent.latest_policy = legacy, TimePolicy.from_policy(legacy)
        self.idle.return_value = 90
        self.tick(1)
        self.assertEqual(self.agent.used, 120)
        self.agent.message.config.assert_called_with(text="Còn 1 phút nữa là hết giờ hôm nay.")
        self.idle.return_value = 300
        self.tick(2)
        self.assertEqual(self.agent.used, 120)

    def test_reject_invalid_time_settings(self):
        for overrides in (
            {"idle_limit_sec": -1},
            {"idle_limit_sec": True},
            {"warn_before_min": "2"},
            {"warn_before_min": [False]},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                TimePolicy.from_policy({"time": {**self.settings, **overrides}})
