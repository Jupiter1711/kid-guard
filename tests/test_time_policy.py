import unittest
from datetime import UTC, datetime, timedelta

from agent.time_policy import OPEN_WEEK, VIETNAM, TimePolicy


class TimePolicyTests(unittest.TestCase):
    def setUp(self):
        self.settings = {
            "quota_weekday_min": 3,
            "quota_weekend_min": 10,
            "schedule": list(OPEN_WEEK),
            "grace_sec": 0,
        }

    def test_all_weekly_slots(self):
        monday = datetime(2026, 12, 7, tzinfo=VIETNAM)
        for day in range(7):
            rows = list(OPEN_WEEK)
            rows[day] = "01" * 24
            rules = TimePolicy.from_policy({"time": dict(self.settings, schedule=rows)})
            for i in range(7 * 48):
                when = monday + timedelta(minutes=30 * i)
                minutes, _, reason = rules.evaluate(when, 0)
                self.assertEqual(minutes, 3 if i // 48 < 5 else 10)
                expected = "outside_schedule" if i // 48 == day and i % 2 == 0 else "allowed"
                self.assertEqual(reason, expected, when)

    def test_slot_boundary_takes_priority_over_quota(self):
        self.settings["schedule"][0] = "1" * 17 + "0" + "1" * 30
        rules = TimePolicy.from_policy({"time": self.settings})
        before = datetime(2026, 12, 7, 8, 29, 59, tzinfo=VIETNAM)
        after = before + timedelta(seconds=1)
        self.assertEqual(rules.evaluate(before, 179), (3, 1, "allowed"))
        self.assertEqual(rules.evaluate(before, 180), (3, 0, "quota_exhausted"))
        self.assertEqual(rules.evaluate(after, 0), (3, 180, "outside_schedule"))
        self.assertEqual(rules.evaluate(after, 180)[2], "outside_schedule")

    def test_weekend_starts_at_vietnam_midnight(self):
        rules = TimePolicy.from_policy({"time": self.settings})
        friday = datetime(2026, 12, 4, 16, 59, 59, tzinfo=UTC)
        self.assertEqual(rules.evaluate(friday, 179)[0], 3)
        self.assertEqual(rules.evaluate(friday + timedelta(seconds=1), 0)[0], 10)

    def test_legacy_policy_and_zero_quota(self):
        rules = TimePolicy.from_policy({"quota_minutes": 90})
        self.assertEqual((rules.weekday_minutes, rules.weekend_minutes), (90, 90))
        self.assertEqual(rules.schedule, OPEN_WEEK)
        rules = TimePolicy.from_policy({"time": dict(self.settings, quota_weekend_min=0)})
        saturday = datetime(2026, 12, 5, tzinfo=VIETNAM)
        self.assertEqual(rules.evaluate(saturday, 0), (0, 0, "quota_exhausted"))
        self.assertEqual(rules.grace_seconds, 0)

    def test_invalid_policy(self):
        for override in (
            {"quota_weekday_min": True},
            {"quota_weekend_min": 1441},
            {"grace_sec": -1},
            {"schedule": ["1" * 48] * 6},
            {"schedule": ["1" * 47] * 7},
            {"schedule": ["1" * 47 + "x"] * 7},
        ):
            with self.subTest(override=override), self.assertRaises(ValueError):
                TimePolicy.from_policy({"time": dict(self.settings, **override)})
