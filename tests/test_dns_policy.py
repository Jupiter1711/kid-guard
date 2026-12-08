import io
import json
import unittest
from unittest.mock import patch

from agent import dns_proxy


class DNSPolicyTests(unittest.TestCase):
    def test_poll_uses_web_even_when_empty(self):
        policies = (
            {"blocked_domains": ["old.test"]},
            {"blocked_domains": ["old.test"], "web": {"blocked_domains": ["new.test"]}},
            {"blocked_domains": ["old.test"], "web": {"blocked_domains": []}},
        )
        with (
            patch.object(dns_proxy, "blocked", set()),
            patch.object(dns_proxy, "policy_version", None),
        ):
            for version, (policy, expected) in enumerate(
                zip(policies, ({"old.test"}, {"new.test"}, set()), strict=True)
            ):
                policy["version"] = version
                response = io.BytesIO(json.dumps(policy).encode())
                with (
                    patch.object(dns_proxy.urllib.request, "urlopen", return_value=response),
                    patch.object(dns_proxy.time, "sleep", side_effect=StopIteration),
                    patch.object(dns_proxy, "log"),
                    self.assertRaises(StopIteration),
                ):
                    dns_proxy.poll_policy()
                self.assertEqual(dns_proxy.blocked, expected)
                self.assertEqual(dns_proxy.is_blocked("child.new.test"), "new.test" in expected)
