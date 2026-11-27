import unittest

from claudelock.config import Config
from claudelock.policy import evaluate
from claudelock.testing import FakeProbeSource, FixedNetState


def make_config(**expected):
    base = {
        "expected": {
            "countries": ["CA"],
            "blocked_countries": ["CN", "HK"],
            "asns": ["AS812"],
            "org_contains": ["Rogers"],
            "wifi_ssids": ["Canada"],
        },
        "probes": {"quorum": 2, "ttl_seconds": 10, "interval_seconds": 2},
    }
    base["expected"].update(expected)
    return Config.from_dict(base)


def verdict_for(cfg, mode="ca", net=None):
    probes = FakeProbeSource(mode)
    if net is None:
        net = FixedNetState()()
    elif not hasattr(net, "dns_servers"):
        net = net()
    return evaluate(cfg, probes(), net)


class PolicyTest(unittest.TestCase):
    def test_pass(self):
        verdict = verdict_for(make_config())
        self.assertTrue(verdict.ok, verdict.reason)
        self.assertEqual(verdict.report.consensus_country, "CA")
        self.assertEqual(verdict.report.consensus_asn, "AS812")

    def test_blocked_country(self):
        verdict = verdict_for(make_config(), mode="cn")
        self.assertFalse(verdict.ok)
        self.assertIn("CN", verdict.reason)
        self.assertIn("阻断列表", verdict.reason)

    def test_country_not_in_allowlist(self):
        cfg = make_config(blocked_countries=["CN"])
        cfg.expected.countries = ["US"]
        verdict = verdict_for(cfg)
        self.assertFalse(verdict.ok)
        self.assertIn("不在允许列表", verdict.reason)

    def test_probe_disagreement(self):
        verdict = verdict_for(make_config(), mode="mixed")
        self.assertFalse(verdict.ok)
        self.assertFalse(verdict.report.ip_agreement)
        names = {c.name: c.ok for c in verdict.checks}
        self.assertFalse(names["ip_agreement"])

    def test_probe_failure_fail_closed(self):
        verdict = verdict_for(make_config(), mode="error")
        self.assertFalse(verdict.ok)
        self.assertIn("0/3", verdict.reason)

    def test_asn_mismatch(self):
        cfg = make_config()
        cfg.expected.asns = ["AS13335"]
        verdict = verdict_for(cfg)
        self.assertFalse(verdict.ok)
        self.assertIn("AS812", verdict.reason)

    def test_asn_missing_is_supplemental_warning(self):
        cfg = make_config()
        cfg.expected.asns = ["AS812"]
        probes = FakeProbeSource("ca")
        report = probes()
        for result in report.results:
            result.asn = None
        verdict = evaluate(cfg, report, FixedNetState())
        self.assertTrue(verdict.ok, verdict.reason)
        asn_check = next(c for c in verdict.checks if c.name == "asn_allowed")
        self.assertFalse(asn_check.required)
        self.assertFalse(asn_check.ok)

    def test_org_mismatch(self):
        cfg = make_config(org_contains=["Bell"])
        verdict = verdict_for(cfg)
        self.assertFalse(verdict.ok)
        self.assertIn("Bell", verdict.reason)

    def test_ssid_mismatch(self):
        cfg = make_config()
        verdict = verdict_for(cfg, net=FixedNetState(ssid="ChinaNet")())
        self.assertFalse(verdict.ok)
        self.assertIn("ChinaNet", verdict.reason)

    def test_ssid_unknown_fails_closed(self):
        cfg = make_config()
        net = FixedNetState()()
        net.ssid = None
        net.ssid_error = "SSID redacted by macOS"
        verdict = verdict_for(cfg, net=net)
        self.assertFalse(verdict.ok)
        self.assertIn("无法读取 Wi-Fi SSID", verdict.reason)

    def test_dns_leak_blocks(self):
        cfg = make_config(dns_servers=["1.1.1.1", "8.8.8.8"])
        net = FixedNetState(dns=["1.1.1.1", "8.8.8.8", "114.114.114.114"])()
        verdict = verdict_for(cfg, net=net)
        self.assertFalse(verdict.ok)
        self.assertIn("114.114.114.114", verdict.reason)

    def test_prefix_mismatch(self):
        cfg = make_config(ip_prefixes=["10.0.0.0/8"])
        verdict = verdict_for(cfg)
        self.assertFalse(verdict.ok)
        self.assertIn("不在前缀白名单", verdict.reason)

    def test_exception_never_fails_open(self):
        cfg = make_config()

        class Exploding:
            @property
            def results(self):
                raise RuntimeError("boom")

        verdict = evaluate(cfg, Exploding(), FixedNetState())
        self.assertFalse(verdict.ok)
        self.assertIn("故障关闭", verdict.reason)


if __name__ == "__main__":
    unittest.main()
