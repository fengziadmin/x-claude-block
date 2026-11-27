import unittest

from claudelock.config import Config
from claudelock.probes import ProbeReport, ProbeResult, parse_ipify, parse_ipwho, run_probes


class ParserTest(unittest.TestCase):
    def test_ipwho(self):
        body = b'''{
          "ip": "203.0.113.10", "success": true, "country": "Canada", "country_code": "CA",
          "connection": {"asn": 812, "org": "Rogers Communications Canada Inc.", "isp": "Rogers"}
        }'''
        parsed = parse_ipwho(body)
        self.assertEqual(parsed["ip"], "203.0.113.10")
        self.assertEqual(parsed["country"], "CA")
        self.assertEqual(parsed["asn"], "AS812")
        self.assertIn("Rogers", parsed["org"])

    def test_ipwho_error(self):
        with self.assertRaises(Exception):
            parse_ipwho(b'{"success": false, "message": "reserved range"}')

    def test_ipify(self):
        parsed = parse_ipify(b'{"ip": "203.0.113.10"}')
        self.assertEqual(parsed["ip"], "203.0.113.10")
        self.assertIsNone(parsed["country"])


class ConsensusTest(unittest.TestCase):
    def test_ip_only_probe_does_not_break_country_consensus(self):
        results = [
            ProbeResult(name="cloudflare", url="x", ok=True, ip="1.2.3.4", country="CA"),
            ProbeResult(name="ipwho", url="x", ok=True, ip="1.2.3.4", country="CA", asn="AS812"),
            ProbeResult(name="ipify", url="x", ok=True, ip="1.2.3.4"),
        ]
        report = ProbeReport(results=results, quorum=2, require_ip_agreement=True, checked_at=0)
        self.assertTrue(report.ok)
        self.assertEqual(report.consensus_country, "CA")
        self.assertEqual(report.consensus_asn, "AS812")

    def test_disagreement_blocks(self):
        results = [
            ProbeResult(name="a", url="x", ok=True, ip="1.2.3.4", country="CA"),
            ProbeResult(name="b", url="x", ok=True, ip="5.6.7.8", country="CN"),
        ]
        report = ProbeReport(results=results, quorum=2, require_ip_agreement=True, checked_at=0)
        self.assertFalse(report.ok)
        self.assertFalse(report.ip_agreement)


class RunProbesTest(unittest.TestCase):
    def test_uses_injected_fetcher_and_enforces_public_ip(self):
        cfg = Config()
        payloads = {
            "cloudflare": b"ip=1.2.3.4\nloc=CA\n",
            "ipwho": b'{"ip":"1.2.3.4","success":true,"country_code":"CA","connection":{"asn":812,"org":"Rogers"}}',
            "ipify": b'{"ip":"1.2.3.4"}',
        }

        def fetcher(url, timeout):
            for name, body in payloads.items():
                if name in url or (name == "ipwho" and "ipwho" in url):
                    return 200, body
            return 200, b"{}"

        report = run_probes(cfg, fetcher)
        self.assertTrue(report.quorum_met)
        self.assertTrue(report.ok)

    def test_private_ip_is_rejected(self):
        cfg = Config()

        def fetcher(url, timeout):
            if "cloudflare" in url:
                return 200, b"ip=192.168.1.10\nloc=CA\n"
            return 200, b'{"ip":"192.168.1.10"}'

        report = run_probes(cfg, fetcher)
        self.assertFalse(report.ok)
        self.assertEqual(report.successes, [])


if __name__ == "__main__":
    unittest.main()
