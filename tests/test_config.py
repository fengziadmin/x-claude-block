import json
import os
import shutil
import tempfile
import unittest

from claudelock import util
from claudelock.config import Config, ConfigError


class ConfigTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="claudelock-test-")
        self.old = os.environ.get("CLAUDELOCK_HOME")
        os.environ["CLAUDELOCK_HOME"] = self.tmp

    def tearDown(self):
        if self.old is None:
            os.environ.pop("CLAUDELOCK_HOME", None)
        else:
            os.environ["CLAUDELOCK_HOME"] = self.old
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_creates_default_config(self):
        path = util.config_path()
        cfg = Config.load(path)
        self.assertTrue(os.path.exists(path))
        self.assertEqual(cfg.expected.countries, ["CA"])
        self.assertEqual(cfg.proxy.port, 8787)
        self.assertIn("CN", cfg.expected.blocked_countries)
        self.assertEqual(cfg.probes.quorum, 2)
        mode = oct(os.stat(path).st_mode & 0o777)
        if os.name == "posix":  # Windows uses inherited ACLs.
            self.assertEqual(mode, "0o600")

    def test_roundtrip_and_unknown_keys(self):
        cfg = Config()
        cfg.expected.asns = ["as812"]
        cfg.expected.countries = ["ca"]
        cfg.normalize()
        cfg.save()
        with open(util.config_path(), "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        raw["unknown_top"] = {"x": 1}
        raw["expected"]["unknown_nested"] = 42
        raw["probes"]["endpoints"][0]["unknown"] = True
        with open(util.config_path(), "w", encoding="utf-8") as fh:
            json.dump(raw, fh)
        loaded = Config.load()
        self.assertEqual(loaded.expected.asns, ["AS812"])
        self.assertEqual(loaded.expected.countries, ["CA"])

    def test_asn_normalization(self):
        cfg = Config.from_dict({"expected": {"asns": ["812", "AS13335", "as 15169"]}})
        self.assertEqual(cfg.expected.asns, ["AS812", "AS13335", "AS15169"])

    def test_invalid_values(self):
        with self.assertRaises(ConfigError):
            Config.from_dict({"probes": {"quorum": 0}})
        with self.assertRaises(ConfigError):
            Config.from_dict({"probes": {"quorum": 5}})
        with self.assertRaises(ConfigError):
            Config.from_dict({"expected": {"countries": ["CAN"]}})
        with self.assertRaises(ConfigError):
            Config.from_dict({"expected": {"ip_prefixes": ["nope"]}})
        with self.assertRaises(ConfigError):
            Config.from_dict({"probes": {"ttl_seconds": 1, "interval_seconds": 5}})
        with self.assertRaises(ConfigError):
            Config.from_dict({"expected": {"countries": [], "asns": [], "ip_prefixes": []}})

    def test_ephemeral_ports_allowed(self):
        cfg = Config.from_dict({"proxy": {"port": 0}, "control": {"port": 0}})
        self.assertEqual(cfg.proxy.port, 0)


if __name__ == "__main__":
    unittest.main()
