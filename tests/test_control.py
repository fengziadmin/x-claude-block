import json
import os
import shutil
import tempfile
import unittest
import urllib.error
import urllib.request

from claudelock import history
from claudelock.config import Config
from claudelock.control import ControlApp, ControlServer
from claudelock.state import GuardState
from claudelock.testing import FakeProbeSource, FixedNetState


class ControlTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="claudelock-ctl-")
        self.old = os.environ.get("CLAUDELOCK_HOME")
        os.environ["CLAUDELOCK_HOME"] = self.tmp
        self.cfg = Config.from_dict(
            {
                "expected": {"countries": ["CA"], "blocked_countries": ["CN"], "asns": ["AS812"]},
                "probes": {"quorum": 2, "ttl_seconds": 10, "interval_seconds": 2},
                "proxy": {"port": 0},
                "control": {"port": 0},
            }
        )
        self.probes = FakeProbeSource("ca")
        self.state = GuardState(
            self.cfg, probe_fn=self.probes, netstate_fn=FixedNetState(), persist=False
        )
        self.config_path = os.path.join(self.tmp, "config.json")
        self.cfg.save(self.config_path)
        self.app = ControlApp(self.state, self.config_path, token="secret-token")
        self.server = ControlServer(self.app, "127.0.0.1", 0).start()
        self.base = "http://127.0.0.1:%d" % self.server.port

    def tearDown(self):
        self.server.stop()
        self.state.close_tunnels("test")
        if self.old is None:
            os.environ.pop("CLAUDELOCK_HOME", None)
        else:
            os.environ["CLAUDELOCK_HOME"] = self.old
        shutil.rmtree(self.tmp, ignore_errors=True)

    def call(self, method, path, token=None):
        request = urllib.request.Request(
            self.base + path,
            method=method,
            data=b"" if method == "POST" else None,
        )
        if token:
            request.add_header("X-ClaudeLock-Token", token)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=10) as response:
                body = response.read()
                content_type = response.headers.get("Content-Type", "")
                return response.status, body, content_type
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), exc.headers.get("Content-Type", "")

    def test_status_and_health_before_verification(self):
        status, body, _ = self.call("GET", "/status")
        self.assertEqual(status, 200)
        snapshot = json.loads(body)
        self.assertEqual(snapshot["state"], "verifying")
        self.assertFalse(snapshot["verdict"])
        health, _, _ = self.call("GET", "/health")
        self.assertEqual(health, 503)

    def test_interception_history_is_bounded_and_survives_restart(self):
        status, body, _ = self.call("GET", "/interceptions")
        self.assertEqual((status, json.loads(body)["records"]), (200, []))
        writer = GuardState(self.cfg)
        for port in range(1, history.LIMIT + 2):
            writer.record_blocked("example.test", port, "域名策略阻断")
        writer.record_allowed("allowed.test", 443)
        writer.record_blocked("down.test", 443, "上游连接失败", intercepted=False)
        del writer
        # Independent instances share the same on-disk history.
        status, body, _ = self.call("GET", "/interceptions")
        records = json.loads(body)["records"]
        self.assertEqual(status, 200)
        self.assertEqual(len(records), history.LIMIT)
        self.assertEqual(records[-1]["target"], "example.test:2")
        self.assertEqual(records[0]["target"], "example.test:%d" % (history.LIMIT + 1))
        self.assertEqual(records[0]["source"], "proxy")
        self.assertEqual(records[0]["reason"], "域名策略阻断")
        if os.name == "posix":  # Windows uses inherited ACLs.
            self.assertEqual(os.stat(os.path.join(self.tmp, history.FILENAME)).st_mode & 0o777, 0o600)

    def test_check_then_health_ok(self):
        status, body, _ = self.call("POST", "/check")
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertTrue(payload["ok"])
        health, body, _ = self.call("GET", "/health")
        self.assertEqual(health, 200)
        self.assertTrue(json.loads(body)["ok"])

    def test_lock_requires_token(self):
        status, _, _ = self.call("POST", "/lock")
        self.assertEqual(status, 401)
        status, body, _ = self.call("POST", "/lock", token="secret-token")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["locked"])

    def test_pause_and_resume(self):
        status, body, _ = self.call("POST", "/pause?minutes=2", token="secret-token")
        self.assertEqual(status, 200)
        self.assertIn("paused_until", json.loads(body))
        _, body, _ = self.call("GET", "/status")
        self.assertEqual(json.loads(body)["state"], "paused")
        health, _, _ = self.call("GET", "/health")
        self.assertEqual(health, 503)
        status, _, _ = self.call("POST", "/resume", token="secret-token")
        self.assertEqual(status, 200)

    def test_dashboard_html(self):
        status, body, content_type = self.call("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", content_type)
        html = body.decode("utf-8")
        self.assertIn("ClaudeLock", html)
        self.assertIn("出口锁", html)

    def test_reload(self):
        status, body, _ = self.call("POST", "/reload", token="secret-token")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["reloaded"])

    def test_shutdown_rejects_superseded_instance_even_with_valid_token(self):
        code, _ = self.app.handle_post("/shutdown", {}, {"instance_id": "previous-generation"}, token="secret-token")
        self.assertEqual(code, 409)
        self.assertEqual(self.call("GET", "/status")[0], 200)

    def test_unknown_route(self):
        status, _, _ = self.call("GET", "/nope")
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
