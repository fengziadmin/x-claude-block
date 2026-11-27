import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="claudelock-cli-")
        self.env = dict(os.environ)
        self.env["CLAUDELOCK_HOME"] = self.tmp
        self.env["PYTHONIOENCODING"] = "utf-8"
        self.env["PYTHONPATH"] = os.path.join(ROOT, "plugins", "claudelock")
        self.env["PYTHONPYCACHEPREFIX"] = os.path.join(ROOT, ".pycache")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "claudelock"] + list(args),
            cwd=ROOT,
            env=self.env,
            capture_output=True,
            text=True, encoding="utf-8",
            timeout=60,
        )

    def test_version(self):
        result = self.run_cli("version")
        self.assertEqual(result.returncode, 0)
        self.assertIn("claudelock", result.stdout)

    def test_env_command(self):
        result = self.run_cli("env")
        self.assertEqual(result.returncode, 0)
        self.assertIn("HTTPS_PROXY=\"http://127.0.0.1:8787\"", result.stdout)
        self.assertIn("NO_PROXY=", result.stdout)

    def test_simulate_failover(self):
        result = self.run_cli("simulate")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("BLOCK", result.stdout)
        self.assertIn("403", result.stdout)
        self.assertIn("已建立的外发隧道被主动切断", result.stdout)

    def test_install_dry_run_does_not_write(self):
        claude_dir = os.path.join(self.tmp, "claude")
        os.makedirs(claude_dir)
        result = self.run_cli("install", "--claude-dir", claude_dir, "--bin-dir", os.path.join(self.tmp, "bin"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("预演", result.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "config.json")))
        self.assertFalse(os.path.exists(os.path.join(claude_dir, "settings.json")))

    def test_stop_requires_token_and_waits_for_real_guard(self):
        home = Path(self.tmp)
        config = home / "custom.json"
        config.write_text(json.dumps({
            "arm_on_start": False,
            "proxy": {"port": 0},
            "control": {"port": 0},
        }))
        guard = subprocess.Popen(
            [sys.executable, "-m", "claudelock", "run", "--config", str(config)],
            cwd=ROOT, env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, encoding="utf-8",
        )
        try:
            pid_file = home / "claude-lock.pid"
            deadline = time.monotonic() + 5
            while not pid_file.exists():
                if guard.poll() is not None:
                    self.fail(guard.stderr.read())
                if time.monotonic() >= deadline:
                    self.fail("guard did not start")
                time.sleep(0.05)
            record = json.loads(pid_file.read_text())
            # The listener is a real, authenticated guard, but the record names
            # a different process. It must not receive a shutdown request.
            with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"]) as other:
                try:
                    pid_file.write_text(json.dumps(dict(record, pid=other.pid)))
                    mismatch = self.run_cli("stop")
                    self.assertNotEqual(mismatch.returncode, 0)
                    self.assertIn("PID", mismatch.stderr)
                    self.assertIsNone(other.poll())
                    self.assertIsNone(guard.poll())
                finally:
                    pid_file.write_text(json.dumps(record))
                    if other.poll() is None:
                        other.terminate()
            token_file = home / "control.token"
            token = token_file.read_text()
            token_file.unlink()
            missing = self.run_cli("stop")
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("缺少控制令牌", missing.stderr)
            rejected = self.run_cli("stop", "--token", "invalid")
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("401", rejected.stderr)
            self.assertIsNone(guard.poll())
            token_file.write_text(token)
            stopped = self.run_cli("stop")
            self.assertEqual(stopped.returncode, 0, stopped.stderr)
            self.assertIn("已停止", stopped.stdout)
            self.assertEqual(guard.wait(timeout=2), 0)
            self.assertFalse(pid_file.exists())
            self.assertEqual(self.run_cli("stop").returncode, 0)
        finally:
            if guard.poll() is None:
                guard.terminate()
            guard.wait(timeout=8)
            guard.stderr.close()

    def test_background_start_recovers_reused_pid_and_stop_checks_instance(self):
        home = Path(self.tmp)
        (home / "config.json").write_text(json.dumps({
            "arm_on_start": False, "control": {"port": 0}, "proxy": {"port": 0},
        }))
        pid_file = home / "claude-lock.pid"
        # This live PID belongs to an unrelated child, not to a guard.
        # No implementation should ever use it to signal a process.
        with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"]) as unrelated:
            try:
                pid_file.write_text(json.dumps({"pid": unrelated.pid, "control": "http://127.0.0.1:1"}))
                start = self.run_cli("start")
                self.assertEqual(start.returncode, 0, start.stdout + start.stderr)
                record = json.loads(pid_file.read_text())
                self.assertNotEqual(record["pid"], unrelated.pid)
                self.assertTrue(record["instance_id"])
                repeated = self.run_cli("start")
                self.assertEqual(repeated.returncode, 0)
                self.assertEqual(json.loads(pid_file.read_text()), record)
                try:
                    pid_file.write_text(json.dumps(dict(record, instance_id="previous-generation")))
                    stopped = self.run_cli("stop")
                    self.assertNotEqual(stopped.returncode, 0)
                    self.assertIn("实例", stopped.stderr)
                finally:
                    pid_file.write_text(json.dumps(record))
                stop = self.run_cli("stop")
                self.assertEqual(stop.returncode, 0, stop.stderr)
                self.assertIsNone(unrelated.poll())
            finally:
                unrelated.terminate()
                if pid_file.exists() and (home / "control.token").exists():
                    self.run_cli("stop")

    def test_stop_with_reused_pid_leaves_unrelated_process_alive(self):
        home = Path(self.tmp)
        with socket.socket() as unused_port, subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"]
        ) as unrelated:
            try:
                unused_port.bind(("127.0.0.1", 0))
                (home / "claude-lock.pid").write_text(json.dumps({
                    "pid": unrelated.pid,
                    "control": "http://127.0.0.1:%d" % unused_port.getsockname()[1],
                }))
                stopped = self.run_cli("stop", "--token", "test-token")
                self.assertNotEqual(stopped.returncode, 0)
                self.assertIsNone(unrelated.poll())
                self.assertIn("guard", stopped.stderr)
            finally:
                if unrelated.poll() is None:
                    unrelated.terminate()

    def test_status_without_daemon(self):
        # Use a config with an unused control port so a guard running on the
        # default 8788 during local development cannot satisfy this test.
        config = os.path.join(self.tmp, "config.json")
        with open(config, "w", encoding="utf-8") as fh:
            json.dump({"proxy": {"port": 59997}, "control": {"port": 59998}}, fh)
        result = self.run_cli("status", "--config", config)
        self.assertEqual(result.returncode, 1)
        self.assertIn("尚未启动", result.stderr)


if __name__ == "__main__":
    unittest.main()
