import json
import os
import shutil
import sys
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from claudelock import cli
from claudelock.config import Config


ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "plugins" / "claudelock"


class PluginTest(unittest.TestCase):
    def test_bundled_hook_from_unrelated_directory(self):
        hooks = json.loads((PLUGIN / "hooks/hooks.json").read_text())
        handler = hooks["hooks"]["PreToolUse"][0]["hooks"][0]
        self.assertEqual(handler["command"], "${user_config.python}")
        self.assertEqual(handler["onFailure"], "block")
        with tempfile.TemporaryDirectory(prefix="plugin home ") as directory:
            root = Path(directory) / "plugin with spaces"
            shutil.copytree(PLUGIN, root)
            env = dict(os.environ, CLAUDE_PLUGIN_ROOT=str(root), CLAUDELOCK_HOME=directory)
            payload = json.dumps({"tool_name": "WebSearch", "tool_input": {}})
            argv = [sys.executable] + [arg.replace("${CLAUDE_PLUGIN_ROOT}", str(root)) for arg in handler["args"]]
            result = subprocess.run(argv, cwd=directory, input=payload, encoding="utf-8",
                                    env=env, capture_output=True, text=True, check=True)
            decision = json.loads(result.stdout)["hookSpecificOutput"]
            self.assertEqual(decision["permissionDecision"], "deny")

    def test_await_first_verdict_waits_past_verifying(self):
        with mock.patch.object(cli, "_api", side_effect=[
            (200, {"state": "verifying"}),
            (200, {"state": "ok", "verdict": {}}),
        ]), mock.patch.object(cli.time, "sleep"):
            snap = cli._await_first_verdict("http://127.0.0.1:1", timeout=2)
        self.assertEqual(snap["state"], "ok")

    def test_launch_checks_live_guard_and_forwards_arguments(self):
        with tempfile.TemporaryDirectory() as directory:
            config = str(Path(directory) / "custom.json")
            Config().save(config)
            args = ["launch", "--config", config, "--", "--resume", "project one"]
            with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(cli, "_api") as api, \
                    mock.patch.object(os, "execvpe") as launch:
                api.return_value = (503, {"ok": False})
                self.assertEqual(cli.main(args), 2)
                launch.assert_not_called()
                api.return_value = (200, {"ok": True})
                launch.side_effect = SystemExit(0)
                with self.assertRaises(SystemExit):
                    cli.main(args)
                name, argv, env = launch.call_args.args
                self.assertEqual((name, argv), ("claude", ["claude", "--resume", "project one"]))
                self.assertEqual(env["https_proxy"], Config().proxy_url)
                self.assertEqual(env["HTTPS_PROXY"], env["https_proxy"])
                self.assertEqual(env["NO_PROXY"], env["no_proxy"])
                self.assertEqual(env["CLAUDELOCK_CONFIG"], config)
                api.assert_called_with(mock.ANY, "GET", "/health", timeout=3)
