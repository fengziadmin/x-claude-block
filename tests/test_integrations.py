import json
import os
import shutil
import sys
import tempfile
import unittest

from claudelock import integrations
from claudelock.config import Config


class IntegrationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="claudelock-int-")
        self.home = os.path.join(self.tmp, "home")
        self.claude = os.path.join(self.tmp, "claude")
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.claude)
        self.settings = os.path.join(self.claude, "settings.json")
        self.original = {
            "permissions": {"allow": ["Bash", "mcp__ssh-prod"]},
            "hooks": {
                "Stop": [{"hooks": [{"type": "command", "command": "/bin/true"}]}],
                "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "/bin/false"}]}],
            },
            "env": {"FOO": "bar"},
        }
        with open(self.settings, "w", encoding="utf-8") as fh:
            json.dump(self.original, fh)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def load(self):
        with open(self.settings, "r", encoding="utf-8") as fh:
            return json.load(fh)

    def install(self, **kwargs):
        return integrations.install(
            Config(), apply=True, home=self.home, claude_dir=self.claude, bin_dir=self.bin, **kwargs
        )

    def test_plan_is_dry_run(self):
        result = integrations.plan(Config(), home=self.home, claude_dir=self.claude, bin_dir=self.bin)
        self.assertFalse(result["applied"])
        self.assertIn("HTTPS_PROXY", result["env_added"])
        self.assertFalse(result["hook_installed"])
        self.assertEqual(self.load(), self.original)

    def test_install_preserves_existing_settings(self):
        result = self.install()
        self.assertTrue(result["applied"])
        self.assertTrue(os.path.exists(result["backup"]))
        settings = self.load()
        self.assertEqual(settings["permissions"], self.original["permissions"])
        self.assertEqual(settings["hooks"]["Stop"], self.original["hooks"]["Stop"])
        self.assertEqual(settings["env"]["FOO"], "bar")
        self.assertEqual(settings["env"]["HTTPS_PROXY"], "http://127.0.0.1:8787")
        self.assertIn("NO_PROXY", settings["env"])
        pre = settings["hooks"]["PreToolUse"]
        self.assertEqual(len(pre), 2)
        self.assertEqual(pre[0]["matcher"], "Bash")
        self.assertIn(integrations.HOOK_MARKER, str(pre[1]["hooks"][0]))
        wrapper = integrations.wrapper_path(self.bin)
        self.assertTrue(os.path.exists(wrapper))
        self.assertTrue(os.access(wrapper, os.X_OK))
        with open(wrapper, "r", encoding="utf-8") as fh:
            content = fh.read()
        if sys.platform == "win32":
            self.assertIn("@args", content)
            self.assertIn("--launch @args", content)
        else:
            self.assertIn("HTTPS_PROXY=\"http://127.0.0.1:8787\"", content)
            self.assertIn('CTRL="http://127.0.0.1:8788"', content)
            self.assertIn("$CTRL/health", content)
        self.assertTrue(os.path.exists(os.path.join(self.home, "hooks", "claude_preflight.py")))

    def test_install_is_idempotent(self):
        self.install()
        self.install()
        settings = self.load()
        markers = [
            hook
            for entry in settings["hooks"]["PreToolUse"]
            for hook in entry.get("hooks", [])
            if integrations.HOOK_MARKER in str(hook)
        ]
        self.assertEqual(len(markers), 1)
        self.assertEqual(settings["env"]["HTTPS_PROXY"], "http://127.0.0.1:8787")

    def test_conflict_requires_force(self):
        settings = self.load()
        settings["env"]["HTTPS_PROXY"] = "http://corp-proxy:3128"
        with open(self.settings, "w", encoding="utf-8") as fh:
            json.dump(settings, fh)
        plan = integrations.plan(Config(), home=self.home, claude_dir=self.claude, bin_dir=self.bin)
        self.assertTrue(plan["conflicts"])
        with self.assertRaises(integrations.IntegrationError):
            self.install()
        self.assertEqual(self.load()["env"]["HTTPS_PROXY"], "http://corp-proxy:3128")
        self.install(force=True)
        self.assertEqual(self.load()["env"]["HTTPS_PROXY"], "http://127.0.0.1:8787")

    def test_no_proxy_is_merged_not_conflicting(self):
        settings = self.load()
        settings["env"]["NO_PROXY"] = "corp.example,localhost"
        with open(self.settings, "w", encoding="utf-8") as fh:
            json.dump(settings, fh)
        plan = integrations.plan(Config(), home=self.home, claude_dir=self.claude, bin_dir=self.bin)
        self.assertFalse(plan["conflicts"])
        self.assertEqual(self.load()["env"]["NO_PROXY"], "corp.example,localhost")
        self.install()
        merged = self.load()["env"]["NO_PROXY"]
        self.assertIn("corp.example", merged)
        self.assertIn("127.0.0.1", merged)
        integrations.uninstall(apply=True, claude_dir=self.claude, bin_dir=self.bin, cfg=Config())
        self.assertEqual(self.load()["env"]["NO_PROXY"], "corp.example")

    def test_uninstall_restores_settings(self):
        self.install()
        result = integrations.uninstall(apply=True, claude_dir=self.claude, bin_dir=self.bin, cfg=Config())
        self.assertTrue(result["applied"])
        settings = self.load()
        self.assertNotIn("HTTPS_PROXY", settings["env"])
        self.assertNotIn("HTTP_PROXY", settings["env"])
        self.assertEqual(settings["env"]["FOO"], "bar")
        self.assertEqual(settings["hooks"]["Stop"], self.original["hooks"]["Stop"])
        self.assertEqual(len(settings["hooks"]["PreToolUse"]), 1)
        self.assertEqual(settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"], "/bin/false")

    def test_uninstall_purge(self):
        self.install()
        integrations.uninstall(
            apply=True, home=self.home, claude_dir=self.claude, bin_dir=self.bin, cfg=Config(), purge=True
        )
        self.assertFalse(os.path.exists(integrations.wrapper_path(self.bin)))
        self.assertFalse(os.path.exists(os.path.join(self.home, "hooks", "claude_preflight.py")))

    def test_check_installed(self):
        self.assertFalse(integrations.check_installed(claude_dir=self.claude, bin_dir=self.bin)["ok"])
        self.install()
        status = integrations.check_installed(claude_dir=self.claude, bin_dir=self.bin)
        self.assertTrue(status["ok"])
        self.assertTrue(status["hook_installed"])
        self.assertTrue(status["wrapper_exists"])


if __name__ == "__main__":
    unittest.main()
