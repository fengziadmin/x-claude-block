import os
import plistlib
import sys
import tempfile
import unittest
from unittest import mock

from claudelock import autostart, desktop
from claudelock.config import Config


class ProxyParseTest(unittest.TestCase):
    def test_parse(self):
        parsed = desktop._parse_proxy("Enabled: Yes\nServer: 127.0.0.1\nPort: 8787\nAuthenticated Proxy Enabled: 0\n")
        self.assertEqual(parsed, {"enabled": True, "server": "127.0.0.1", "port": 8787})

    def test_parse_disabled(self):
        parsed = desktop._parse_proxy("Enabled: No\nServer: \nPort: 0\n")
        self.assertEqual(parsed, {"enabled": False, "server": "", "port": 0})


@unittest.skipUnless(sys.platform == "darwin", "macOS-only desktop integration")
class DesktopStatusTest(unittest.TestCase):
    @mock.patch.object(desktop, "_services", return_value=["Wi-Fi", "Ethernet"])
    @mock.patch.object(desktop, "_get_macos_proxy")
    def test_points_to_guard(self, get_proxy, services):
        get_proxy.side_effect = [
            {"web": {"enabled": True, "server": "127.0.0.1", "port": 8787}, "secure": {}, "bypass": []},
            {"web": {"enabled": False, "server": "", "port": 0}, "secure": {}, "bypass": []},
        ]
        state = desktop.status(Config())
        self.assertEqual(state["pointing_to_guard"], ["Wi-Fi"])


@unittest.skipUnless(sys.platform == "darwin", "macOS LaunchAgent test")
class AutostartPlistTest(unittest.TestCase):
    def test_install_writes_plist(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "com.claudelock.guard.plist")
            calls = []

            def fake_launchctl(*args, check=False):
                calls.append(args)
                return mock.Mock(returncode=0, stderr="")

            with mock.patch.object(autostart, "plist_path", return_value=path), \
                    mock.patch.object(autostart, "_launchctl", side_effect=fake_launchctl), \
                    mock.patch.object(autostart.os, "getuid", return_value=501, create=True):
                result = autostart.install()
            self.assertTrue(result["installed"])
            self.assertTrue(os.path.exists(path))
            with open(path, "rb") as fh:
                payload = plistlib.load(fh)
            self.assertEqual(payload["Label"], autostart.LABEL)
            self.assertTrue(payload["RunAtLoad"])
            self.assertIn("run", payload["ProgramArguments"])
            self.assertTrue(any(call[0] == "bootstrap" for call in calls))

    def test_uninstall_removes_plist(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "com.claudelock.guard.plist")
            with open(path, "w") as fh:
                fh.write("x")
            with mock.patch.object(autostart, "plist_path", return_value=path), \
                    mock.patch.object(autostart, "_launchctl", return_value=mock.Mock(returncode=0, stderr="")), \
                    mock.patch.object(autostart.os, "getuid", return_value=501, create=True):
                result = autostart.uninstall()
            self.assertFalse(result["installed"])
            self.assertFalse(os.path.exists(path))


class InstallerPlanTest(unittest.TestCase):
    def test_dry_run_has_no_side_effects(self):
        from claudelock import installer

        cfg = Config()
        result = installer.install(cfg, "/tmp/does-not-exist.json", dry_run=True)
        self.assertTrue(result["dry_run"])
        self.assertIn("desktop", result["plan"])


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(sys.platform == "darwin", "macOS proxy integration")
class MacDesktopEnableTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cl-desktop-")
        self.old = os.environ.get("CLAUDELOCK_HOME")
        os.environ["CLAUDELOCK_HOME"] = self.tmp

    def tearDown(self):
        if self.old is None:
            os.environ.pop("CLAUDELOCK_HOME", None)
        else:
            os.environ["CLAUDELOCK_HOME"] = self.old
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    @mock.patch.object(desktop, "_ensure_sudo")
    @mock.patch.object(desktop, "_net", return_value="")
    @mock.patch.object(desktop, "_get_macos_proxy")
    @mock.patch.object(desktop, "_services", return_value=["Wi-Fi"])
    def test_enable_and_restore(self, services, get_proxy, net, sudo):
        get_proxy.return_value = {
            "web": {"enabled": True, "server": "corp-proxy", "port": 3128},
            "secure": {"enabled": True, "server": "corp-proxy", "port": 3128},
            "bypass": ["*.corp"],
        }
        cfg = Config()
        result = desktop.enable(cfg)
        self.assertTrue(result["enabled"])
        self.assertTrue(os.path.exists(desktop.backup_path()))
        calls = [call.args[0] for call in net.call_args_list]
        self.assertTrue(any("-setwebproxy" in args for args in calls))
        net.reset_mock()
        desktop.disable(cfg)
        calls = [call.args[0] for call in net.call_args_list]
        self.assertTrue(any("corp-proxy" in args for args in calls))
        self.assertFalse(os.path.exists(desktop.backup_path()))


class InstallerOrchestrationTest(unittest.TestCase):
    def test_desktop_only_enabled_when_guard_ok(self):
        from claudelock import installer

        cfg = Config()
        with mock.patch.object(installer.integrations, "install", return_value={"applied": True}), \
                mock.patch.object(installer.autostart, "install", return_value={"installed": True}), \
                mock.patch.object(installer, "stop_guard", return_value=True), \
                mock.patch.object(installer, "wait_health", return_value={"ok": True, "reason": "CA"}), \
                mock.patch.object(installer.desktop, "enable", return_value={"enabled": True}) as enable:
            result = installer.install(cfg, "/tmp/config.json")
        self.assertTrue(result["guard"]["ok"])
        self.assertEqual(result["desktop"], {"enabled": True})
        enable.assert_called_once()

    def test_desktop_skipped_when_guard_blocked(self):
        from claudelock import installer

        cfg = Config()
        with mock.patch.object(installer.integrations, "install", return_value={"applied": True}), \
                mock.patch.object(installer.autostart, "install", return_value={"installed": True}), \
                mock.patch.object(installer, "stop_guard", return_value=True), \
                mock.patch.object(installer, "wait_health", return_value={"ok": False, "reason": "CN"}), \
                mock.patch.object(installer.desktop, "enable", return_value={"enabled": True}) as enable:
            result = installer.install(cfg, "/tmp/config.json")
        self.assertFalse(result["guard"]["ok"])
        self.assertNotIn("desktop", result)
        enable.assert_not_called()
