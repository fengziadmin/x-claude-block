import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from claudelock import cli, hook, netstate, policy, windows_net
from claudelock.config import Config
from claudelock.testing import FakeProbeSource


class WindowsTest(unittest.TestCase):
    def test_windows_network_snapshot_and_network_change(self):
        fields = dict(interface="无线网卡", gateway="192.0.2.1", local_ip="192.0.2.10",
                      dns_servers=["192.0.2.53"], is_wifi=True, ssid="办公网络",
                      ssid_source="Windows WLAN", ipv6_default_interfaces=["无线网卡"])
        with mock.patch.object(sys, "platform", "win32"), mock.patch.object(subprocess, "run") as run:
            run.return_value.stdout = json.dumps(fields, ensure_ascii=False)
            first = netstate.collect()
            self.assertEqual(first.ssid, "办公网络")
            self.assertEqual(first.interface, "无线网卡")
            self.assertTrue(first.is_wifi)
            self.assertEqual(first.dns_servers, ["192.0.2.53"])
            self.assertEqual(first.ipv6_default_interfaces, ["无线网卡"])
            self.assertEqual(netstate.collect().signature, first.signature)
            run.return_value.stdout = json.dumps(dict(fields, ssid="其他网络"))
            self.assertNotEqual(netstate.collect().signature, first.signature)
            self.assertIn("-NoProfile", run.call_args.args[0])

    def test_no_powershell_or_ssid_permission_blocks_required_policy(self):
        cfg = Config()
        cfg.expected.wifi_ssids = ["办公网络"]
        with mock.patch.object(sys, "platform", "win32"), mock.patch.object(subprocess, "run") as run:
            run.side_effect = subprocess.TimeoutExpired("powershell.exe", 8)
            unknown = netstate.collect()
            self.assertIsNone(unknown.ssid)
            self.assertTrue(unknown.errors)
            self.assertFalse(policy.evaluate(cfg, FakeProbeSource("ca")(), unknown).ok)
            run.side_effect = None
            run.return_value.stdout = json.dumps(dict(interface="Wi-Fi", is_wifi=True,
                                                      ssid=None, ssid_error="access denied"))
            self.assertFalse(policy.evaluate(cfg, FakeProbeSource("ca")(), netstate.collect()).ok)

    def test_windows_spawn_flags_and_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "config.json")
            Config().save(path)
            with mock.patch.object(sys, "platform", "win32"), \
                    mock.patch.object(subprocess, "DETACHED_PROCESS", 8, create=True), \
                    mock.patch.object(subprocess, "CREATE_NEW_PROCESS_GROUP", 512, create=True), \
                    mock.patch.object(shutil, "which", return_value="C:/Claude Code/claude.exe"), \
                    mock.patch.object(cli, "_api", return_value=(200, {"ok": True})), \
                    mock.patch.object(subprocess, "call", return_value=7) as launch:
                self.assertEqual(cli._background_options(), {"creationflags": 520})
                self.assertEqual(cli.main(["launch", "--config", path, "--", "--resume", "会话 一"]), 7)
                self.assertEqual(launch.call_args.args[0], ["C:/Claude Code/claude.exe", "--resume", "会话 一"])
                self.assertEqual(launch.call_args.kwargs["env"]["HTTPS_PROXY"], Config().proxy_url)

    def test_powershell_hook_checks_guard(self):
        with mock.patch.object(hook, "guard_config", return_value=None):
            self.assertFalse(hook.decide("PowerShell", {"command": "Get-Date"}, hook.DEFAULT_HOOK_CONFIG).allow)

    @unittest.skipUnless(sys.platform == "win32", "requires native Windows PowerShell and networking cmdlets")
    def test_native_snapshot(self):
        state = netstate.collect()
        self.assertFalse(any("检测失败" in err for err in state.errors), state.errors)
        self.assertTrue(state.interface or "no default IPv4 route" in state.errors)
        self.assertIsInstance(state.dns_servers, list)
        self.assertIsInstance(state.ipv6_default_interfaces, list)

    def test_route_selection_in_powershell(self):
        shell = shutil.which("powershell.exe") or shutil.which("pwsh")
        if not shell:
            self.skipTest("requires a PowerShell interpreter")
        # Exercise the actual selection pipeline with an offline adapter, an
        # Ethernet interface and Wi-Fi. Wi-Fi has the lowest total cost.
        fixture = """
function Get-NetIPInterface {
    foreach ($i in 2,3) {
        [pscustomobject]@{AddressFamily='IPv4'; InterfaceIndex=$i; InterfaceMetric=100 - 30*$i}
    }
    [pscustomobject]@{AddressFamily='IPv6'; InterfaceIndex=3; InterfaceMetric=10}
}
function Get-NetRoute {
    foreach ($i in 1,2,3) {
        [pscustomobject]@{DestinationPrefix='0.0.0.0/0'; AddressFamily='IPv4'; InterfaceIndex=$i;
            RouteMetric=$i; InterfaceAlias=('link'+$i); NextHop=('192.0.2.'+$i); State='Alive'}
    }
    [pscustomobject]@{DestinationPrefix='::/0'; AddressFamily='IPv6'; InterfaceIndex=3;
        RouteMetric=1; InterfaceAlias='link3'; State='Alive'}
}
function Get-NetIPAddress {
    param($InterfaceIndex)
    if ($InterfaceIndex -eq 3) {
        [pscustomobject]@{IPAddress='192.0.2.33';AddressState='Preferred';SkipAsSource=$false}
    }
}
function Get-DnsClientServerAddress {
    param($InterfaceIndex)
    if ($InterfaceIndex -eq 3) { [pscustomobject]@{ServerAddresses=@('192.0.2.53')} }
}
function Get-NetAdapter { [pscustomobject]@{ifType=71;NdisPhysicalMedium=9;InterfaceGuid=[guid]::Empty} }
function Get-ClaudeLockConnectionProfiles {
    foreach ($name in 'other-adapter','disconnected','active-wifi') {
        $adapterId = if ($name -eq 'other-adapter') { [guid]::NewGuid() } else { [guid]::Empty }
        $details = [pscustomobject]@{Name=$name}
        $details | Add-Member ScriptMethod GetConnectedSsid { $this.Name }
        $item = [pscustomobject]@{IsWlanConnectionProfile=$true;NetworkAdapter=@{NetworkAdapterId=$adapterId};
            WlanConnectionProfileDetails=$details}
        $item | Add-Member ScriptMethod GetNetworkConnectivityLevel {
            if ($this.WlanConnectionProfileDetails.Name -eq 'disconnected') { 'None' } else { 'InternetAccess' }
        }
        $item
    }
}
"""
        result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", fixture + windows_net._QUERY],
                                capture_output=True, encoding="utf-8-sig", timeout=20, check=True)
        fields = json.loads(result.stdout)
        self.assertEqual(fields["interface"], "link3")
        self.assertEqual(fields["gateway"], "192.0.2.3")
        self.assertEqual(fields["local_ip"], "192.0.2.33")
        self.assertEqual(fields["dns_servers"], ["192.0.2.53"])
        self.assertEqual(fields["ipv6_default_interfaces"], ["link3"])
        self.assertTrue(fields["is_wifi"])
        self.assertEqual(fields["ssid"], "active-wifi")
