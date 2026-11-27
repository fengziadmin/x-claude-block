"""Read native Windows networking objects using inbox Windows PowerShell 5.1."""

import json
import os
import subprocess

# Use object properties, not the localized text printed by netsh/ipconfig.
# All fields refer to the adapter that owns the preferred default route.
_WLAN_PROVIDER = """
function Get-ClaudeLockConnectionProfiles {
    [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType=WindowsRuntime]::GetConnectionProfiles()
}
"""
_QUERY = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$metrics = @{}
Get-NetIPInterface -ConnectionState Connected -PolicyStore ActiveStore | ForEach-Object {
    $metrics[('{0}/{1}' -f $_.AddressFamily,$_.InterfaceIndex)] = [int]$_.InterfaceMetric
}
$routes = @(Get-NetRoute -PolicyStore ActiveStore |
    Where-Object { $_.DestinationPrefix -in '0.0.0.0/0','::/0' -and
        $metrics.ContainsKey(('{0}/{1}' -f $_.AddressFamily,$_.InterfaceIndex)) -and
        $_.State -notin 'Dead','Unreachable','Invalid' } |
    Sort-Object @{Expression={ [int]$_.RouteMetric + $metrics[('{0}/{1}' -f $_.AddressFamily,$_.InterfaceIndex)] }}, InterfaceIndex)
$v4 = $routes | Where-Object DestinationPrefix -eq '0.0.0.0/0' | Select-Object -First 1
$result = @{
    interface = $null; gateway = $null; local_ip = $null; ssid = $null
    is_wifi = $false; dns_servers = @(); ssid_source = 'n/a'; ssid_error = $null
    ipv6_default_interfaces = @($routes | Where-Object DestinationPrefix -eq '::/0' |
        Select-Object -ExpandProperty InterfaceAlias -Unique)
    errors = @()
}
if ($v4) {
    $index = $v4.InterfaceIndex
    $result.interface = $v4.InterfaceAlias
    $result.gateway = $v4.NextHop
    $result.local_ip = Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $index -ErrorAction SilentlyContinue |
        Where-Object { $_.AddressState -eq 'Preferred' -and -not $_.SkipAsSource } |
        Select-Object -First 1 -ExpandProperty IPAddress
    $result.dns_servers = @(Get-DnsClientServerAddress -InterfaceIndex $index -ErrorAction SilentlyContinue |
        ForEach-Object { $_.ServerAddresses } | Where-Object { $_ })
    $adapter = Get-NetAdapter -InterfaceIndex $index -IncludeHidden -ErrorAction SilentlyContinue
    $result.is_wifi = ($adapter.ifType -eq 71 -or @(1,9) -contains $adapter.NdisPhysicalMedium)
    if ($result.is_wifi) {
        try {
            $profiles = Get-ClaudeLockConnectionProfiles
            $wifiProfile = $profiles | Where-Object {
                $_.IsWlanConnectionProfile -and $_.NetworkAdapter.NetworkAdapterId -eq [guid]$adapter.InterfaceGuid -and
                    $_.GetNetworkConnectivityLevel() -ne 'None'
            } | Select-Object -First 1
            if ($wifiProfile) { $result.ssid = $wifiProfile.WlanConnectionProfileDetails.GetConnectedSsid() }
        } catch { $result.ssid_error = 'Windows WLAN information unavailable (check location access)' }
        if ($result.ssid) { $result.ssid_source = 'Windows WLAN' }
        elseif (-not $result.ssid_error) { $result.ssid_error = 'Connected SSID unavailable' }
    }
} else { $result.errors += 'no default IPv4 route' }
$result | ConvertTo-Json -Compress
"""


def collect_fields() -> dict:
    executable = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                              "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    try:
        proc = subprocess.run(
            [executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", _WLAN_PROVIDER + _QUERY],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=8, check=True, encoding="utf-8-sig",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        fields = json.loads(proc.stdout)
        if not isinstance(fields, dict) or not isinstance(fields.get("is_wifi"), bool):
            raise ValueError("invalid network snapshot")
        return fields
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return {"errors": ["Windows 网络检测失败（%s）" % type(exc).__name__],
                "ssid_error": "无法读取 Windows 网络状态"}
