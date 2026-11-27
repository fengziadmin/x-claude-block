"""Local network state on macOS and Windows (route, SSID, DNS).

Signals here are *local* and complementary to the egress probes:

* egress probes catch an upstream failover (same Wi-Fi, different real IP);
* local state changes catch interface/VPN/SSID/DNS switches instantly, so the
  cached egress verdict can be invalidated before the next request.

Everything is best effort: a missing SSID is reported as unknown, never as a
match.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

ROUTE = "/sbin/route"
NETWORKSETUP = "/usr/sbin/networksetup"
IPCONFIG = "/usr/sbin/ipconfig"
SCUTIL = "/usr/sbin/scutil"
NETSTAT = "/usr/sbin/netstat"

_hw_ports_lock = threading.Lock()
_hw_ports_cache: Dict[str, object] = {"at": 0.0, "map": {}, "wifi": set()}


def _run(argv: List[str], timeout: float = 2.0) -> Optional[str]:
    try:
        proc = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            text=True,
            errors="replace",
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


def hardware_ports() -> Dict[str, str]:
    """Map interface -> hardware port name, e.g. {'en1': 'Wi-Fi'}."""
    with _hw_ports_lock:
        if time.time() - float(_hw_ports_cache["at"]) < 60 and _hw_ports_cache["map"]:
            return dict(_hw_ports_cache["map"])  # type: ignore[arg-type]
        mapping: Dict[str, str] = {}
        wifi = set()
        output = _run([NETWORKSETUP, "-listallhardwareports"])
        if output:
            current: Optional[str] = None
            for line in output.splitlines():
                line = line.strip()
                if line.startswith("Hardware Port:"):
                    current = line.split(":", 1)[1].strip()
                elif line.startswith("Device:") and current:
                    device = line.split(":", 1)[1].strip()
                    mapping[device] = current
                    if current.lower() == "wi-fi" or current.lower() == "airport":
                        wifi.add(device)
                    current = None
        _hw_ports_cache.update({"at": time.time(), "map": mapping, "wifi": wifi})
        return mapping


def is_wifi(interface: Optional[str]) -> bool:
    if not interface:
        return False
    return interface in _hw_ports_cache.get("wifi", set()) or interface in {
        dev for dev, name in hardware_ports().items() if name.lower() in ("wi-fi", "airport")
    }


def default_route() -> Dict[str, Optional[str]]:
    gateway = None
    interface = None
    output = _run([ROUTE, "-n", "get", "default"])
    if output:
        for line in output.splitlines():
            match = re.match(r"\s*gateway:\s*(\S+)", line)
            if match:
                gateway = match.group(1)
            match = re.match(r"\s*interface:\s*(\S+)", line)
            if match:
                interface = match.group(1)
    return {"gateway": gateway, "interface": interface}


def local_ipv4(interface: Optional[str]) -> Optional[str]:
    if not interface:
        return None
    output = _run([IPCONFIG, "getifaddr", interface])
    if output:
        value = output.strip()
        try:
            ipaddress.IPv4Address(value)
            return value
        except ValueError:
            return None
    return None


def wifi_ssid(interface: Optional[str]) -> Dict[str, Optional[str]]:
    """Return {'ssid': str|None, 'source': str, 'error': str|None} best effort."""
    if not interface or not is_wifi(interface):
        return {"ssid": None, "source": "n/a", "error": "default interface is not Wi-Fi"}
    output = _run([NETWORKSETUP, "-getairportnetwork", interface])
    if output:
        text = output.strip()
        match = re.search(r"Current Wi-Fi Network:\s*(.+)", text)
        if match:
            ssid = match.group(1).strip()
            if ssid and not ssid.startswith("<"):
                return {"ssid": ssid, "source": "networksetup", "error": None}
        if "not associated" in text.lower():
            return {"ssid": None, "source": "networksetup", "error": "not associated"}
    # Fallback: ipconfig getsummary (may be redacted without Location permission)
    summary = _run([IPCONFIG, "getsummary", interface])
    if summary:
        match = re.search(r"^\s*SSID\s*:\s*(.+)$", summary, re.MULTILINE)
        if match:
            ssid = match.group(1).strip()
            if ssid and not ssid.startswith("<"):
                return {"ssid": ssid, "source": "ipconfig", "error": None}
            return {
                "ssid": None,
                "source": "ipconfig",
                "error": "macOS 隐去了 SSID（可给终端授予定位权限，或不锁定 SSID）",
            }
    return {"ssid": None, "source": "unknown", "error": "cannot read SSID"}


def dns_servers() -> List[str]:
    output = _run([SCUTIL, "--dns"])
    servers: List[str] = []
    if not output:
        return servers
    for line in output.splitlines():
        match = re.match(r"\s*nameserver\[\d+\]\s*:\s*(\S+)", line)
        if not match:
            continue
        value = match.group(1).split("%", 1)[0]
        try:
            ipaddress.ip_address(value)
        except ValueError:
            continue
        if value not in servers:
            servers.append(value)
    return servers[:8]


def ipv6_defaults() -> List[str]:
    output = _run([NETSTAT, "-rn", "-f", "inet6"])
    interfaces: List[str] = []
    if not output:
        return interfaces
    for line in output.splitlines():
        if line.startswith("default"):
            fields = line.split()
            if fields and fields[-1] not in interfaces:
                interfaces.append(fields[-1])
    return interfaces


@dataclass
class NetState:
    interface: Optional[str] = None
    gateway: Optional[str] = None
    local_ip: Optional[str] = None
    ssid: Optional[str] = None
    ssid_source: str = "n/a"
    ssid_error: Optional[str] = None
    is_wifi: bool = False
    dns_servers: List[str] = field(default_factory=list)
    ipv6_default_interfaces: List[str] = field(default_factory=list)
    signature: str = ""
    collected_at: float = 0.0
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "interface": self.interface,
            "gateway": self.gateway,
            "local_ip": self.local_ip,
            "ssid": self.ssid,
            "ssid_source": self.ssid_source,
            "ssid_error": self.ssid_error,
            "is_wifi": self.is_wifi,
            "dns_servers": self.dns_servers,
            "ipv6_default_interfaces": self.ipv6_default_interfaces,
            "signature": self.signature,
            "collected_at": self.collected_at,
            "errors": self.errors,
        }


def _collect_macos() -> NetState:
    errors: List[str] = []
    route = default_route()
    interface = route.get("interface")
    gateway = route.get("gateway")
    if not interface:
        errors.append("no default route")
    state = NetState(
        interface=interface,
        gateway=gateway,
        local_ip=local_ipv4(interface),
        is_wifi=is_wifi(interface),
        dns_servers=dns_servers(),
        ipv6_default_interfaces=ipv6_defaults(),
        collected_at=time.time(),
        errors=errors,
    )
    ssid_info = wifi_ssid(interface)
    state.ssid = ssid_info.get("ssid")
    state.ssid_source = ssid_info.get("source") or "unknown"
    state.ssid_error = ssid_info.get("error")
    return state


def collect() -> NetState:
    if sys.platform == "win32":
        from .windows_net import collect_fields

        state = NetState(**collect_fields(), collected_at=time.time())
    else:
        state = _collect_macos()
    material = "|".join(
        [
            str(state.interface),
            str(state.gateway),
            str(state.is_wifi),
            str(state.local_ip),
            str(state.ssid),
            ",".join(state.dns_servers),
            ",".join(state.ipv6_default_interfaces),
        ]
    )
    state.signature = hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]
    return state


def describe(state: NetState) -> str:
    ssid = state.ssid if state.ssid else ("<unknown>" if state.ssid_error else "-")
    return "%s via %s (%s), ssid=%s, dns=%s" % (
        state.local_ip or "?",
        state.gateway or "?",
        state.interface or "?",
        ssid,
        ",".join(state.dns_servers) or "?",
    )
