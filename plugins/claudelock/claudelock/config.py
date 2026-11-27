"""Configuration model for claudelock.

The on-disk format is a single JSON document. Unknown keys are ignored so that
older/newer configs stay readable, but every known key is validated.
"""

from __future__ import annotations

import copy
import json
import os
import re
from dataclasses import asdict, dataclass, field, fields as dataclass_fields
from typing import Any, Dict, List, Optional

from . import util


class ConfigError(ValueError):
    pass


DEFAULT_ENDPOINTS = [
    {
        # Unlimited, dynamic per-request, returns ip + country + colo.
        "name": "cloudflare",
        "url": "https://www.cloudflare.com/cdn-cgi/trace",
        "parser": "cloudflare_trace",
        "family": "ipv4",
        "enabled": True,
    },
    {
        # Free, no key, returns ip + country + ASN + org.
        "name": "ipwho",
        "url": "https://ipwho.is/",
        "parser": "ipwho",
        "family": "ipv4",
        "enabled": True,
    },
    {
        # Independent IP-only source, used to cross-check the egress IP.
        "name": "ipify",
        "url": "https://api.ipify.org?format=json",
        "parser": "ipify",
        "family": "ipv4",
        "enabled": True,
    },
]
DEFAULT_BLOCKED_COUNTRIES = ["CN", "HK", "MO", "KP", "IR", "RU", "BY"]


@dataclass
class Endpoint:
    name: str
    url: str
    parser: str
    family: str = "ipv4"
    enabled: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Expected:
    """What the *locked* network looks like."""

    countries: List[str] = field(default_factory=lambda: ["CA"])
    blocked_countries: List[str] = field(default_factory=lambda: list(DEFAULT_BLOCKED_COUNTRIES))
    asns: List[str] = field(default_factory=list)
    blocked_asns: List[str] = field(default_factory=list)
    org_contains: List[str] = field(default_factory=list)
    ip_prefixes: List[str] = field(default_factory=list)
    wifi_ssids: List[str] = field(default_factory=list)
    interfaces: List[str] = field(default_factory=list)
    require_wifi: bool = False
    dns_servers: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ProbeConfig:
    quorum: int = 2
    timeout_seconds: float = 6.0
    interval_seconds: float = 5.0
    ttl_seconds: float = 12.0
    require_ip_agreement: bool = True
    fail_closed: bool = True
    max_body_bytes: int = 65536
    endpoints: List[Endpoint] = field(
        default_factory=lambda: [Endpoint(**copy.deepcopy(e)) for e in DEFAULT_ENDPOINTS]
    )

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["endpoints"] = [e.to_dict() for e in self.endpoints]
        return data


@dataclass
class ProxyConfig:
    host: str = "127.0.0.1"
    port: int = 8787
    allow_domains: List[str] = field(default_factory=list)
    block_domains: List[str] = field(default_factory=list)
    block_private_targets: bool = True
    force_ipv4: bool = True
    connect_timeout_seconds: float = 8.0
    header_timeout_seconds: float = 15.0
    idle_timeout_seconds: float = 300.0
    max_tunnel_seconds: float = 1800.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ControlConfig:
    host: str = "127.0.0.1"
    port: int = 8788

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Config:
    version: int = 1
    mode: str = "strict"
    arm_on_start: bool = True
    log_level: str = "INFO"
    tunnel_revalidate_seconds: float = 8.0
    event_buffer: int = 500
    expected: Expected = field(default_factory=Expected)
    probes: ProbeConfig = field(default_factory=ProbeConfig)
    proxy: ProxyConfig = field(default_factory=ProxyConfig)
    control: ControlConfig = field(default_factory=ControlConfig)

    # ------------------------------------------------------------------ io
    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "mode": self.mode,
            "arm_on_start": self.arm_on_start,
            "log_level": self.log_level,
            "tunnel_revalidate_seconds": self.tunnel_revalidate_seconds,
            "event_buffer": self.event_buffer,
            "expected": self.expected.to_dict(),
            "probes": self.probes.to_dict(),
            "proxy": self.proxy.to_dict(),
            "control": self.control.to_dict(),
        }

    def save(self, path: Optional[str] = None, mode: int = 0o600) -> str:
        target = path or util.config_path()
        util.write_json(target, self.to_dict(), mode=mode)
        return target

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "Config":
        raw = raw or {}
        expected = Expected(**_pick(Expected, raw.get("expected")))
        probes_raw = _pick(ProbeConfig, raw.get("probes"))
        endpoints_raw = probes_raw.pop("endpoints", None)
        probes = ProbeConfig(**probes_raw)
        if endpoints_raw is not None:
            probes.endpoints = [Endpoint(**_pick(Endpoint, e)) for e in endpoints_raw]
        proxy = ProxyConfig(**_pick(ProxyConfig, raw.get("proxy")))
        control = ControlConfig(**_pick(ControlConfig, raw.get("control")))
        cfg = cls(
            version=int(raw.get("version", 1)),
            mode=str(raw.get("mode", "strict")),
            arm_on_start=bool(raw.get("arm_on_start", True)),
            log_level=str(raw.get("log_level", "INFO")),
            tunnel_revalidate_seconds=float(raw.get("tunnel_revalidate_seconds", 8.0)),
            event_buffer=int(raw.get("event_buffer", 500)),
            expected=expected,
            probes=probes,
            proxy=proxy,
            control=control,
        )
        cfg.normalize()
        cfg.validate()
        return cfg

    @classmethod
    def load(cls, path: Optional[str] = None, create: bool = True) -> "Config":
        target = path or util.config_path()
        if not os.path.exists(target):
            if not create:
                raise ConfigError("config not found: %s" % target)
            cfg = cls()
            util.ensure_home()
            cfg.save(target)
            return cfg
        try:
            with open(target, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
        except (OSError, ValueError) as exc:
            raise ConfigError("cannot read config %s: %s" % (target, exc))
        if not isinstance(raw, dict):
            raise ConfigError("config root must be an object")
        return cls.from_dict(raw)

    # ------------------------------------------------------------ helpers
    def normalize(self) -> None:
        self.expected.countries = _upper_list(self.expected.countries)
        self.expected.blocked_countries = _upper_list(self.expected.blocked_countries)
        self.expected.asns = _asn_list(self.expected.asns)
        self.expected.blocked_asns = _asn_list(self.expected.blocked_asns)
        self.expected.org_contains = _clean_list(self.expected.org_contains)
        self.expected.ip_prefixes = _clean_list(self.expected.ip_prefixes)
        self.expected.wifi_ssids = _clean_list(self.expected.wifi_ssids)
        self.expected.interfaces = _clean_list(self.expected.interfaces)
        self.expected.dns_servers = _clean_list(self.expected.dns_servers)
        self.proxy.allow_domains = _lower_list(self.proxy.allow_domains)
        self.proxy.block_domains = _lower_list(self.proxy.block_domains)
        for endpoint in self.probes.endpoints:
            endpoint.name = str(endpoint.name)
            endpoint.url = str(endpoint.url)
            endpoint.parser = str(endpoint.parser)
            endpoint.family = str(endpoint.family or "ipv4")

    def validate(self) -> None:
        if self.mode != "strict":
            raise ConfigError("mode must be 'strict' (fail-closed), got %r" % self.mode)
        if self.probes.quorum < 1:
            raise ConfigError("probes.quorum must be >= 1")
        enabled = [e for e in self.probes.endpoints if e.enabled]
        if len(enabled) < self.probes.quorum:
            raise ConfigError(
                "probes.quorum=%d but only %d enabled probe endpoint(s)"
                % (self.probes.quorum, len(enabled))
            )
        if self.probes.ttl_seconds <= 0:
            raise ConfigError("probes.ttl_seconds must be > 0")
        if self.probes.interval_seconds <= 0:
            raise ConfigError("probes.interval_seconds must be > 0")
        if self.probes.ttl_seconds < self.probes.interval_seconds:
            raise ConfigError(
                "probes.ttl_seconds must be >= probes.interval_seconds, otherwise "
                "every request is re-probed synchronously"
            )
        if self.probes.timeout_seconds <= 0:
            raise ConfigError("probes.timeout_seconds must be > 0")
        for name, port in (("proxy.port", self.proxy.port), ("control.port", self.control.port)):
            if not 0 <= int(port) <= 65535:
                raise ConfigError("%s out of range: %r" % (name, port))
        for name, host in (("proxy.host", self.proxy.host), ("control.host", self.control.host)):
            if host not in ("127.0.0.1", "localhost"):
                raise ConfigError(
                    "%s must be loopback (127.0.0.1 or localhost); "
                    "exposing the guard on the network would create an open proxy" % name
                )
        if self.proxy.port != 0 and self.proxy.port == self.control.port:
            raise ConfigError("proxy.port and control.port must differ")
        for cc in self.expected.countries + self.expected.blocked_countries:
            if not re.fullmatch(r"[A-Z]{2}", cc):
                raise ConfigError("invalid country code %r (expected ISO-3166 alpha-2)" % cc)
        for asn in self.expected.asns + self.expected.blocked_asns:
            if not re.fullmatch(r"AS\d+", asn):
                raise ConfigError("invalid ASN %r (expected e.g. AS812)" % asn)
        import ipaddress

        for prefix in self.expected.ip_prefixes:
            try:
                ipaddress.ip_network(prefix, strict=False)
            except ValueError:
                raise ConfigError("invalid ip_prefixes entry %r" % prefix)
        for dns in self.expected.dns_servers:
            try:
                ipaddress.ip_address(dns)
            except ValueError:
                raise ConfigError("invalid dns_servers entry %r" % dns)
        if self.expected.require_wifi and not self.expected.interfaces:
            # Allowed, we just detect "is the default interface Wi-Fi".
            pass
        if not self.expected.countries and not self.expected.asns and not self.expected.ip_prefixes:
            raise ConfigError(
                "expected.countries / expected.asns / expected.ip_prefixes are all empty: "
                "the lock would accept any egress"
            )

    @property
    def proxy_url(self) -> str:
        return "http://%s:%d" % (self.proxy.host, self.proxy.port)

    @property
    def control_url(self) -> str:
        return "http://%s:%d" % (self.control.host, self.control.port)

    def enabled_endpoints(self) -> List[Endpoint]:
        return [e for e in self.probes.endpoints if e.enabled]


def _clean_list(values: Any) -> List[str]:
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    out: List[str] = []
    for item in values:
        text = str(item).strip()
        if text and text not in out:
            out.append(text)
    return out


def _upper_list(values: Any) -> List[str]:
    return [v.upper() for v in _clean_list(values)]


def _lower_list(values: Any) -> List[str]:
    return [v.lower() for v in _clean_list(values)]


def _asn_list(values: Any) -> List[str]:
    out = []
    for value in _clean_list(values):
        text = value.upper().replace("AS", "", 1) if value.upper().startswith("AS") else value
        text = re.sub(r"[^0-9]", "", text)
        if text:
            out.append("AS" + text)
    return out


def _pick(cls: Any, raw: Any) -> Dict[str, Any]:
    """Keep only fields known to the dataclass; ignore unknown config keys."""
    if not raw:
        return {}
    if not isinstance(raw, dict):
        raise ConfigError("%s must be an object" % cls.__name__)
    allowed = {f.name for f in dataclass_fields(cls)}
    return {k: copy.deepcopy(v) for k, v in raw.items() if k in allowed}
