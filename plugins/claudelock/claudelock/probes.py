"""Egress identity probes.

Every check asks several *independent* HTTPS services "what is my public IP and
where is it?" directly (never through the guard proxy, never through the
system/HTTP proxy).  The answers are then cross-checked: they must agree on the
IP, and enough of them must succeed.  Anything less is treated as "cannot
verify" and therefore blocked (fail-closed).

This is deliberately boring: one stdlib HTTPS GET per endpoint, short timeout,
small response cap, no redirects.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from concurrent.futures import TimeoutError as FutureTimeout, ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .config import Config, Endpoint

USER_AGENT = "claudelock/1.0 (+https://localhost; egress identity probe)"


class ProbeError(RuntimeError):
    pass


# --------------------------------------------------------------------------
# direct HTTPS GET (IPv4-pinned, proxy bypassing)
# --------------------------------------------------------------------------


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, timeout: float, family: int):
        context = ssl.create_default_context()
        super().__init__(host, port, timeout=timeout, context=context)
        self._family = family

    def connect(self) -> None:  # noqa: D401 - http.client protocol
        infos = socket.getaddrinfo(self.host, self.port, self._family, socket.SOCK_STREAM)
        last_error: Optional[BaseException] = None
        for af, socktype, proto, _canonname, sockaddr in infos:
            sock = socket.socket(af, socktype, proto)
            sock.settimeout(self.timeout)
            try:
                sock.connect(sockaddr)
            except OSError as exc:
                last_error = exc
                try:
                    sock.close()
                except OSError:
                    pass
                continue
            try:
                self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
            except BaseException:
                try:
                    sock.close()
                except OSError:
                    pass
                raise
            return
        raise last_error or OSError("cannot resolve/connect %s" % self.host)


def _family_code(family: str) -> int:
    if family == "ipv6":
        return socket.AF_INET6
    if family in ("auto", "any"):
        return socket.AF_UNSPEC
    return socket.AF_INET


def http_get_direct(url: str, timeout: float, family: str = "ipv4", max_bytes: int = 65536) -> Tuple[int, bytes]:
    """GET an https URL over a direct socket, ignoring *_PROXY environment."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ProbeError("probe endpoint must be an absolute https URL: %r" % url)
    host = parts.hostname
    port = parts.port or 443
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    conn = _PinnedHTTPSConnection(host, port, timeout, _family_code(family))
    try:
        conn.request(
            "GET",
            path,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "application/json, text/plain, */*",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        body = resp.read(max_bytes + 1)
        if len(body) > max_bytes:
            raise ProbeError("probe response larger than %d bytes" % max_bytes)
        return resp.status, body
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise ProbeError("%s: %s" % (type(exc).__name__, exc))
    finally:
        try:
            conn.close()
        except Exception:
            pass


# --------------------------------------------------------------------------
# parsers
# --------------------------------------------------------------------------


def _json_body(body: bytes) -> Dict[str, Any]:
    try:
        data = json.loads(body.decode("utf-8", "replace"))
    except ValueError as exc:
        raise ProbeError("invalid JSON: %s" % exc)
    if not isinstance(data, dict):
        raise ProbeError("JSON root is not an object")
    return data


_ASN_RE = re.compile(r"\bAS(\d+)\b", re.IGNORECASE)


def _split_asn(org: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    if not org:
        return None, None
    match = _ASN_RE.search(org)
    asn = "AS" + match.group(1) if match else None
    return asn, org.strip()


def parse_ipinfo(body: bytes) -> Dict[str, Any]:
    data = _json_body(body)
    asn, org = _split_asn(data.get("org"))
    return {
        "ip": data.get("ip"),
        "country": data.get("country"),
        "asn": asn,
        "org": org,
    }


def parse_ipapi(body: bytes) -> Dict[str, Any]:
    data = _json_body(body)
    if data.get("error"):
        reason = data.get("reason") or data.get("message") or "unknown"
        raise ProbeError("ipapi error: %s" % reason)
    asn_value = data.get("asn")
    asn = None
    if isinstance(asn_value, str):
        match = _ASN_RE.search(asn_value)
        asn = "AS" + match.group(1) if match else None
    if asn is None:
        asn, _ = _split_asn(data.get("org"))
    return {
        "ip": data.get("ip"),
        "country": data.get("country_code") or data.get("country"),
        "asn": asn,
        "org": (data.get("org") or "").strip() or None,
    }


def parse_ipify(body: bytes) -> Dict[str, Any]:
    data = _json_body(body)
    return {"ip": data.get("ip"), "country": None, "asn": None, "org": None}


def parse_ipwho(body: bytes) -> Dict[str, Any]:
    data = _json_body(body)
    if not data.get("success", True):
        raise ProbeError("ipwho error: %s" % (data.get("message") or "unknown"))
    connection = data.get("connection") or {}
    asn_value = connection.get("asn")
    asn = None
    if asn_value not in (None, ""):
        asn = "AS" + str(asn_value).replace("AS", "").strip()
    return {
        "ip": data.get("ip"),
        "country": data.get("country_code") or data.get("country"),
        "asn": asn,
        "org": (connection.get("org") or connection.get("isp") or "").strip() or None,
    }


def parse_cloudflare_trace(body: bytes) -> Dict[str, Any]:
    text = body.decode("utf-8", "replace")
    fields: Dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key.strip()] = value.strip()
    if "ip" not in fields:
        raise ProbeError("cloudflare trace has no ip= field")
    return {
        "ip": fields.get("ip"),
        "country": fields.get("loc"),
        "asn": None,
        "org": None,
    }


PARSERS: Dict[str, Callable[[bytes], Dict[str, Any]]] = {
    "ipinfo": parse_ipinfo,
    "ipapi": parse_ipapi,
    "ipwho": parse_ipwho,
    "ipify": parse_ipify,
    "cloudflare_trace": parse_cloudflare_trace,
}


# --------------------------------------------------------------------------
# results
# --------------------------------------------------------------------------


@dataclass
class ProbeResult:
    name: str
    url: str
    family: str = "ipv4"
    ok: bool = False
    ip: Optional[str] = None
    country: Optional[str] = None
    asn: Optional[str] = None
    org: Optional[str] = None
    latency_ms: Optional[int] = None
    error: Optional[str] = None
    raw: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "url": self.url,
            "family": self.family,
            "ok": self.ok,
            "ip": self.ip,
            "country": self.country,
            "asn": self.asn,
            "org": self.org,
            "latency_ms": self.latency_ms,
            "error": self.error,
            "raw": self.raw,
        }


@dataclass
class ProbeReport:
    results: List[ProbeResult] = field(default_factory=list)
    quorum: int = 2
    require_ip_agreement: bool = True
    checked_at: float = 0.0

    # -- derived ---------------------------------------------------------
    @property
    def successes(self) -> List[ProbeResult]:
        return [r for r in self.results if r.ok and r.ip]

    @property
    def failures(self) -> List[ProbeResult]:
        return [r for r in self.results if not r.ok]

    @property
    def ips(self) -> List[str]:
        seen: List[str] = []
        for result in self.successes:
            if result.ip and result.ip not in seen:
                seen.append(result.ip)
        return seen

    @property
    def countries(self) -> List[str]:
        seen: List[str] = []
        for result in self.successes:
            if result.country:
                cc = result.country.upper()
                if cc not in seen:
                    seen.append(cc)
        return seen

    @property
    def quorum_met(self) -> bool:
        return len(self.successes) >= self.quorum

    @property
    def ip_agreement(self) -> bool:
        return len(self.ips) <= 1

    @property
    def country_agreement(self) -> bool:
        return len(self.countries) <= 1

    @property
    def consensus_ip(self) -> Optional[str]:
        return self.ips[0] if len(self.ips) == 1 else None

    @property
    def consensus_country(self) -> Optional[str]:
        return self.countries[0] if len(self.countries) == 1 else None

    @property
    def consensus_asn(self) -> Optional[str]:
        counts: Dict[str, int] = {}
        for result in self.successes:
            if result.asn:
                counts[result.asn] = counts.get(result.asn, 0) + 1
        if not counts:
            return None
        return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]

    @property
    def consensus_org(self) -> Optional[str]:
        counts: Dict[str, int] = {}
        for result in self.successes:
            if result.org:
                counts[result.org] = counts.get(result.org, 0) + 1
        if not counts:
            return None
        return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]

    @property
    def ok(self) -> bool:
        if not self.quorum_met:
            return False
        if self.require_ip_agreement and not self.ip_agreement:
            return False
        if not self.country_agreement:
            return False
        return True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "quorum": self.quorum,
            "checked_at": self.checked_at,
            "quorum_met": self.quorum_met,
            "ip_agreement": self.ip_agreement,
            "country_agreement": self.country_agreement,
            "consensus": {
                "ip": self.consensus_ip,
                "country": self.consensus_country,
                "asn": self.consensus_asn,
                "org": self.consensus_org,
            },
            "results": [r.to_dict() for r in self.results],
        }

    def failure_summary(self) -> str:
        if not self.failures:
            return "no successful probe"
        parts = []
        for result in self.failures[:3]:
            parts.append("%s: %s" % (result.name, result.error or "unknown"))
        if len(self.failures) > 3:
            parts.append("…")
        return "; ".join(parts)


Fetcher = Callable[[str, float], Tuple[int, bytes]]


def _validate_public_ip(value: Any) -> str:
    if not value:
        raise ProbeError("response has no ip field")
    text = str(value).strip().strip("[]")
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        raise ProbeError("invalid ip %r" % value)
    if not address.is_global:
        raise ProbeError("non-public egress ip %s" % address)
    return str(address)


def _probe_one(endpoint: Endpoint, timeout: float, fetcher: Fetcher, max_bytes: int) -> ProbeResult:
    started = time.time()
    result = ProbeResult(name=endpoint.name, url=endpoint.url, family=endpoint.family)
    try:
        status, body = fetcher(endpoint.url, timeout)
        result.latency_ms = int((time.time() - started) * 1000)
        if status != 200:
            raise ProbeError("http %s" % status)
        parser = PARSERS.get(endpoint.parser)
        if parser is None:
            raise ProbeError("unknown parser %r" % endpoint.parser)
        parsed = parser(body)
        result.ip = _validate_public_ip(parsed.get("ip"))
        country = parsed.get("country")
        result.country = str(country).upper() if country else None
        result.asn = parsed.get("asn")
        result.org = parsed.get("org")
        result.raw = " ".join(body.decode("utf-8", "replace").split())[:160]
        result.ok = True
    except Exception as exc:  # noqa: BLE001 - any failure means "not verified"
        result.ok = False
        result.error = "%s: %s" % (type(exc).__name__, exc) if not isinstance(exc, ProbeError) else str(exc)
        result.latency_ms = int((time.time() - started) * 1000)
    return result


def default_fetcher(url: str, timeout: float, family: str = "ipv4", max_bytes: int = 65536) -> Tuple[int, bytes]:
    return http_get_direct(url, timeout, family=family, max_bytes=max_bytes)


def run_probes(cfg: Config, fetcher: Optional[Fetcher] = None) -> ProbeReport:
    """Run all enabled endpoints concurrently and build a report."""
    endpoints = cfg.enabled_endpoints()
    timeout = cfg.probes.timeout_seconds
    max_bytes = cfg.probes.max_body_bytes
    report = ProbeReport(
        quorum=cfg.probes.quorum,
        require_ip_agreement=cfg.probes.require_ip_agreement,
        checked_at=time.time(),
    )
    if fetcher is None:
        fetcher = lambda url, t: default_fetcher(url, t, max_bytes=max_bytes)  # noqa: E731

    if not endpoints:
        return report

    results: List[ProbeResult] = []
    pool = ThreadPoolExecutor(max_workers=min(4, len(endpoints)))
    try:
        futures = {
            pool.submit(_probe_one, endpoint, timeout, fetcher, max_bytes): endpoint
            for endpoint in endpoints
        }
        try:
            for future in as_completed(futures, timeout=timeout + 3):
                endpoint = futures[future]
                try:
                    results.append(future.result())
                except Exception as exc:  # noqa: BLE001
                    results.append(
                        ProbeResult(
                            name=endpoint.name,
                            url=endpoint.url,
                            family=endpoint.family,
                            ok=False,
                            error="probe task failed: %s" % exc,
                        )
                    )
        except FutureTimeout:
            done = {f for f in futures if f.done()}
            for future, endpoint in futures.items():
                if future not in done:
                    results.append(
                        ProbeResult(
                            name=endpoint.name,
                            url=endpoint.url,
                            family=endpoint.family,
                            ok=False,
                            error="probe timed out after %.1fs" % (timeout + 3),
                        )
                    )
    finally:
        pool.shutdown(wait=False)
    results.sort(key=lambda r: r.name)
    report.results = results
    report.checked_at = time.time()
    return report
