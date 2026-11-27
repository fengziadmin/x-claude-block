"""Helpers used by the offline failover demo and by the test-suite.

No production code path imports this module.
"""

from __future__ import annotations

import socket
import threading
import time
from typing import Dict, List, Optional, Tuple

from .netstate import NetState
from .probes import ProbeReport, ProbeResult

CA = {
    "ip": "203.0.113.10",
    "country": "CA",
    "asn": "AS812",
    "org": "AS812 Rogers Communications Canada Inc.",
}
CN = {
    "ip": "223.5.5.5",
    "country": "CN",
    "asn": "AS37963",
    "org": "AS37963 Hangzhou Alibaba Advertising Co.,Ltd.",
}


class FakeProbeSource:
    """Deterministic probe report source with a switchable 'network'."""

    def __init__(self, mode: str = "ca", quorum: int = 2, names: Tuple[str, ...] = ("ipinfo", "cloudflare", "ipapi")):
        self.mode = mode
        self.quorum = quorum
        self.names = names
        self.calls = 0

    def set_mode(self, mode: str) -> None:
        self.mode = mode

    def _result(self, name: str, identity: Dict[str, str]) -> ProbeResult:
        return ProbeResult(
            name=name,
            url="https://probe.invalid/" + name,
            ok=True,
            ip=identity["ip"],
            country=identity["country"],
            asn=identity["asn"],
            org=identity["org"],
            latency_ms=7,
        )

    def __call__(self) -> ProbeReport:
        self.calls += 1
        results: List[ProbeResult] = []
        mode = self.mode
        if mode == "error":
            results = [
                ProbeResult(name=n, url="https://probe.invalid/" + n, ok=False, error="timed out (simulated)")
                for n in self.names
            ]
        elif mode == "mixed":
            results.append(self._result(self.names[0], CA))
            results.append(self._result(self.names[1], CN))
            results.append(self._result(self.names[2], CA))
        elif mode == "cn":
            results = [self._result(n, CN) for n in self.names]
        else:
            results = [self._result(n, CA) for n in self.names]
        return ProbeReport(
            results=results,
            quorum=self.quorum,
            require_ip_agreement=True,
            checked_at=time.time(),
        )


class FixedNetState:
    def __init__(self, ssid: str = "Canada", dns: Optional[List[str]] = None):
        self.ssid = ssid
        self.dns = dns or ["1.1.1.1", "8.8.8.8"]
        self.calls = 0
        self.signature_override: Optional[str] = None

    def __call__(self) -> NetState:
        self.calls += 1
        signature = self.signature_override or "sig-%s" % self.ssid
        return NetState(
            interface="en1",
            gateway="192.0.2.1",
            local_ip="192.0.2.76",
            ssid=self.ssid,
            ssid_source="fake",
            is_wifi=True,
            dns_servers=list(self.dns),
            ipv6_default_interfaces=[],
            signature=signature,
            collected_at=time.time(),
        )


class EchoServer(threading.Thread):
    """Tiny TCP echo server used as a CONNECT target in tests/demo."""

    def __init__(self) -> None:
        super().__init__(daemon=True, name="echo-server")
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(16)
        self._listener.settimeout(0.5)
        self.port = self._listener.getsockname()[1]
        self._stop = threading.Event()
        self._conns: List[socket.socket] = []
        self._lock = threading.Lock()
        self.received = bytearray()

    def run(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with self._lock:
                self._conns.append(conn)
            threading.Thread(target=self._echo, args=(conn,), daemon=True).start()

    def _echo(self, conn: socket.socket) -> None:
        try:
            while True:
                data = conn.recv(4096)
                if not data:
                    return
                with self._lock:
                    self.received.extend(data)
                conn.sendall(data)
        except OSError:
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self) -> None:
        self._stop.set()
        try:
            self._listener.close()
        except OSError:
            pass
        with self._lock:
            conns = list(self._conns)
        for conn in conns:
            try:
                conn.shutdown(2)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass


class ProxyExchange:
    """Result of a CONNECT handshake against the guard proxy."""

    def __init__(self, status: int, sock: Optional[socket.socket], header: bytes, leftover: bytes):
        self.status = status
        self.sock = sock
        self.header = header
        self.leftover = leftover
        self.reason = ""
        self.body = b""
        if leftover:
            self.body += leftover
        if status != 200:
            self._read_error_body()

    def _read_error_body(self) -> None:
        if not self.sock:
            return
        self.sock.settimeout(2.0)
        try:
            while True:
                chunk = self.sock.recv(4096)
                if not chunk:
                    break
                self.body += chunk
                if b"}" in self.body:
                    break
        except OSError:
            pass
        try:
            import json

            payload = json.loads(self.body.decode("utf-8", "replace").split("\r\n\r\n")[-1])
            self.reason = payload.get("reason") or payload.get("error") or ""
        except (ValueError, AttributeError):
            self.reason = self.body.decode("utf-8", "replace")[:200]

    def read_echo(self, size: int = 5, timeout: float = 2.0) -> bytes:
        if not self.sock:
            return b""
        self.sock.settimeout(timeout)
        data = b""
        try:
            while len(data) < size:
                chunk = self.sock.recv(size - len(data))
                if not chunk:
                    break
                data += chunk
        except OSError:
            return data
        return data

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


def connect_via_proxy(
    proxy_port: int, host: str, port: int, timeout: float = 20.0, extra: Optional[bytes] = None
) -> ProxyExchange:
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    request = ("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n" % (host, port, host, port)).encode("ascii")
    sock.sendall(request)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    head, _, leftover = buf.partition(b"\r\n\r\n")
    try:
        status = int(head.split(b" ", 2)[1])
    except (IndexError, ValueError):
        sock.close()
        return ProxyExchange(0, None, head, b"")
    if status != 200:
        return ProxyExchange(status, sock, head, leftover)
    if extra:
        sock.sendall(extra)
    return ProxyExchange(status, sock, head, leftover)


def wait_until(predicate, timeout: float = 3.0, interval: float = 0.02) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()
