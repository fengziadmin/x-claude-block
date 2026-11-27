"""Local CONNECT/HTTP proxy that enforces the guard verdict on every request.

Claude (Code or Desktop, via env or system proxy) points at this listener.
For every new CONNECT:

1. the destination domain is checked against allow/block lists,
2. private/loopback targets are refused,
3. ``GuardState.ensure_verdict()`` must return a *fresh, passing* verdict,
4. only then is the upstream connection opened and the tunnel relayed.

A failing verdict closes the request with ``403`` + JSON reason.  Live tunnels
are re-validated periodically and torn down when the verdict fails, so a
China-bound failover cannot keep an already-open stream alive.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import select
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any, List, Optional, Tuple
from urllib.parse import urlsplit

from .config import Config
from .state import GuardState

log = logging.getLogger("claudelock.proxy")

MAX_HEADER_BYTES = 32768
HOP_BY_HOP = {
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


class BadRequest(Exception):
    pass


@dataclass
class Request:
    method: str
    target: str
    version: str
    headers: List[Tuple[str, str]] = field(default_factory=list)
    leftover: bytes = b""

    def header(self, name: str) -> Optional[str]:
        lowered = name.lower()
        for key, value in self.headers:
            if key.lower() == lowered:
                return value
        return None


def _read_headers(sock: socket.socket, timeout: float) -> Optional[Request]:
    sock.settimeout(timeout)
    buffer = b""
    while b"\r\n\r\n" not in buffer:
        if len(buffer) > MAX_HEADER_BYTES:
            raise BadRequest("header block too large")
        chunk = sock.recv(4096)
        if not chunk:
            return None
        buffer += chunk
    head, _, leftover = buffer.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", "replace").split("\r\n")
    if not lines or not lines[0].strip():
        return None
    parts = lines[0].split()
    if len(parts) < 2:
        raise BadRequest("malformed request line")
    method, target = parts[0], parts[1]
    version = parts[2] if len(parts) > 2 else "HTTP/1.1"
    headers: List[Tuple[str, str]] = []
    for line in lines[1:]:
        if not line.strip():
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers.append((key.strip(), value.strip()))
    return Request(method=method, target=target, version=version, headers=headers, leftover=leftover)


def _parse_authority(target: str) -> Tuple[str, int]:
    if target.startswith("["):  # IPv6 literal
        host, _, rest = target[1:].partition("]")
        port = 443
        if rest.startswith(":"):
            port = int(rest[1:])
        return host, port
    if ":" in target:
        host, _, port_text = target.rpartition(":")
        try:
            port = int(port_text)
        except ValueError:
            raise BadRequest("invalid CONNECT port: %r" % target)
        return host, port
    return target, 443


def domain_matches(host: str, pattern: str) -> bool:
    host = host.strip().lower().rstrip(".")
    pattern = pattern.strip().lower()
    if not pattern:
        return False
    if pattern == "*":
        return True
    if pattern.startswith("*."):
        base = pattern[2:]
        return host == base or host.endswith("." + base)
    if pattern.startswith("."):
        base = pattern[1:]
        return host == base or host.endswith("." + base)
    return host == pattern


def domain_decision(cfg: Config, host: str) -> Tuple[bool, str]:
    for pattern in cfg.proxy.block_domains:
        if domain_matches(host, pattern):
            return False, "目标域名 %s 命中阻断列表（%s）" % (host, pattern)
    if cfg.proxy.allow_domains:
        for pattern in cfg.proxy.allow_domains:
            if domain_matches(host, pattern):
                return True, "域名 %s 命中允许列表（%s）" % (host, pattern)
        return False, "目标域名 %s 不在允许列表 %s 中" % (host, cfg.proxy.allow_domains)
    return True, "域名 %s 未配置限制" % host


def _is_public_address(address: ipaddress._BaseAddress) -> bool:
    return bool(address.is_global)


def private_target_reason(host: str, port: int) -> Optional[str]:
    """Return a reason string when host resolves to a non-public address."""
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except OSError:
        return None
    for info in infos:
        addr = info[4][0]
        try:
            address = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if not _is_public_address(address):
            return "目标 %s 解析到非公网地址 %s（防止代理被用于访问内网）" % (host, addr)
    return None


def _connect_upstream(cfg: Config, host: str, port: int) -> socket.socket:
    family = socket.AF_INET if cfg.proxy.force_ipv4 else socket.AF_UNSPEC
    infos = socket.getaddrinfo(host, port, family, socket.SOCK_STREAM)
    last_error: Optional[BaseException] = None
    for af, socktype, proto, _canon, sockaddr in infos:
        sock = socket.socket(af, socktype, proto)
        sock.settimeout(cfg.proxy.connect_timeout_seconds)
        try:
            sock.connect(sockaddr)
            sock.settimeout(None)
            return sock
        except OSError as exc:
            last_error = exc
            try:
                sock.close()
            except OSError:
                pass
    raise last_error or OSError("cannot connect to %s:%d" % (host, port))


def _send_error(client: socket.socket, status: str, reason: str, code: str = "claudelock_blocked") -> None:
    payload = json.dumps(
        {
            "error": code,
            "reason": reason,
            "hint": "ClaudeLock 阻断了本次外发请求；当前网络未通过锁定校验。",
        },
        ensure_ascii=False,
    ).encode("utf-8")
    head = (
        "HTTP/1.1 %s\r\n"
        "Content-Type: application/json; charset=utf-8\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n"
        "X-ClaudeLock: blocked\r\n"
        "\r\n"
    ) % (status, len(payload))
    try:
        client.sendall(head.encode("ascii") + payload)
    except OSError:
        pass


def _relay(a: socket.socket, b: socket.socket, idle_timeout: float, max_seconds: float) -> None:
    started = time.time()
    sockets = [a, b]
    a.settimeout(None)
    b.settimeout(None)
    while True:
        remaining = max_seconds - (time.time() - started)
        if remaining <= 0:
            return
        try:
            readable, _, _ = select.select(sockets, [], [], min(idle_timeout, remaining))
        except (OSError, ValueError):
            return
        if not readable:
            return
        for source in readable:
            try:
                data = source.recv(65536)
            except OSError:
                return
            if not data:
                return
            destination = b if source is a else a
            try:
                destination.sendall(data)
            except OSError:
                return


class ProxyServer:
    def __init__(self, cfg: Config, state: GuardState, host: Optional[str] = None, port: Optional[int] = None):
        self.cfg = cfg
        self.state = state
        self.host = host or cfg.proxy.host
        self._requested_port = cfg.proxy.port if port is None else port
        self.port = 0
        self._sock: Optional[socket.socket] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._handlers: set = set()
        self._handlers_lock = threading.Lock()
        self._connections_total = 0

    # ------------------------------------------------------------- lifecycle
    def start(self) -> "ProxyServer":
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_EXCLUSIVEADDRUSE", socket.SO_REUSEADDR), 1)
        sock.bind((self.host, self._requested_port))
        sock.listen(128)
        sock.settimeout(1.0)
        self._sock = sock
        self.port = sock.getsockname()[1]
        self._thread = threading.Thread(target=self._accept_loop, name="claudelock-proxy", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        self.state.close_tunnels("proxy 停止")
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=2.0)
        with self._handlers_lock:
            threads = list(self._handlers)
        for thread in threads:
            thread.join(timeout=1.0)

    @property
    def url(self) -> str:
        return "http://%s:%d" % (self.host, self.port)

    # ---------------------------------------------------------------- accept
    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client, addr = self._sock.accept()  # type: ignore[union-attr]
            except socket.timeout:
                continue
            except OSError:
                return
            thread = threading.Thread(
                target=self._serve, args=(client, addr), name="claudelock-conn", daemon=True
            )
            self._connections_total += 1
            with self._handlers_lock:
                self._handlers.add(thread)
            thread.start()

    def _serve(self, client: socket.socket, addr: Any) -> None:
        tunnel_id: Optional[str] = None
        upstream: Optional[socket.socket] = None
        try:
            try:
                request = _read_headers(client, self.cfg.proxy.header_timeout_seconds)
            except BadRequest as exc:
                _send_error(client, "400 Bad Request", str(exc), code="bad_request")
                return
            if request is None:
                return
            method = request.method.upper()
            if method == "CONNECT":
                host, port = _parse_authority(request.target)
            elif method in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
                if not request.target.lower().startswith("http://"):
                    _send_error(client, "400 Bad Request", "只支持代理绝对 URI 或 CONNECT", code="bad_request")
                    return
                parts = urlsplit(request.target)
                host = parts.hostname or ""
                port = parts.port or 80
            else:
                _send_error(client, "405 Method Not Allowed", "不支持的方法 %s" % request.method, code="bad_request")
                return

            if not host or any(ch in host for ch in " /?#@"):
                _send_error(client, "400 Bad Request", "目标主机无效", code="bad_request")
                return

            cfg = self.state.cfg
            allowed, why = domain_decision(cfg, host)
            if not allowed:
                self.state.record_blocked(host, port, why)
                _send_error(client, "403 Forbidden", why)
                return
            if cfg.proxy.block_private_targets:
                reason = private_target_reason(host, port)
                if reason:
                    self.state.record_blocked(host, port, reason)
                    _send_error(client, "403 Forbidden", reason)
                    return

            try:
                verdict = self.state.ensure_verdict()
            except Exception as exc:  # noqa: BLE001 - fail closed
                self.state.record_blocked(host, port, "校验异常: %s" % exc)
                _send_error(client, "503 Service Unavailable", "guard 校验异常（fail-closed）: %s" % exc)
                return
            if not verdict.ok:
                self.state.record_blocked(host, port, verdict.reason)
                _send_error(client, "403 Forbidden", verdict.reason)
                return

            try:
                upstream = _connect_upstream(cfg, host, port)
            except OSError as exc:
                self.state.record_blocked(host, port, "连接上游失败: %s" % exc, intercepted=False)
                _send_error(client, "502 Bad Gateway", "无法连接 %s:%d: %s" % (host, port, exc), code="upstream_error")
                return

            if method == "CONNECT":
                client.sendall(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: ClaudeLock/1.0\r\n\r\n")
                self.state.record_allowed(host, port)
                tunnel_id = self.state.register_tunnel(host, port, client, upstream)
                if request.leftover:
                    upstream.sendall(request.leftover)
            else:
                self._forward_plain_http(client, upstream, request, host, port)
                self.state.record_allowed(host, port)
                tunnel_id = self.state.register_tunnel(host, port, client, upstream)

            _relay(
                client,
                upstream,
                cfg.proxy.idle_timeout_seconds,
                cfg.proxy.max_tunnel_seconds,
            )
        except Exception as exc:  # noqa: BLE001
            log.debug("connection error from %s: %s", addr, exc)
        finally:
            if tunnel_id:
                self.state.unregister_tunnel(tunnel_id)
            for sock in (client, upstream):
                if sock is None:
                    continue
                try:
                    sock.shutdown(2)
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass
            with self._handlers_lock:
                self._handlers.discard(threading.current_thread())

    def _forward_plain_http(
        self, client: socket.socket, upstream: socket.socket, request: Request, host: str, port: int
    ) -> None:
        parts = urlsplit(request.target)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        lines = ["%s %s %s" % (request.method, path, request.version)]
        for key, value in request.headers:
            if key.lower() in HOP_BY_HOP or key.lower().startswith("proxy-"):
                continue
            lines.append("%s: %s" % (key, value))
        if not request.header("Host"):
            lines.append("Host: %s" % (host if port == 80 else "%s:%d" % (host, port)))
        payload = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace") + request.leftover
        upstream.sendall(payload)
