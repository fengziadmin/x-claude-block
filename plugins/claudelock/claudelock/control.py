"""Local control API + dashboard server (127.0.0.1 only by default)."""

from __future__ import annotations

import hmac
import json
import os
import secrets
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

from . import dashboard, history, util
from .config import Config, ConfigError
from .state import GuardState

MAX_BODY = 1024 * 1024


def token_path() -> str:
    return os.path.join(util.home_dir(), "control.token")


def load_or_create_token(path: Optional[str] = None) -> str:
    target = path or token_path()
    try:
        with open(target, "r", encoding="utf-8") as fh:
            token = fh.read().strip()
        if token:
            return token
    except OSError:
        pass
    token = secrets.token_hex(24)
    util.atomic_write(target, token + "\n", mode=0o600)
    return token


class ControlApp:
    def __init__(self, state: GuardState, config_path: str, token: Optional[str] = None):
        self.state = state
        self.config_path = config_path
        self.token = token or load_or_create_token()
        self.server: Optional[ThreadingHTTPServer] = None
        self.port = 0
        self.on_shutdown: Optional[Callable[[], None]] = None

    # ------------------------------------------------------------- dispatch
    def handle_get(self, path: str, query: Dict[str, list]) -> Tuple[int, Dict[str, Any]]:
        if path in ("/", "/index.html"):
            return 200, {"__html__": dashboard.render()}
        if path == "/status":
            return 200, self.state.snapshot()
        if path == "/health":
            health = self.state.health()
            return (200 if health["ok"] else 503), health
        if path == "/interceptions":
            return 200, {"records": history.recent()}
        if path == "/events":
            limit = 50
            if query.get("limit"):
                try:
                    limit = max(1, min(500, int(query["limit"][0])))
                except ValueError:
                    pass
            return 200, {"events": self.state.events()[-limit:]}
        if path == "/config":
            return 200, self.state.cfg.to_dict()
        return 404, {"error": "not found", "path": path}

    def handle_post(
        self, path: str, query: Dict[str, list], body: Dict[str, Any], token: Optional[str] = None
    ) -> Tuple[int, Dict[str, Any]]:
        if path == "/check":
            verdict = self.state.refresh(reason="api-check", force=True)
            return 200, {"ok": verdict.ok, "reason": verdict.reason, "verdict": verdict.to_dict()}

        if not self._authorized(token, query, body):
            return 401, {"error": "unauthorized", "hint": "需要 X-ClaudeLock-Token，见 ~/.claudelock/control.token"}

        if path == "/lock":
            verdict = self.state.arm()
            return 200, {"locked": True, "ok": verdict.ok, "reason": verdict.reason}
        if path == "/pause":
            minutes = 5.0
            raw = query.get("minutes", [None])[0]
            if raw is None and body.get("minutes") is not None:
                raw = body.get("minutes")
            try:
                if raw is not None:
                    minutes = max(0.0, float(raw))
            except (TypeError, ValueError):
                return 400, {"error": "minutes must be a number"}
            until = self.state.pause(minutes, note=str(body.get("note") or ""))
            return 200, {"paused_until": until, "minutes": minutes}
        if path == "/resume":
            verdict = self.state.resume()
            return 200, {"ok": verdict.ok, "reason": verdict.reason, "verdict": verdict.to_dict()}
        if path == "/reload":
            try:
                cfg = Config.load(self.config_path, create=False)
            except ConfigError as exc:
                return 400, {"error": "invalid config", "detail": str(exc)}
            warnings = []
            if cfg.proxy.port != self.state.cfg.proxy.port or cfg.proxy.host != self.state.cfg.proxy.host:
                warnings.append("proxy 监听地址变更需重启 guard 才生效")
            if cfg.control.port != self.state.cfg.control.port:
                warnings.append("control 监听地址变更需重启 guard 才生效")
            self.state.reload_config(cfg)
            return 200, {"reloaded": True, "warnings": warnings, "config": cfg.to_dict()}
        if path == "/shutdown":
            if "instance_id" in body and body["instance_id"] != self.state.instance_id:
                return 409, {"error": "guard instance changed"}
            self.state.log_event("stop", "收到 shutdown 请求")
            if self.on_shutdown is not None:
                threading.Thread(target=self.on_shutdown, daemon=True).start()
            else:
                threading.Thread(target=self._shutdown_server, daemon=True).start()
            return 200, {"shutdown": True}
        return 404, {"error": "not found", "path": path}

    def _authorized(self, token: Optional[str], query: Dict[str, list], body: Dict[str, Any]) -> bool:
        supplied = token or query.get("token", [None])[0] or body.get("token")
        if not supplied:
            return False
        return hmac.compare_digest(str(supplied), self.token)

    def _shutdown_server(self) -> None:
        if self.server:
            self.server.shutdown()


class _Handler(BaseHTTPRequestHandler):
    server_version = "ClaudeLock/1.0"
    protocol_version = "HTTP/1.1"

    @property
    def app(self) -> ControlApp:
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:  # silence
        return

    # ------------------------------------------------------------------ http
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        try:
            status, payload = self.app.handle_get(parsed.path, parse_qs(parsed.query))
        except Exception as exc:  # noqa: BLE001
            status, payload = 500, {"error": "internal", "detail": "%s: %s" % (type(exc).__name__, exc)}
        self._respond(status, payload)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            self._respond(413, {"error": "body too large"})
            return
        raw = self.rfile.read(length) if length else b""
        body: Dict[str, Any] = {}
        if raw:
            try:
                parsed_body = json.loads(raw.decode("utf-8", "replace"))
                if isinstance(parsed_body, dict):
                    body = parsed_body
            except ValueError:
                body = {}
        token = self.headers.get("X-ClaudeLock-Token")
        auth = self.headers.get("Authorization") or ""
        if not token and auth.lower().startswith("bearer "):
            token = auth[7:].strip()
        try:
            status, payload = self.app.handle_post(parsed.path, parse_qs(parsed.query), body, token)
        except Exception as exc:  # noqa: BLE001
            status, payload = 500, {"error": "internal", "detail": "%s: %s" % (type(exc).__name__, exc)}
        self._respond(status, payload)

    def _respond(self, status: int, payload: Dict[str, Any]) -> None:
        if "__html__" in payload:
            body = payload["__html__"].encode("utf-8")
            content_type = "text/html; charset=utf-8"
        else:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            content_type = "application/json; charset=utf-8"
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass


class _ControlHTTPServer(ThreadingHTTPServer):
    def server_bind(self) -> None:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.allow_reuse_address = False
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


class ControlServer:
    def __init__(self, app: ControlApp, host: str = "127.0.0.1", port: int = 8788):
        self.app = app
        self.host = host
        self._requested_port = port
        self.httpd: Optional[ThreadingHTTPServer] = None
        self.port = 0
        self._thread: Optional[threading.Thread] = None

    def start(self) -> "ControlServer":
        httpd = _ControlHTTPServer((self.host, self._requested_port), _Handler)
        httpd.daemon_threads = True
        httpd.app = self.app  # type: ignore[attr-defined]
        self.app.server = httpd
        self.httpd = httpd
        self.port = httpd.server_address[1]
        self._thread = threading.Thread(target=httpd.serve_forever, name="claudelock-control", daemon=True)
        self._thread.start()
        return self

    def serve_forever(self) -> None:
        if not self.httpd:
            self.start()
        self.httpd.serve_forever()  # type: ignore[union-attr]

    def stop(self) -> None:
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
        if self._thread:
            self._thread.join(timeout=2.0)
