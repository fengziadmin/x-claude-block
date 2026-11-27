import http.server
import socket
import threading
import unittest
from urllib.parse import urlsplit

from claudelock.config import Config
from claudelock.proxy import ProxyServer, domain_matches
from claudelock.state import GuardState
from claudelock.testing import EchoServer, FakeProbeSource, FixedNetState, connect_via_proxy


def build(probes_mode="ca", arm=True, **proxy_overrides):
    proxy_cfg = {"port": 0, "block_private_targets": False}
    proxy_cfg.update(proxy_overrides)
    cfg = Config.from_dict(
        {
            "expected": {"countries": ["CA"], "blocked_countries": ["CN"], "asns": ["AS812"]},
            "probes": {"quorum": 2, "ttl_seconds": 30, "interval_seconds": 5},
            "proxy": proxy_cfg,
            "control": {"port": 0},
            "arm_on_start": arm,
        }
    )
    probes = FakeProbeSource(probes_mode)
    state = GuardState(cfg, probe_fn=probes, netstate_fn=FixedNetState(), persist=False)
    proxy = ProxyServer(cfg, state, port=0).start()
    return cfg, state, probes, proxy


class ProxyTest(unittest.TestCase):
    def setUp(self):
        self.echo = EchoServer()
        self.echo.start()
        self.proxy = None
        self.state = None

    def tearDown(self):
        if self.proxy:
            self.proxy.stop()
        if self.state:
            self.state.close_tunnels("test cleanup")
        self.echo.stop()

    def test_allow_then_block_on_failover(self):
        cfg, state, probes, proxy = build()
        self.proxy, self.state = proxy, state
        state.refresh(force=True)
        exchange = connect_via_proxy(proxy.port, "127.0.0.1", self.echo.port, extra=b"ping")
        self.assertEqual(exchange.status, 200, exchange.reason)
        self.assertEqual(exchange.read_echo(4), b"ping")

        probes.set_mode("cn")
        state.refresh(reason="simulated failover", force=True)
        leaked = exchange.read_echo(1, timeout=1.0)
        self.assertEqual(leaked, b"", "open tunnel must be torn down on failover")
        exchange.close()

        blocked = connect_via_proxy(proxy.port, "127.0.0.1", self.echo.port)
        self.assertEqual(blocked.status, 403)
        self.assertIn("CN", blocked.reason)
        self.assertEqual(state.snapshot()["counters"]["blocked"], 1)
        blocked.close()

    def test_probe_failure_fails_closed(self):
        cfg, state, probes, proxy = build()
        self.proxy, self.state = proxy, state
        probes.set_mode("error")
        blocked = connect_via_proxy(proxy.port, "127.0.0.1", self.echo.port)
        self.assertEqual(blocked.status, 403)
        self.assertIn("探测", blocked.reason)
        blocked.close()

    def test_disarmed_blocks_even_when_network_ok(self):
        cfg, state, probes, proxy = build(arm=False)
        self.proxy, self.state = proxy, state
        blocked = connect_via_proxy(proxy.port, "127.0.0.1", self.echo.port)
        self.assertEqual(blocked.status, 403)
        self.assertIn("未启用", blocked.reason)
        blocked.close()

    def test_private_target_guard(self):
        cfg, state, probes, proxy = build(block_private_targets=True)
        self.proxy, self.state = proxy, state
        state.refresh(force=True)
        blocked = connect_via_proxy(proxy.port, "127.0.0.1", self.echo.port)
        self.assertEqual(blocked.status, 403)
        self.assertIn("非公网", blocked.reason)
        blocked.close()

    def test_domain_allow_and_block_lists(self):
        cfg, state, probes, proxy = build(allow_domains=["*.anthropic.com"], block_domains=["*.evil.example"])
        self.proxy, self.state = proxy, state
        state.refresh(force=True)
        denied = connect_via_proxy(proxy.port, "example.org", 443)
        self.assertEqual(denied.status, 403)
        self.assertIn("允许列表", denied.reason)
        denied.close()
        evil = connect_via_proxy(proxy.port, "api.evil.example", 443)
        self.assertEqual(evil.status, 403)
        self.assertIn("阻断列表", evil.reason)
        evil.close()

    def test_domain_matching(self):
        self.assertTrue(domain_matches("api.anthropic.com", "*.anthropic.com"))
        self.assertTrue(domain_matches("anthropic.com", "*.anthropic.com"))
        self.assertFalse(domain_matches("anthropic.com.evil.test", "*.anthropic.com"))
        self.assertTrue(domain_matches("foo.example", ".example"))
        self.assertFalse(domain_matches("example.org", "example.com"))

    def test_plain_http_forwarding(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"plain-http-ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                return

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        cfg, state, probes, proxy = build()
        self.proxy, self.state = proxy, state
        state.refresh(force=True)
        try:
            sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
            target = "http://127.0.0.1:%d/" % server.server_address[1]
            sock.sendall(("GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n" % target).encode())
            data = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            sock.close()
            self.assertIn(b"200 OK", data.split(b"\r\n", 1)[0])
            self.assertIn(b"plain-http-ok", data)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
