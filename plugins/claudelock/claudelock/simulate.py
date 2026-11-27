"""Offline failover demo: Canada line -> China fallback -> blocked.

Run with ``claudelock simulate`` (no network access required, no daemon, no
changes to the user's Claude configuration).
"""

from __future__ import annotations

import sys
import time

from . import __version__
from .config import Config
from .proxy import ProxyServer
from .state import GuardState
from .testing import EchoServer, FakeProbeSource, FixedNetState, connect_via_proxy


class Color:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def _wrap(self, code: str, text: str) -> str:
        return "\033[%sm%s\033[0m" % (code, text) if self.enabled else text

    def green(self, text: str) -> str:
        return self._wrap("32", text)

    def red(self, text: str) -> str:
        return self._wrap("31", text)

    def yellow(self, text: str) -> str:
        return self._wrap("33", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def bold(self, text: str) -> str:
        return self._wrap("1", text)


def _verdict_line(c: Color, ok: bool, reason: str) -> str:
    tag = c.green("PASS") if ok else c.red("BLOCK")
    return "%s  %s" % (tag, reason)


def run_demo(stream=None) -> int:
    out = stream or sys.stdout
    c = Color(hasattr(out, "isatty") and out.isatty())

    def say(line: str = "") -> None:
        out.write(line + "\n")
        out.flush()

    cfg = Config.from_dict(
        {
            "expected": {
                "countries": ["CA"],
                "blocked_countries": ["CN", "HK"],
                "asns": ["AS812"],
                "org_contains": ["Rogers"],
                "wifi_ssids": ["Canada"],
            },
            "probes": {"quorum": 2, "ttl_seconds": 2.0, "interval_seconds": 1.0, "timeout_seconds": 2.0},
            "proxy": {"port": 0, "block_private_targets": False},
            "control": {"port": 0},
            "arm_on_start": True,
        }
    )
    fake_probes = FakeProbeSource("ca")
    fake_net = FixedNetState(ssid="Canada")
    state = GuardState(cfg, probe_fn=fake_probes, netstate_fn=fake_net, persist=False)
    echo = EchoServer()
    echo.start()
    proxy = ProxyServer(cfg, state, port=0).start()

    say(c.bold("ClaudeLock %s · 故障切换演示（离线，本地回环）" % __version__))
    say(c.dim("目标网络: CA / AS812 / Rogers / SSID=Canada；阻断: CN"))
    say(c.dim("代理: 127.0.0.1:%d（CONNECT 目标为本地 echo 服务 :%d）" % (proxy.port, echo.port)))
    say("")

    exit_code = 0
    open_exchange = None
    try:
        # ---------------------------------------------------------------- 1
        say(c.bold("[1] 正常状态：Canada 专线，出口 203.0.113.10 / CA / AS812"))
        verdict = state.refresh(reason="demo-1", force=True)
        say("    " + _verdict_line(c, verdict.ok, verdict.reason))
        exchange = connect_via_proxy(proxy.port, "127.0.0.1", echo.port, extra=b"hello-through-tunnel")
        if exchange.status != 200:
            say(c.red("    预期 200，实际 %s：%s" % (exchange.status, exchange.reason)))
            exit_code = 1
        else:
            echoed = exchange.read_echo(len(b"hello-through-tunnel"))
            say("    CONNECT -> 200，回显 %r" % echoed.decode("ascii", "replace"))
            open_exchange = exchange
        say("")

        # ---------------------------------------------------------------- 2
        say(c.bold("[2] 专线故障：上游兜底到中国真实 IP（本地路由/SSID 均未变化）"))
        say(c.dim("    -- 这正是只看 Wi-Fi 名称或默认路由无法发现的情况 --"))
        fake_probes.set_mode("cn")
        started = time.time()
        verdict = state.refresh(reason="demo-2", force=True)
        elapsed = (time.time() - started) * 1000
        say("    " + _verdict_line(c, verdict.ok, verdict.reason) + c.dim("  (%.0fms)" % elapsed))
        if verdict.ok:
            say(c.red("    !! 应该阻断却放行了"))
            exit_code = 1
        if open_exchange:
            leaked = open_exchange.read_echo(1, timeout=1.0)
            if leaked:
                say(c.red("    !! 已建立的隧道仍在传输数据: %r" % leaked))
                exit_code = 1
            else:
                say(c.green("    已建立的外发隧道被主动切断（未继续传输）"))
        blocked = connect_via_proxy(proxy.port, "127.0.0.1", echo.port)
        if blocked.status == 403:
            say("    新 CONNECT -> %s %s" % (c.red("403"), c.dim(blocked.reason)))
            blocked.close()
        else:
            say(c.red("    !! 新 CONNECT 未被阻断，status=%s" % blocked.status))
            blocked.close()
            exit_code = 1
        say("")

        # ---------------------------------------------------------------- 3
        say(c.bold("[3] 探测源打架：两个说 CA、一个说 CN"))
        fake_probes.set_mode("mixed")
        verdict = state.refresh(reason="demo-3", force=True)
        say("    " + _verdict_line(c, verdict.ok, verdict.reason))
        if verdict.ok:
            exit_code = 1
        blocked = connect_via_proxy(proxy.port, "127.0.0.1", echo.port)
        say("    新 CONNECT -> %s" % (c.red(str(blocked.status))))
        blocked.close()
        say("")

        # ---------------------------------------------------------------- 4
        say(c.bold("[4] 网络故障/探测全部超时（无法证明自己在锁定的网络里）"))
        fake_probes.set_mode("error")
        verdict = state.refresh(reason="demo-4", force=True)
        say("    " + _verdict_line(c, verdict.ok, verdict.reason))
        if verdict.ok:
            exit_code = 1
        blocked = connect_via_proxy(proxy.port, "127.0.0.1", echo.port)
        say("    新 CONNECT -> %s（fail-closed）" % c.red(str(blocked.status)))
        blocked.close()
        say("")

        # ---------------------------------------------------------------- 5
        say(c.bold("[5] 恢复：出口回到 CA / AS812"))
        fake_probes.set_mode("ca")
        verdict = state.refresh(reason="demo-5", force=True)
        say("    " + _verdict_line(c, verdict.ok, verdict.reason))
        restored = connect_via_proxy(proxy.port, "127.0.0.1", echo.port, extra=b"ok")
        say("    新 CONNECT -> %s，回显 %r" % (restored.status, restored.read_echo(2).decode("ascii", "replace")))
        restored.close()
        say("")
        say(c.dim("结论：判定只认「当前出口身份」，不认 Wi-Fi 名称；判定失败会断掉已建立的连接。"))
    finally:
        if open_exchange:
            open_exchange.close()
        proxy.stop()
        echo.stop()
        state.close_tunnels("demo done")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(run_demo())
